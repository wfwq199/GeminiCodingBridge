"""Operator-owned Python runtime and dependency identities for the reviewed worker."""

import argparse
import ctypes as c
import json
import re
import struct
import winreg
from contextlib import ExitStack, contextmanager
from ctypes import wintypes as w
from dataclasses import dataclass
from pathlib import Path

from . import winfs
from .config import local_path, overlaps
from .publication import SHA256
from .task_storage import digest, encode_record
from .workspace import Workspace, WorkspaceError, component_valid

RUNTIME_SCHEMA = "gcb-cpython-runtime/1"
RUNTIME_SCOPE = "windows-cpython-isolated-v1"
SCRATCH_POLICY = "ntfs-review-copy-and-temp-v1"
NO_DEPS_LOCK = digest(b"gcb-reviewed-stdlib-only/1\n")
FILE_LIMIT = 32 * 1024 * 1024
TOTAL_LIMIT = 160 * 1024 * 1024
COUNT_LIMIT = 8192
MANIFEST_LIMIT = 2 * 1024 * 1024
ROOT_NON_RUNTIME = {"doc", "include", "libs", "scripts", "tcl", "tools", "share", "__pycache__"}
ROOT_PATH_CONFIG = {"pyvenv.cfg", "python._pth"}
MACHINES = {0x014C: "windows-x86", 0x8664: "windows-x86_64", 0xAA64: "windows-arm64"}
CPYTHON_VERSION = re.compile(r"3\.\d{1,2}\.\d{1,3}(?:(?:a|b|rc)\d{1,3})?")


def _sha_ok(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def _validate_files(files):
    if not isinstance(files, dict) or len(files) > COUNT_LIMIT:
        raise ValueError("Invalid environment inventory")
    spellings = {}
    for path, sha in files.items():
        if (not isinstance(path, str) or len(path) > 512 or not _sha_ok(sha)
                or not all(component_valid(part) for part in path.split("/"))):
            raise ValueError("Invalid environment file entry")
        parts = path.split("/")
        if len(parts) > 16:
            raise ValueError("Environment inventory path is too deep")
        for index in range(1, len(parts) + 1):
            prefix = "/".join(parts[:index])
            if spellings.setdefault(prefix.casefold(), prefix) != prefix:
                raise ValueError("Ambiguous environment file name")
        if any("/".join(parts[:index]) in files for index in range(1, len(parts))):
            raise ValueError("Environment file also listed as a directory")


@dataclass(frozen=True)
class RuntimeDescriptor:
    interpreter: Path
    platform: str
    version: str
    manifest_sha256: str
    approval: str

    @property
    def id(self):
        return digest(encode_record({"scope": RUNTIME_SCOPE, "interpreter": str(self.interpreter).casefold(),
                                     "manifest_sha256": self.manifest_sha256, "platform": self.platform,
                                     "version": self.version, "approval": self.approval}))


@dataclass(frozen=True)
class DependencyEnvironment:
    runtime_id: str
    platform: str
    lock_sha256: str
    manifest_sha256: str

    @classmethod
    def describe(cls, runtime, lock_sha256, files):
        if not _sha_ok(lock_sha256):
            raise ValueError("An approved dependency lock digest is required")
        _validate_files(files)
        return cls(runtime.id, runtime.platform, lock_sha256, digest(encode_record(files)))

    @property
    def id(self):
        return digest(encode_record({"schema": "gcb-dependencies/1", "runtime_id": self.runtime_id,
                                     "platform": self.platform, "lock_sha256": self.lock_sha256,
                                     "manifest_sha256": self.manifest_sha256}))


@dataclass(frozen=True)
class ExecutionEnvironment:
    runtime: RuntimeDescriptor | None
    dependencies: DependencyEnvironment | None
    scratch_policy: str
    host_build: str | None = None

    @property
    def id(self):
        return digest(encode_record({"schema": "gcb-execution-environment/1", "runtime_id": self.runtime_id,
                                     "dependency_environment_id": self.dependency_environment_id,
                                     "scratch_policy": self.scratch_policy, "host_build": self.host_build}))

    @property
    def runtime_id(self):
        return self.runtime.id if self.runtime is not None else None

    @property
    def dependency_environment_id(self):
        return self.dependencies.id if self.dependencies is not None else None

    def public(self):
        return {"environment_id": self.id, "runtime_id": self.runtime_id,
                "dependency_environment_id": self.dependency_environment_id,
                "runtime_platform": self.runtime.platform if self.runtime else None,
                "runtime_version": self.runtime.version if self.runtime else None,
                "runtime_integrity": self.runtime.approval if self.runtime else None,
                "scratch_policy": self.scratch_policy}


SIMULATION_ENVIRONMENT = ExecutionEnvironment(None, None, "simulation-v1")


def _host_build():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
        build, _ = winreg.QueryValueEx(key, "CurrentBuildNumber")
        revision, _ = winreg.QueryValueEx(key, "UBR")
    return f"{int(build)}.{int(revision)}"


def _metadata(interpreter, raw):
    if len(raw) < 64 or raw[:2] != b"MZ":
        raise OSError("Runtime interpreter is not a supported Windows executable")
    offset = struct.unpack_from("<I", raw, 60)[0]
    if offset + 6 > len(raw) or raw[offset:offset + 4] != b"PE\0\0":
        raise OSError("Runtime interpreter PE header is invalid")
    platform = MACHINES.get(struct.unpack_from("<H", raw, offset + 4)[0])
    if platform is None:
        raise OSError("Runtime interpreter platform is not supported")

    version = c.WinDLL("version.dll", use_last_error=True, winmode=0x800)
    size_of = winfs.bind(version, "GetFileVersionInfoSizeW", w.DWORD, w.LPCWSTR, c.POINTER(w.DWORD))
    load = winfs.bind(version, "GetFileVersionInfoW", w.BOOL, w.LPCWSTR, w.DWORD, w.DWORD, c.c_void_p)
    query = winfs.bind(version, "VerQueryValueW", w.BOOL, c.c_void_p, w.LPCWSTR,
                       c.POINTER(c.c_void_p), c.POINTER(c.c_uint))
    size = size_of(str(interpreter), None)
    if not 0 < size <= 65536:
        raise OSError("Runtime interpreter version resource is unavailable")
    buffer = c.create_string_buffer(size)
    if not load(str(interpreter), 0, size, buffer):
        raise OSError("Runtime interpreter version resource is unavailable")
    data, length = c.c_void_p(), c.c_uint()
    if not query(buffer, r"\VarFileInfo\Translation", c.byref(data), c.byref(length)) or length.value < 4:
        raise OSError("Runtime interpreter version translation is unavailable")
    language, codepage = struct.unpack("<HH", c.string_at(data, 4))
    target = rf"\StringFileInfo\{language:04x}{codepage:04x}\ProductVersion"
    if (not query(buffer, target, c.byref(data), c.byref(length)) or not 2 <= length.value <= 36):
        raise OSError("Runtime interpreter product version is unavailable")
    release = c.wstring_at(data, length.value).rstrip("\0")
    if not CPYTHON_VERSION.fullmatch(release) or int(release.split(".")[1]) < 12:
        raise OSError("Runtime interpreter version is not supported")
    return platform, release


def _check_launcher_parent(interpreter):
    location = interpreter.parent.parent
    with ExitStack() as handles:
        if location == Path(location.anchor):
            parent = handles.enter_context(winfs.open_volume(location.drive))
        else:
            root = handles.enter_context(Workspace(location))
            parent = handles.enter_context(root.open_parts((), directory=True))
        if any(name.casefold() == "pyvenv.cfg" for name, _ in winfs.entries(parent[0])):
            raise OSError("A virtual-environment launcher cannot identify the base runtime")


@contextmanager
def _runtime_inventory(interpreter, expected_exe_sha256):
    interpreter = Path(interpreter)
    if (not local_path(interpreter) or interpreter.name.casefold() != "python.exe"
            or not _sha_ok(expected_exe_sha256)):
        raise OSError("An absolute Windows base interpreter and SHA-256 are required")
    _check_launcher_parent(interpreter)
    with ExitStack() as leases, Workspace(interpreter.parent) as root:
        executable, _, entry = leases.enter_context(root.open_parts((interpreter.name,), directory=False))
        if not 0 < entry.size <= 8 * 1024 * 1024:
            raise OSError("Runtime interpreter size is invalid")
        raw = winfs.read_bytes(executable, entry.size + 1)
        if len(raw) != entry.size or digest(raw) != expected_exe_sha256:
            raise OSError("Runtime interpreter digest changed")
        platform, version = _metadata(interpreter, raw)
        files = {}
        total = 0
        visited = 0

        def visit(directory, parts):
            nonlocal total, visited
            if len(parts) >= 16:
                raise OSError("Runtime inventory exceeds depth limit")
            for name, flags in winfs.entries(directory[0]):
                if flags & winfs.UNSAFE_ATTRIBUTES or not component_valid(name):
                    raise OSError("Runtime contains an unsafe filesystem object")
                folded = name.casefold()
                folder = bool(flags & winfs.DIRECTORY)
                if (folded == "__pycache__" or (parts == ("lib",) and folded == "site-packages")
                        or (not parts and folder and folded in ROOT_NON_RUNTIME)):
                    continue
                if not parts and (folded in ROOT_PATH_CONFIG or folded.endswith("._pth")):
                    raise OSError("Runtime import-path override is forbidden")
                if not parts and folder and folded not in {"lib", "dlls"}:
                    raise OSError("Runtime root contains an unapproved directory")
                target = (*parts, folded)
                joined = "/".join(target)
                visited += 1
                if visited > COUNT_LIMIT or len(joined) > 512:
                    raise OSError("Runtime inventory exceeds its count or path budget")
                handle, full_name, current = leases.enter_context(winfs.open_child(*directory[:2], name, folder))
                if folder:
                    visit((handle, full_name, current), target)
                    continue
                total += current.size
                if current.size > FILE_LIMIT or total > TOTAL_LIMIT:
                    raise OSError("Runtime inventory exceeds its byte budget")
                data = winfs.read_bytes(handle, current.size + 1)
                if len(data) != current.size or joined in files:
                    raise OSError("Runtime file changed during inventory")
                files[joined] = digest(data)

        visit(leases.enter_context(root.open_parts((), directory=True)), ())
        version_parts = version.split(".")
        dll = f"python{version_parts[0]}{version_parts[1]}.dll"
        if (files.get("python.exe") != expected_exe_sha256 or dll not in files
                or not {"lib/os.py", "lib/encodings/__init__.py"} <= files.keys()):
            raise OSError("Runtime must be a complete standard CPython base installation")
        yield {"schema": RUNTIME_SCHEMA, "scope": RUNTIME_SCOPE, "platform": platform,
               "version": version, "files": files}


def _approved_manifest(path, expected_sha):
    def distinct(items):
        value = dict(items)
        if len(value) != len(items):
            raise ValueError("Duplicate runtime manifest field")
        return value

    with Workspace(path.parent) as holder:
        raw = holder.raw((path.name,), limit=MANIFEST_LIMIT)
    if digest(raw) != expected_sha:
        raise ValueError("The operator runtime manifest digest does not match")
    document = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct)
    if (not isinstance(document, dict) or set(document) != {"schema", "scope", "platform", "version", "files"}
            or document["schema"] != RUNTIME_SCHEMA or document["scope"] != RUNTIME_SCOPE):
        raise ValueError("Unsupported runtime manifest format")
    _validate_files(document["files"])
    return document


def describe_environment(interpreter, exe_sha, manifest=None, manifest_sha=None, *, protected_roots=()):
    if manifest is not None and overlaps(interpreter.parent, manifest):
        raise ValueError("Keep the approved manifest outside the measured runtime")
    if any(overlaps(interpreter.parent, root) or (manifest and overlaps(manifest, root))
           for root in protected_roots if root is not None):
        raise ValueError("Runtime and manifest must be outside task, scratch and publication paths")
    approved = _approved_manifest(manifest, manifest_sha) if manifest is not None else None
    with _runtime_inventory(interpreter, exe_sha) as live:
        if approved is not None and live != approved:
            raise ValueError("The installed runtime differs from the operator manifest")
        runtime = RuntimeDescriptor(interpreter, live["platform"], live["version"], digest(encode_record(live)),
                                    "operator_manifest" if approved is not None else "startup_inventory")
    dependencies = DependencyEnvironment.describe(runtime, NO_DEPS_LOCK, {})
    return ExecutionEnvironment(runtime, dependencies, SCRATCH_POLICY, _host_build())


@contextmanager
def lease_environment(environment, interpreter, exe_sha):
    if (environment.runtime is None or environment.runtime.interpreter != interpreter
            or environment.scratch_policy != SCRATCH_POLICY or environment.host_build != _host_build()
            or environment.dependencies != DependencyEnvironment.describe(environment.runtime, NO_DEPS_LOCK, {})):
        raise OSError("Execution environment binding changed")
    with _runtime_inventory(interpreter, exe_sha) as actual:
        if digest(encode_record(actual)) != environment.runtime.manifest_sha256:
            raise OSError("Installed runtime inventory changed")
        yield str(interpreter)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interpreter", required=True, type=Path)
    parser.add_argument("--interpreter-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path, help="New operator-owned JSON file")
    args = parser.parse_args()
    try:
        if overlaps(args.output.absolute(), args.interpreter.parent):
            raise ValueError("Write the manifest outside the runtime root")
        with _runtime_inventory(args.interpreter, args.interpreter_sha256) as inventory:
            serialized = encode_record(inventory)
        with args.output.open("xb") as stream:
            stream.write(serialized)
        print(digest(serialized))
        return 0
    except (WorkspaceError, OSError, ValueError) as exc:
        parser.exit(2, f"Runtime inventory refused: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
