"""Fixed development worker. Only the disposable unit runs project commands and opens cache tar members."""
import ctypes
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from contextlib import ExitStack
from itertools import chain


MIB = 1024**2
CACHE_LIMIT = 128 * MIB
CACHE_ENTRIES = 16384
DEPENDENCIES = {"node_modules", ".deps"}
DERIVED = DEPENDENCIES | {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".npm",
                          ".venv", "venv", "dist", "build", ".vite", ".cache"}
SOURCE_LIMITS = (512, MIB, 8 * MIB)
ARTIFACT_LIMITS = (2048, 32 * MIB, 32 * MIB)


def path_parts(name):
    if not isinstance(name, str) or "\x00" in name or "\\" in name:
        raise ValueError("Expected a relative POSIX path")
    parts = name.split("/")
    if len(parts) > 64 or any(p in ("", ".", "..") for p in parts):
        raise ValueError("Expected a bounded relative POSIX path")
    return parts


def project_dir(root, name):
    current = root
    for part in [] if name == "." else path_parts(name):
        current = current / part
        if not stat.S_ISDIR(current.lstat().st_mode):
            raise ValueError("Expected a real project directory")
    return current


def entries(directory, *, sources=False, omit=None, depth=0):
    if depth > 64:
        raise ValueError("Directory depth limit exceeded")
    # scandir order has no reproducibility guarantee. Bound even a directory
    # containing only excluded and zero-length entries before sorting it.
    names = []
    with os.scandir(directory) as scan:
        for item in scan:
            if len(names) >= CACHE_ENTRIES:
                raise ValueError("Directory entry limit exceeded")
            names.append(item.name)
    for name in sorted(names):
        path = directory / name
        if path == omit:
            continue
        mode = path.lstat().st_mode
        if sources and ((stat.S_ISDIR(mode) and name.casefold() in DERIVED)
                        or (stat.S_ISREG(mode) and name.casefold().endswith((".pyc", ".pyo")))):
            continue
        yield path, mode
        if stat.S_ISDIR(mode):
            yield from entries(path, sources=sources, omit=omit, depth=depth + 1)


def snapshot_zip(directory, stream, *, sources, omit=None, relative=()):
    max_entries, max_file, max_total = SOURCE_LIMITS if sources else ARTIFACT_LIMITS
    total = 0
    with zipfile.ZipFile(stream, "w") as archive:
        for count, (path, mode) in enumerate(entries(directory, sources=sources, omit=omit), 1):
            name = path.relative_to(directory).as_posix()
            if sources and name in relative:
                if not stat.S_ISLNK(mode) or os.readlink(path) != "/attachments/" + name:
                    raise ValueError("Uploaded asset changed in workspace: " + name)
                continue
            parts = path_parts(name)
            if not sources and any(p.casefold() in DEPENDENCIES or p.casefold() == ".env"
                                   or p.casefold().startswith(".env.") for p in parts):
                raise ValueError("Private configuration or dependency in build output")
            if count > max_entries:
                raise ValueError("Too many snapshot entries")
            is_dir = stat.S_ISDIR(mode)
            if not is_dir and not stat.S_ISREG(mode):
                raise ValueError(f"Unsupported snapshot entry: {name!r}")
            raw = b""
            if not is_dir:
                size = path.stat().st_size
                if size > max_file or total + size > max_total:
                    raise ValueError(f"Snapshot byte limit exceeded at {name!r}")
                total += size
                if sources:
                    raw = path.read_bytes()
                    raw.decode("utf8")
            info = zipfile.ZipInfo(name + "/" if is_dir else name)
            info.create_system = 3
            info.external_attr = ((stat.S_IFDIR | 0o755) if is_dir else (stat.S_IFREG | 0o644)) << 16
            # Both transfer formats are stored. The controller can validate
            # arbitrary worker bytes without invoking a decompressor.
            if not sources and not is_dir:
                with path.open("rb") as inp, archive.open(info, "w") as out:
                    shutil.copyfileobj(inp, out, MIB)
            else:
                archive.writestr(info, raw, compress_type=zipfile.ZIP_STORED)


def cache_link(root, path, link):
    if (path.relative_to(root).parts[0] != "node_modules" or path.parent.name != ".bin"
            or not link or os.path.isabs(link) or "\\" in link or "\x00" in link):
        raise ValueError("Unsupported dependency symlink")
    # All links are installed after all regular files, and each must directly
    # resolve to a real installed file under node_modules.
    try:
        target = (path.parent / link).resolve(strict=True)
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise ValueError("Missing npm executable target") from exc
    if not target.is_relative_to(root / "node_modules") or not stat.S_ISREG(target.stat().st_mode):
        raise ValueError("Invalid npm executable symlink")


def store_cache(root, stream):
    count = total = 0
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for group in sorted(DEPENDENCIES):
            base = root / group
            if not os.path.lexists(base):
                continue
            if not stat.S_ISDIR(base.lstat().st_mode):
                raise ValueError("Expected a dependency directory")
            for path, mode in chain([(base, base.lstat().st_mode)], entries(base)):
                name = path.relative_to(root).as_posix()
                path_parts(name)
                info = tarfile.TarInfo(name)
                count += 1
                if count > CACHE_ENTRIES or stream.tell() >= CACHE_LIMIT:
                    raise ValueError("Dependency cache entry or size limit exceeded")
                if stat.S_ISDIR(mode):
                    info.type, info.mode = tarfile.DIRTYPE, 0o755
                elif stat.S_ISLNK(mode):
                    info.linkname = os.readlink(path)
                    cache_link(root, path, info.linkname)
                    info.type, info.mode = tarfile.SYMTYPE, 0o777
                elif stat.S_ISREG(mode):
                    info.mode = 0o755 if mode & 0o111 else 0o644
                    info.size = path.stat().st_size
                    total += info.size
                    if total > CACHE_LIMIT:
                        raise ValueError("Dependency cache byte limit exceeded")
                    with path.open("rb") as data:
                        archive.addfile(info, data)
                    continue
                else:
                    raise ValueError("Unsupported dependency entry")
                archive.addfile(info)
    if stream.tell() > CACHE_LIMIT:
        raise ValueError("Dependency archive byte limit exceeded")


def restore_cache(root, source):
    size = source.stat().st_size
    if not size:
        return
    if size > CACHE_LIMIT or any(os.path.lexists(root / d) for d in DEPENDENCIES):
        raise ValueError("Invalid dependency cache input")
    seen, links = set(), []
    total = 0
    with tarfile.open(source, mode="r:") as archive:
        for member in archive:
            parts = path_parts(member.name)
            if parts[0] not in DEPENDENCIES or member.name in seen or len(seen) >= CACHE_ENTRIES:
                raise ValueError("Invalid dependency cache member")
            seen.add(member.name)
            if len(parts) == 1 and not member.isdir():
                raise ValueError("Invalid dependency cache root")
            path = root.joinpath(*parts)
            path.parent.mkdir(exist_ok=True, parents=True)
            if member.isdir() and not member.size:
                path.mkdir(exist_ok=True)
            elif member.issym() and not member.size:
                links.append((path, member.linkname))
            elif member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.sparse:
                total += member.size
                if member.size < 0 or total > CACHE_LIMIT:
                    raise ValueError("Dependency cache byte limit exceeded")
                with archive.extractfile(member) as data, path.open("xb") as dest:
                    shutil.copyfileobj(data, dest)
                path.chmod(0o755 if member.mode & 0o111 else 0o644)
            else:
                raise ValueError("Unsupported dependency cache member")
    for path, link in links:
        cache_link(root, path, link)
    for path, link in links:
        path.symlink_to(link)


def reap_descendants():
    deadline = time.monotonic() + 3
    children = Path(f"/proc/self/task/{os.getpid()}/children")
    while time.monotonic() < deadline:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid:
            continue
        for child in children.read_text().split():
            try:
                os.kill(int(child), signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.01)
    raise RuntimeError("Unable to quiesce project processes for capture")


def run_command(root, target, *, bridge=Path("/"), supply=Path("/supply"), relative=()):
    destinations = [bridge / name for name in ("sources.out", "artifact.out", "cache.out")]
    try:
        if (not isinstance(target, dict)
                or set(target) - {"timeout_s"} != {"argv", "cwd", "artifact_dir", "reuse_cache"}):
            raise ValueError("Invalid command target")
        argv, cwd, artifact, reuse = (target[k] for k in ("argv", "cwd", "artifact_dir", "reuse_cache"))
        if (not isinstance(argv, list) or not argv or not all(isinstance(v, str) and "\x00" not in v for v in argv)
                or not argv[0] or not isinstance(reuse, bool)):
            raise ValueError("Invalid command arguments")
        omitted = None
        if artifact is not None:
            parts = path_parts(artifact)
            if any(part.startswith(".") or part.casefold() in DEPENDENCIES for part in parts):
                raise ValueError("Invalid artifact directory")
            omitted = root.joinpath(*parts)
            if os.path.lexists(omitted):
                raise ValueError("Artifact directory overlaps the input revision")
        start = root.stat()
        if reuse:
            restore_cache(root, bridge / "cache.in")
        working_dir = project_dir(root, cwd)
        work = root.parent
        npm = work / "npm-cache"
        shutil.copytree(supply / "npm-cache", npm)
        # The offline supply is installed read-only. npm needs writable index
        # and cache directories in its disposable private copy.
        for directory, _, names in os.walk(npm):
            os.chmod(directory, 0o700)
            for name in names:
                os.chmod(Path(directory) / name, 0o600)
        env = dict(os.environ, PYTHONPATH=str(root / ".deps"), PIP_TARGET=str(root / ".deps"),
                   PYTHONDONTWRITEBYTECODE="1", PIP_NO_INDEX="1", PIP_FIND_LINKS=str(supply / "wheels") + (" /p53-wheels" if Path("/p53-wheels").is_dir() else ""),
                   PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_CACHE_DIR="1", npm_config_cache=str(npm),
                   npm_config_offline="true", npm_config_audit="false", npm_config_fund="false",
                   PATH=os.pathsep.join((str(root / "node_modules/.bin"), str(root / ".deps/bin"),
                                         os.environ.get("PATH", "/opt/node/bin:/usr/bin:/bin"))))
        # A process can detach from its process group. Adopt orphan descendants
        # so even detached children are stopped before opening project outputs.
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(4, 0, 0, 0, 0) != 0:  # PR_SET_DUMPABLE: protect the supervisor's process memory and fds.
            raise OSError(ctypes.get_errno(), "Cannot protect the project supervisor")
        if libc.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
            raise OSError(ctypes.get_errno(), "Cannot adopt project descendants")
        code = subprocess.run(argv, cwd=working_dir, env=env).returncode
        reap_descendants()
        if code < 0:
            for dest in destinations:
                dest.write_bytes(b"")
            if -code not in (signal.SIGKILL, signal.SIGSTOP):
                signal.signal(-code, signal.SIG_DFL)
            os.kill(os.getpid(), -code)
            return 128 - code
        if not os.path.samestat(start, root.lstat()):
            raise ValueError("Project root replaced")
        # Stage everything first. Only a fully copied sources ZIP marks a
        # completed capture. The controller validates the untrusted ZIP anew.
        with ExitStack() as stack:
            staged = [stack.enter_context(tempfile.TemporaryFile(dir=work)) for _ in destinations]
            snapshot_zip(root, staged[0], sources=True, omit=omitted, relative=set(relative))
            if artifact is not None:
                try:
                    artifact_root = project_dir(root, artifact)
                except FileNotFoundError:
                    pass
                else:
                    snapshot_zip(artifact_root, staged[1], sources=False)
            if reuse:
                try:
                    store_cache(root, staged[2])
                except ValueError as exc:
                    # The command has stopped and both ZIPs are complete. Discard
                    # a rejected cache via the existing empty-tar convention.
                    print(f"Dependency cache not saved: {exc}", file=sys.stderr, flush=True)
                    staged[2].seek(0)
                    staged[2].truncate()
                    with tarfile.open(fileobj=staged[2], mode="w"):
                        pass
            for index in (1, 2, 0):
                staged[index].seek(0)
                with destinations[index].open("wb") as output:
                    shutil.copyfileobj(staged[index], output)
        return code
    except Exception as exc:
        print(f"Command capture unavailable: {exc}", file=sys.stderr, flush=True)
        for dest in destinations:
            dest.write_bytes(b"")
        return None
