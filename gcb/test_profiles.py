"""Operator-only registration for the fixed inventory test fixture and simulation."""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from .run_binding import snapshot_digest
from .config import PROJECT, local_path
from .publication import SHA256
from .runtime_environments import ExecutionEnvironment, SIMULATION_ENVIRONMENT, describe_environment
from .task_storage import digest, encode_record
from .workspace import Workspace, WorkspaceError, component_valid, safe_text

PROFILE_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")
FIXTURE_APPROVAL = "stock-fail-and-corrected-v1"
BASELINE_SNAPSHOT = "2da899b7870bbff54cc8348b523bb710aeab5b6f2024dece830add2df6bc39a6"
CORRECTED_SNAPSHOT = "97ac2bfbe2474d62ac4004eafeff35469c7f057de0b9555b184ec0050249294a"
REVIEWED_SNAPSHOTS = frozenset((BASELINE_SNAPSHOT, CORRECTED_SNAPSHOT))
SUITE_SOURCE = PROJECT / "deploy" / "test-fixtures" / "inventory" / "test_inventory.py"
SUITE_SHA256 = "1d7b1b3c94f51753387621c871de17b2cb4808a716d33f786a1f065347144bde"
UNITTEST_ARGS = ("-I", "-S", "-B", "-u", "-m", "unittest", "discover", "-s", ".", "-p", "test_inventory.py", "-v")
LIMITS = {
    "timeout_seconds": (12, 1, 30),
    "cpu_seconds": (4, 1, 10),
    "memory_bytes": (256 * 1024 * 1024, 64 * 1024 * 1024, 512 * 1024 * 1024),
    "max_processes": (2, 1, 4),
    "output_bytes": (8192, 1024, 16384),
    "max_concurrent": (1, 1, 2),
}
RUNTIME_FIELDS = {"interpreter", "interpreter_sha256", "runtime_manifest", "runtime_manifest_sha256"}
PROFILE_FIELDS = {"id", "mode", "description", "fixture_approval", "args", "cwd"} | RUNTIME_FIELDS


@dataclass(frozen=True)
class TestProfile:
    id: str
    mode: str
    description: str
    interpreter: Path | None
    interpreter_sha256: str | None
    args: tuple[str, ...]
    cwd: str
    timeout_seconds: int
    cpu_seconds: int
    memory_bytes: int
    max_processes: int
    output_bytes: int
    max_concurrent: int
    fingerprint: str
    environment: ExecutionEnvironment = SIMULATION_ENVIRONMENT

    def public(self):
        return {
            "id": self.id, "description": self.description, "execution": self.mode,
            "profile_sha256": self.fingerprint, "work_directory": self.cwd,
            "environment": self.environment.public(),
            **{name: getattr(self, name) for name in LIMITS},
        }


def checked_profile(item, *, protected_roots=()):
    if not isinstance(item, dict) or item.keys() - (PROFILE_FIELDS | set(LIMITS)):
        raise ValueError("Unknown test profile fields")
    identifier, mode, description = (item.get(field) for field in ("id", "mode", "description"))
    if (not isinstance(identifier, str) or not PROFILE_ID.fullmatch(identifier)
            or mode not in ("simulation", "reviewed_fixture") or not isinstance(description, str)
            or not 1 <= len(description) <= 160):
        raise ValueError("Invalid test profile ID, mode or description")
    try:
        safe_text(description.encode("utf-8"))
    except (UnicodeError, WorkspaceError):
        raise ValueError("Invalid test profile description") from None
    if any(char in description for char in "\r\n\t") or item.get("cwd", ".") != ".":
        raise ValueError("The test runner uses the disposable snapshot root")
    limits = {}
    for field, (default, minimum, maximum) in LIMITS.items():
        value = item.get(field, default)
        if type(value) is not int or not minimum <= value <= maximum:
            raise ValueError("Invalid resource limit for the test profile")
        limits[field] = value
    interpreter = None
    expected_hash = None
    environment = SIMULATION_ENVIRONMENT
    args = ()
    if mode == "reviewed_fixture":
        if (item.get("fixture_approval") != FIXTURE_APPROVAL or limits["max_concurrent"] != 1
                or item.get("args", list(UNITTEST_ARGS)) != list(UNITTEST_ARGS)
                or not isinstance(item.get("interpreter"), str)):
            raise ValueError("Confirm the reviewed fixture, fixed unittest arguments and one real run at a time")
        interpreter = Path(item["interpreter"])
        expected_hash = item.get("interpreter_sha256")
        if (not local_path(interpreter) or interpreter.name.lower() != "python.exe"
                or not isinstance(expected_hash, str) or not SHA256.fullmatch(expected_hash)):
            raise ValueError("A local approved python.exe and its SHA-256 are required")
        manifest_name = item.get("runtime_manifest")
        manifest_hash = item.get("runtime_manifest_sha256")
        manifest = Path(manifest_name) if isinstance(manifest_name, str) else None
        if item.keys() & {"runtime_manifest", "runtime_manifest_sha256"} and (
                not local_path(manifest) or not component_valid(manifest.name) or manifest.suffix.casefold() != ".json"
                or not isinstance(manifest_hash, str) or not SHA256.fullmatch(manifest_hash)):
            raise ValueError("A local runtime manifest and its SHA-256 are required together")
        try:
            environment = describe_environment(interpreter, expected_hash, manifest, manifest_hash,
                                               protected_roots=protected_roots)
        except (OSError, WorkspaceError, UnicodeError):
            raise ValueError("The reviewed runtime inventory could not be verified") from None
        args = UNITTEST_ARGS
    elif item.keys() & (RUNTIME_FIELDS | {"fixture_approval", "args"}):
        raise ValueError("Simulation accepts no interpreter, command or fixture approval")
    marker = {
        "id": identifier, "mode": mode, "description": description, "cwd": ".",
        "interpreter": str(interpreter) if interpreter else None, "interpreter_sha256": expected_hash,
        "args": args, "suite_sha256": SUITE_SHA256 if interpreter else None,
        "environment_id": environment.id, **limits,
    }
    return TestProfile(identifier, mode, description, interpreter, expected_hash, args, ".",
                       **limits, fingerprint=digest(encode_record(marker)), environment=environment)


def load_test_profiles(path, *, protected_roots=()):
    if not local_path(path) or not component_valid(path.name):
        raise ValueError("Test profiles require a local NTFS file")
    try:
        with Workspace(path.parent) as holder:
            raw = holder.raw((path.name,), limit=32 * 1024)
        document = tomllib.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, WorkspaceError):
        raise ValueError("Test profile file is missing or not a verified regular file") from None
    items = document.get("profiles")
    if document.keys() != {"profiles"} or not isinstance(items, list) or not 1 <= len(items) <= 4:
        raise ValueError("Register between one and four test profiles")
    profiles = {}
    for item in items:
        profile = checked_profile(item, protected_roots=protected_roots)
        if profile.id in profiles:
            raise ValueError("Duplicate test profile ID")
        profiles[profile.id] = profile
    return MappingProxyType(profiles)
