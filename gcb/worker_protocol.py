"""Bounded offline GCB worker exchange with an intentionally non-executing reference."""

import base64
import hashlib
import hmac
import json
import re
import threading
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from types import MappingProxyType

HEADER = b"GCB-WORKER/1"
RUNNER = "python-unittest-v1"
REFERENCE_BACKEND = "vm-reference"
MAX_PACKET_BYTES = 1_500_000
MAX_FILE_BYTES = 256 * 1024
MAX_SNAPSHOT_BYTES = 1024 * 1024
MAX_FILES = 32
MAX_SESSION_RUNS = 64
MAX_OUTPUT_BYTES = 16 * 1024
ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")
RUN_ID = re.compile(r"[0-9a-f]{32}")
SHA256 = re.compile(r"[0-9a-f]{64}")
PART = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")
DEVICES = re.compile(r"(?i)(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)")
CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
VALID_STATES = frozenset((
    "passed", "failed", "timed_out", "cancelled", "output_limit", "error",
    "cleanup_error", "isolation_unavailable",
))


class ProtocolError(ValueError):
    """A malformed or unauthorized worker exchange packet."""


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _integer(value, minimum, maximum):
    return type(value) is int and minimum <= value <= maximum


def _canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _portable_files(files):
    if not isinstance(files, Mapping) or not 1 <= len(files) <= MAX_FILES:
        raise ProtocolError("Invalid snapshot file count")
    total = 0
    prefixes = {}
    leaves = set()
    for path, raw in files.items():
        if not isinstance(path, str) or len(path) > 256:
            raise ProtocolError("Invalid snapshot path")
        parts = tuple(path.split("/"))
        if (len(parts) > 12 or any(not PART.fullmatch(part) or part.endswith(".") or DEVICES.match(part)
                                   for part in parts)):
            raise ProtocolError("Non-portable snapshot path")
        for depth in range(1, len(parts) + 1):
            prefix = parts[:depth]
            folded = tuple(part.lower() for part in prefix)
            if prefixes.setdefault(folded, prefix) != prefix:
                raise ProtocolError("Conflicting snapshot path casing")
        leaves.add(parts)
        if not isinstance(raw, bytes) or len(raw) > MAX_FILE_BYTES:
            raise ProtocolError("Invalid snapshot file bytes")
        total += len(raw)
        if total > MAX_SNAPSHOT_BYTES:
            raise ProtocolError("Snapshot exceeds byte limit")
    if any(parts[:depth] in leaves for parts in leaves for depth in range(1, len(parts))):
        raise ProtocolError("A snapshot file cannot also be a directory")
    return MappingProxyType(dict(files))


@dataclass(frozen=True)
class Limits:
    timeout_seconds: int = 12
    cpu_seconds: int = 4
    memory_bytes: int = 256 * 1024 * 1024
    max_processes: int = 2
    output_bytes: int = 8192

    def __post_init__(self):
        if not (_integer(self.timeout_seconds, 1, 30) and _integer(self.cpu_seconds, 1, 10)
                and _integer(self.memory_bytes, 64 * 1024 * 1024, 512 * 1024 * 1024)
                and _integer(self.max_processes, 1, 4) and _integer(self.output_bytes, 1, MAX_OUTPUT_BYTES)
                and self.cpu_seconds <= self.timeout_seconds):
            raise ProtocolError("Worker execution limit is outside policy")


@dataclass(frozen=True)
class JobSpec:
    run_id: str
    revision: int
    profile_id: str
    profile_sha256: str
    files: Mapping[str, bytes]
    limits: Limits = Limits()

    def __post_init__(self):
        if (not _matches(RUN_ID, self.run_id) or not _integer(self.revision, 0, 2**31 - 1)
                or not _matches(ID, self.profile_id) or not _matches(SHA256, self.profile_sha256)
                or type(self.limits) is not Limits):
            raise ProtocolError("Invalid request identity")
        object.__setattr__(self, "files", _portable_files(self.files))

    @property
    def snapshot_sha256(self):
        return _digest(_canonical({path: _digest(raw) for path, raw in self.files.items()}))

    def _request(self):
        return {
            "type": "run", "runner": RUNNER, "run_id": self.run_id, "revision": self.revision,
            "profile_id": self.profile_id, "profile_sha256": self.profile_sha256,
            "snapshot_sha256": self.snapshot_sha256, "limits": asdict(self.limits),
            "files": {path: base64.b64encode(raw).decode("ascii") for path, raw in self.files.items()},
        }

    @property
    def request_sha256(self):
        return _digest(_canonical(self._request()))

    def _binding(self):
        return {"run_id": self.run_id, "revision": self.revision, "profile_id": self.profile_id,
                "profile_sha256": self.profile_sha256, "snapshot_sha256": self.snapshot_sha256,
                "request_sha256": self.request_sha256}


@dataclass(frozen=True)
class JobOutcome:
    state: str
    exit_code: int | None = None
    output: str = ""

    def __post_init__(self):
        if (not isinstance(self.state, str) or self.state not in VALID_STATES
                or not isinstance(self.output, str) or CONTROLS.search(self.output)
                or len(self.output) > MAX_OUTPUT_BYTES):
            raise ProtocolError("Invalid worker outcome")
        if self.exit_code is not None and not _integer(self.exit_code, 0, 2**32 - 1):
            raise ProtocolError("Invalid worker exit code")
        if ((self.state == "passed" and self.exit_code not in (None, 0))
                or (self.state == "failed" and self.exit_code == 0)
                or (self.state == "isolation_unavailable" and (self.exit_code is not None or self.output))):
            raise ProtocolError("Worker state contradicts its outcome")


@dataclass(frozen=True)
class JobResult:
    run_id: str
    revision: int
    profile_id: str
    profile_sha256: str
    snapshot_sha256: str
    request_sha256: str
    backend: str
    policy_sha256: str
    execution: str
    outcome: JobOutcome


def _mac(key, body):
    if not isinstance(key, bytes) or len(key) != 32:
        raise ProtocolError("Use a dedicated 32-byte worker channel key")
    return hmac.digest(key, HEADER + b"\0" + body, "sha256").hex().encode("ascii")


def _seal(data, key):
    body = _canonical(data)
    packet = HEADER + b"\n" + _mac(key, body) + b"\n" + body
    if len(packet) > MAX_PACKET_BYTES:
        raise ProtocolError("Worker packet exceeds byte limit")
    return packet


def _open(packet, key):
    if not isinstance(packet, bytes) or len(packet) > MAX_PACKET_BYTES:
        raise ProtocolError("Invalid worker packet length")
    header, separator, payload = packet.partition(b"\n")
    tag, delimiter, body = payload.partition(b"\n")
    if header != HEADER or not separator or not delimiter or not hmac.compare_digest(tag, _mac(key, body)):
        raise ProtocolError("Worker message authentication failed")
    try:
        data = json.loads(body)
        if not isinstance(data, dict) or _canonical(data) != body:
            raise ProtocolError("Worker payload is not canonical JSON")
    except (ValueError, RecursionError, UnicodeError):
        raise ProtocolError("Worker payload is not canonical JSON") from None
    return data


def seal_request(job, key):
    return _seal(job._request(), key)


def open_request(packet, key):
    data = _open(packet, key)
    if (data.keys() != {"type", "runner", "run_id", "revision", "profile_id", "profile_sha256",
                        "snapshot_sha256", "limits", "files"}
            or data["type"] != "run" or data["runner"] != RUNNER
            or not isinstance(data["files"], dict) or not 1 <= len(data["files"]) <= MAX_FILES
            or not isinstance(data["limits"], dict) or data["limits"].keys() != asdict(Limits()).keys()):
        raise ProtocolError("Invalid worker run message")
    try:
        files = {path: base64.b64decode(raw, validate=True) for path, raw in data["files"].items()}
    except (TypeError, ValueError):
        raise ProtocolError("Invalid encoded snapshot file") from None
    job = JobSpec(data["run_id"], data["revision"], data["profile_id"], data["profile_sha256"],
                  files, Limits(**data["limits"]))
    if job._request() != data:
        raise ProtocolError("Snapshot digest or file encoding disagrees")
    return job


def seal_cancel(job, key):
    return _seal({"type": "cancel", "run_id": job.run_id, "request_sha256": job.request_sha256}, key)


def _open_cancel(packet, key):
    request = _open(packet, key)
    if (request.keys() != {"type", "run_id", "request_sha256"} or request["type"] != "cancel"
            or not _matches(RUN_ID, request["run_id"]) or not _matches(SHA256, request["request_sha256"])):
        raise ProtocolError("Invalid worker cancel message")
    return request


def open_cancel(packet, job, key):
    request = _open_cancel(packet, key)
    if request["run_id"] != job.run_id or request["request_sha256"] != job.request_sha256:
        raise ProtocolError("Cancellation does not match the running request")


def _result_fields(job, outcome, backend, policy_sha256, execution):
    if (not _matches(ID, backend) or not _matches(SHA256, policy_sha256)
            or execution not in ("simulation", "isolated_vm")
            or (execution == "simulation" and outcome.exit_code is not None)
            or (execution == "isolated_vm" and outcome.state in ("passed", "failed") and outcome.exit_code is None)):
        raise ProtocolError("Invalid result identity")
    try:
        if len(outcome.output.encode("utf-8")) > job.limits.output_bytes:
            raise ProtocolError("Worker output exceeds the requested byte limit")
    except UnicodeError:
        raise ProtocolError("Invalid worker output encoding") from None
    return {"type": "result", **job._binding(), "backend": backend, "policy_sha256": policy_sha256,
            "execution": execution, "outcome": asdict(outcome)}


def seal_result(job, outcome, backend, policy_sha256, key, *, execution="simulation"):
    return _seal(_result_fields(job, outcome, backend, policy_sha256, execution), key)


def open_result(packet, job, backend, policy_sha256, key, *, execution="simulation"):
    data = _open(packet, key)
    fields = data.get("outcome")
    if not isinstance(fields, dict) or fields.keys() != {"state", "exit_code", "output"}:
        raise ProtocolError("Invalid worker result body")
    outcome = JobOutcome(**fields)
    expected = _result_fields(job, outcome, backend, policy_sha256, execution)
    if type(data.get("revision")) is not int or data != expected:
        raise ProtocolError("Result does not match its expected request or worker policy")
    return JobResult(**job._binding(), backend=backend, policy_sha256=policy_sha256,
                     execution=execution, outcome=outcome)


class ReferenceWorker:
    """Offline reference with one simulated run in flight, no transport or process launching."""

    def __init__(self, key, policy_sha256, *, simulate=None):
        _mac(key, b"")
        if not _matches(SHA256, policy_sha256):
            raise ProtocolError("Invalid worker policy digest")
        self._key = key
        self._policy = policy_sha256
        self._simulate = simulate
        self._seen = set()
        self._active = None
        self._lock = threading.Lock()

    def serve(self, packet):
        job = open_request(packet, self._key)
        cancelled = threading.Event()
        with self._lock:
            if self._active is not None or len(self._seen) >= MAX_SESSION_RUNS or job.run_id in self._seen:
                raise ProtocolError("Worker session busy, exhausted or replayed")
            self._seen.add(job.run_id)
            self._active = (job, cancelled)
        try:
            if self._simulate is None:
                outcome = JobOutcome("isolation_unavailable")
            else:
                outcome = self._simulate(job, cancelled)
            return seal_result(job, outcome, REFERENCE_BACKEND, self._policy, self._key)
        finally:
            with self._lock:
                self._active = None

    def cancel(self, packet):
        with self._lock:
            if self._active is None:
                raise ProtocolError("There is no active worker run")
            job, cancelled = self._active
            open_cancel(packet, job, self._key)
            cancelled.set()
