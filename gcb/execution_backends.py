"""In-process execution backend contract. No backend auto-discovery or fallback."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Mapping

from .runtime_environments import ExecutionEnvironment, SIMULATION_ENVIRONMENT
from .task_storage import MAX_TASK_BYTES, MAX_TASK_FILES, canonical_parts
from .test_profiles import REVIEWED_SNAPSHOTS, SUITE_SHA256, TestProfile, snapshot_digest
from .test_results import simulated_result, unittest_result
from .workspace import MAX_FILE_BYTES, WorkspaceError, safe_text


class IsolationStatus(str, Enum):
    SIMULATION = "simulation"
    REVIEWED_ONLY = "reviewed_only"
    UNVERIFIED = "unverified"
    VERIFIED = "verified"


@dataclass(frozen=True)
class BackendCapabilities:
    available: bool
    isolation: IsolationStatus
    file_isolation: bool = False
    network_isolation: bool = False
    process_tree_limits: bool = False
    evidence_id: str | None = None
    evidence_environment_id: str | None = None

    @property
    def allows_unreviewed(self):
        return (self.available and self.isolation is IsolationStatus.VERIFIED and self.file_isolation
                and self.network_isolation and self.process_tree_limits and bool(self.evidence_id)
                and bool(self.evidence_environment_id))

    def public(self):
        result = {"available": self.available, "isolation_status": self.isolation.value,
                  "allows_unreviewed": self.allows_unreviewed,
                  "file_isolation": self.file_isolation, "network_isolation": self.network_isolation,
                  "process_tree_limits": self.process_tree_limits, "evidence_id": self.evidence_id}
        if self.evidence_environment_id is not None:
            result["evidence_environment_id"] = self.evidence_environment_id
        return result


@dataclass(frozen=True)
class ExecutionRequest:
    run_id: str
    revision: int
    profile: TestProfile
    profile_sha256: str
    files: Mapping[str, bytes]
    snapshot_sha256: str
    environment: ExecutionEnvironment | None = None

    @classmethod
    def capture(cls, run_id, revision, profile, files):
        owned = dict(files)
        if len(owned) > MAX_TASK_FILES:
            raise WorkspaceError("edit_limit")
        size = 0
        for path, raw in owned.items():
            canonical_parts(path)
            if not isinstance(raw, bytes) or len(raw) > MAX_FILE_BYTES:
                raise WorkspaceError("edit_limit")
            size += len(raw)
            if size > MAX_TASK_BYTES:
                raise WorkspaceError("edit_limit")
            safe_text(raw)
        environment = getattr(profile, "environment", SIMULATION_ENVIRONMENT if profile.mode == "simulation" else None)
        return cls(run_id, revision, profile, profile.fingerprint, MappingProxyType(owned), snapshot_digest(owned),
                   environment)


@dataclass(frozen=True)
class ExecutionResult:
    backend_id: str
    run_id: str
    revision: int
    profile_sha256: str
    snapshot_sha256: str
    outcome: Mapping
    environment_id: str | None = None
    actual_environment_id: str | None = None

    @classmethod
    def bind(cls, backend, request, outcome, *, actual_environment_id=None):
        return cls(backend, request.run_id, request.revision, request.profile_sha256, request.snapshot_sha256,
                   MappingProxyType(dict(outcome)), request.environment.id if request.environment else None,
                   actual_environment_id)

    def matches(self, request, backend):
        expected = request.environment.id if request.environment else None
        executed = self.outcome.get("state") in {"passed", "failed"} and backend != "simulation"
        return (self.backend_id == backend and self.run_id == request.run_id and self.revision == request.revision
                and self.profile_sha256 == request.profile_sha256 and self.snapshot_sha256 == request.snapshot_sha256
                and self.environment_id == expected
                and (self.actual_environment_id == expected or (self.actual_environment_id is None and not executed))
                and (not executed or expected is not None))


class ExecutionBackend(ABC):
    """The manager owns scheduling and status. A backend owns execution and resource cleanup."""

    id: str
    suite_sha256: str | None = None

    @abstractmethod
    def capabilities(self) -> BackendCapabilities:
        ...

    def prepare(self, request: ExecutionRequest) -> ExecutionRequest:
        # The default applies to future backends for unreviewed code. Accepted capabilities
        # must come from a locally installed trusted adapter and matched real evidence.
        capabilities = self.capabilities()
        if (not capabilities.allows_unreviewed or request.environment is None
                or request.environment.id != capabilities.evidence_environment_id):
            raise WorkspaceError("test_backend_unavailable")
        return request

    @abstractmethod
    def execute(self, request: ExecutionRequest, cancel_event) -> ExecutionResult:
        """Start, collect and clean up; respond to cancellation before returning."""


class SimulationBackend(ExecutionBackend):
    id = "simulation"

    def capabilities(self):
        return BackendCapabilities(True, IsolationStatus.SIMULATION)

    def prepare(self, request):
        if request.environment != SIMULATION_ENVIRONMENT:
            raise WorkspaceError("test_backend_unavailable")
        return request

    def execute(self, request, cancel_event):
        return ExecutionResult.bind(self.id, request, simulated_result(request.snapshot_sha256, cancel_event))


class ReviewedFixtureBackend(ExecutionBackend):
    id = "reviewed_fixture"
    suite_sha256 = SUITE_SHA256

    def __init__(self, worker):
        self.worker = worker

    def capabilities(self):
        return BackendCapabilities(self.worker is not None, IsolationStatus.REVIEWED_ONLY, process_tree_limits=True)

    def prepare(self, request):
        if not self.capabilities().available:
            raise WorkspaceError("test_backend_unavailable")
        if request.snapshot_sha256 not in REVIEWED_SNAPSHOTS:
            raise WorkspaceError("test_unreviewed")
        if request.environment is None or request.environment.runtime is None:
            raise WorkspaceError("test_backend_unavailable")
        return request

    def execute(self, request, cancel_event):
        self.prepare(request)
        result = self.worker.run(request.profile, request.files, cancel_event, environment=request.environment)
        return ExecutionResult.bind(self.id, request, unittest_result(result, request.profile.output_bytes),
                                    actual_environment_id=result.environment_id)


class UnverifiedBackend(ExecutionBackend):
    def __init__(self, identifier):
        self.id = identifier

    def capabilities(self):
        return BackendCapabilities(False, IsolationStatus.UNVERIFIED)

    def execute(self, request, cancel_event):
        raise WorkspaceError("test_backend_unavailable")


CANDIDATE_BACKENDS = MappingProxyType({
    identifier: UnverifiedBackend(identifier) for identifier in ("appcontainer", "vm_worker")
})


def configured_backends(worker):
    # Operator TOML admits only the keys explicitly validated in test_profiles.py.
    return MappingProxyType({
        "simulation": SimulationBackend(), "reviewed_fixture": ReviewedFixtureBackend(worker),
        **CANDIDATE_BACKENDS,
    })
