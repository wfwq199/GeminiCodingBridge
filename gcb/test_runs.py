"""Bounded local test jobs with immutable version identifiers and explicit execution mode."""

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .execution_backends import BackendCapabilities, ExecutionBackend, ExecutionRequest, configured_backends
from .run_binding import revision_status
from .runtime_environments import ExecutionEnvironment
from .workspace import WorkspaceError

RUN_HISTORY_LIMIT = 24
ACTIVE_LIMIT = 2


@dataclass
class TestRun:
    id: str
    profile_id: str
    profile_sha256: str
    revision: int
    snapshot_sha256: str
    backend: ExecutionBackend
    capabilities: BackendCapabilities
    environment: ExecutionEnvironment | None = None
    cancel: threading.Event = field(default_factory=threading.Event)
    completed: threading.Event = field(default_factory=threading.Event)
    result: dict | None = None

    def status(self):
        state = self.result["state"] if self.result else "running"
        return {"run_id": self.id, "profile_id": self.profile_id, "profile_sha256": self.profile_sha256,
                "revision": self.revision, "snapshot_sha256": self.snapshot_sha256,
                "execution": self.backend.id, "backend_id": self.backend.id,
                "isolation_status": self.capabilities.isolation.value, "evidence_id": self.capabilities.evidence_id,
                "suite_sha256": self.backend.suite_sha256,
                "environment_id": self.environment.id if self.environment is not None else None,
                "cancel_requested": self.cancel.is_set(), "state": state,
                "next_action": "get_test_result" if state == "running" else None}


class TestRunManager:
    def __init__(self, profiles, snapshot, current_revision, record, *, worker=None):
        self.profiles = profiles
        self.snapshot = snapshot
        self.current_revision = current_revision
        self.record = record
        self.backends = configured_backends(worker)
        self._lock = threading.Lock()
        self._runs = {}
        self._closing = False
        self._pool = ThreadPoolExecutor(max_workers=ACTIVE_LIMIT, thread_name_prefix="gcb-test")

    def list_test_profiles(self):
        profiles = []
        for profile in self.profiles.values():
            backend = self.backends[profile.mode]
            profiles.append(profile.public() | {"backend_id": backend.id, **backend.capabilities().public()})
        return {"profiles": profiles,
                "backends": [{"id": backend.id, **backend.capabilities().public()}
                             for backend in self.backends.values()]}

    def _record(self, operation, revision):
        try:
            self.record(operation, revision)
        except OSError:
            raise WorkspaceError("audit_unavailable") from None

    def run_tests(self, profile_id, expected_revision):
        profile = self.profiles.get(profile_id)
        if profile is None:
            raise WorkspaceError("test_profile")
        backend = self.backends.get(profile.mode)
        if backend is None:
            raise WorkspaceError("test_backend_unavailable")
        capabilities = backend.capabilities()
        if not capabilities.available:
            raise WorkspaceError("test_backend_unavailable")
        revision, snapshot = self.snapshot(expected_revision)
        request = ExecutionRequest.capture(uuid.uuid4().hex, revision, profile, snapshot)
        prepared = backend.prepare(request)
        with self._lock:
            running = [run for run in self._runs.values() if run.result is None]
            if (self._closing or len(running) >= ACTIVE_LIMIT
                    or sum(run.profile_id == profile_id for run in running) >= profile.max_concurrent
                    or (backend.id == "reviewed_fixture"
                        and any(run.backend.id == backend.id for run in running))):
                raise WorkspaceError("test_busy")
            self._record("run_tests", revision)
            if len(self._runs) >= RUN_HISTORY_LIMIT:
                del self._runs[next(key for key, run in self._runs.items() if run.result is not None)]
            run = TestRun(request.run_id, profile.id, request.profile_sha256, revision, request.snapshot_sha256,
                          backend, capabilities, request.environment)
            self._runs[run.id] = run
            self._pool.submit(self._execute, run, request, prepared)
            return run.status()

    def _execute(self, run, request, prepared):
        try:
            if run.backend.capabilities() != run.capabilities:
                raise WorkspaceError("test_backend_unavailable")
            receipt = run.backend.execute(prepared, run.cancel)
            if not receipt.matches(request, run.backend.id):
                raise WorkspaceError("test_backend_unavailable")
            result = {field: receipt.outcome[field] for field in
                      ("state", "output", "output_truncated", "exit_code", "tests_run", "failures", "errors")}
            result["actual_environment_id"] = receipt.actual_environment_id
        except Exception:
            result = {"state": "error", "output": "", "output_truncated": False, "exit_code": None,
                      "tests_run": None, "failures": None, "errors": None, "actual_environment_id": None}
        with self._lock:
            run.result = result
            run.completed.set()

    def completion(self, run_id):
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise WorkspaceError("test_run_missing")
            return run.completed

    def _query(self, run_id, *, include_output):
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise WorkspaceError("test_run_missing")
            response = run.status()
            if include_output and run.result is not None:
                response.update(run.result)
            elif run.result is not None:
                response["actual_environment_id"] = run.result["actual_environment_id"]
                response["next_action"] = "get_test_result"
        try:
            current = self.current_revision()
        except WorkspaceError:
            current = None
        response.update(revision_status(response["revision"], current))
        freshness = response["revision_status"]
        if freshness == "stale":
            response["revision_message"] = "This run tested an older revision. It does not validate the current revision."
        elif freshness == "unknown":
            response["revision_message"] = "The current revision could not be verified. Do not treat this result as current."
        return response

    def get_test_status(self, run_id):
        return self._query(run_id, include_output=False)

    def get_test_result(self, run_id):
        return self._query(run_id, include_output=True)

    def cancel_test_run(self, run_id):
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise WorkspaceError("test_run_missing")
            if run.result is None and not run.cancel.is_set():
                self._record("cancel_test_run", run.revision)
                run.cancel.set()
            return run.status()

    def close(self):
        with self._lock:
            if self._closing:
                return
            self._closing = True
            for run in self._runs.values():
                if run.result is None:
                    run.cancel.set()
        self._pool.shutdown(wait=True)
