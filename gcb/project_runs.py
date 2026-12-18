"""One execution slot with revision-bound, atomically persisted project run receipts."""
import json
import logging
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from . import capacity
from .attachments import clear_worker_view, worker_view
from .config import ACTIVE_RUN_STATES, EXECUTION_RUN_ROOT as STATE
from .errors import WorkspaceError
from .projects import revision_digest
from .linux_job import LinuxJob
from .run_binding import revision_status, snapshot_digest
from .task_storage import digest, encode_record

HISTORY = 24


class ProjectRuns:
    def __init__(self, edit, audit, settings, *, state=None, job=None, projects=None, results=None):
        import fcntl
        from .linuxfs import check_task_parent

        self.edit, self.audit = edit, audit
        self.projects = projects
        self.results = results
        self.state = STATE if state is None else state
        self.job = job or LinuxJob()
        self.inputs = (projects.root / ".worker-input"
                       if projects is not None and self.job.development and capacity.ENABLED else None)
        self.owner = digest(encode_record([settings.issuer_url, settings.allowed_subject,
                                          settings.allowed_client_ids[0],
                                          "projects-v2" if projects is not None else edit.store.base_id]))
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.finished = threading.Event()
        self.finished.set()
        self.active = None
        self.closed = False
        check_task_parent(self.state)
        self.lease = os.open(self.state, os.O_DIRECTORY | os.O_RDONLY)
        try:
            fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.job.startup_stop()
            if self.inputs is not None:
                clear_worker_view(self.inputs)
            self.job.check_isolation(self.inputs)
            history = self.state / "history.json"
            self.rows = json.loads(history.read_bytes()) if history.exists() else []
            for row in self.rows:
                if row["state"] in ACTIVE_RUN_STATES:
                    row.update(state="interrupted", finished_at=time.time())
                    if results is not None and row["action"] == "run_command":
                        try:
                            manifest = results.manifest(row["project"], row["run_id"])
                            if manifest["owner"] == row["owner"]:
                                row.update(manifest["receipt"])
                        except WorkspaceError:
                            row["capture_state"] = "unavailable"
            self.save()
            self.pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="gcb-project")
        except BaseException:
            os.close(self.lease)
            raise

    def save(self):
        path = self.state / "history.pending"
        with path.open("wb") as stream:
            stream.write(encode_record(self.rows))
            stream.flush()
            os.fsync(stream.fileno())
        path.replace(self.state / "history.json")
        os.fsync(self.lease)

    def row(self, run_id, project=None):
        for row in self.rows:
            if (row["run_id"] == run_id and row["owner"] == self.owner
                    and (project is None or project == row["project"])):
                return row
        raise WorkspaceError("run_missing")

    def start(self, action, revision, stdin, key, *, project=None, target=None):
        request = [action, revision, stdin]
        if self.projects is not None:
            request.extend([project, target])
        fingerprint = digest(encode_record(request))
        with self.lock:
            for row in self.rows:
                if row["owner"] == self.owner and row["key"] == key and row["project"] == (project or "b02"):
                    if row["request"] != fingerprint:
                        raise WorkspaceError("idempotency_conflict")
                    return self.get_run(row["run_id"])
            if self.closed:
                raise WorkspaceError("run_unavailable")
            if self.active:
                raise WorkspaceError("run_busy")
            if self.projects is not None:
                head, files, base_id = self.projects.snapshot(project, revision, action, target)
                snapshot = revision_digest(head)
            else:
                with self.edit.store.mutex:
                    head, files = self.edit.store.current(revision)
                    base_id = self.edit.store.base_id
                    snapshot = snapshot_digest(files)
            attachments = head.get("attachments", {})
            if attachments and self.inputs is None:
                raise WorkspaceError("attachments_unavailable")
            run_id = uuid.uuid4().hex
            self.audit.record(action, "run_intent", time.monotonic(), revision=revision)
            row = dict(owner=self.owner, key=key, request=fingerprint, run_id=run_id, project=project or "b02", action=action,
                       revision=head["revision"], base_id=base_id, snapshot_sha256=snapshot,
                       state="starting", exit_code=None, signal=None, stdout="", stderr="",
                       stdout_bytes=0, stderr_bytes=0, stdout_truncated=False, stderr_truncated=False,
                       started_at=time.time(), cancel_requested=False)
            if attachments:
                row["attachments_sha256"] = digest(encode_record(attachments))
            previous_rows = self.rows
            if self.projects is not None:
                if action == "run_command":
                    row["target"] = {k: v for k, v in target.items() if k != "argv"}
                    row["target"].update(program=target["argv"][0][:120], argv_sha256=digest(encode_record(target["argv"])))
                else:
                    row["target"] = target
            others = [r for r in previous_rows if r["project"] != row["project"]]
            recent = [r for r in previous_rows if r["project"] == row["project"]]
            self.rows = others + (recent + [row])[-HISTORY:]
            try:
                self.save()
            except OSError:
                self.rows = previous_rows
                self.closed = True
                raise WorkspaceError("run_unavailable") from None
            try:
                self.active = run_id
                self.cancel.clear()
                self.finished = threading.Event()
                self.pool.submit(self.execute, row, files, stdin, target, attachments)
            except RuntimeError:
                self.closed = True
                self.active = None
                self.finished.set()
                row.update(state="interrupted", finished_at=time.time())
                self.save()
                raise WorkspaceError("run_unavailable") from None
            if self.projects is None:
                return self.get_run(run_id)
            # This first receipt describes acceptance. A later get_run checks the live head.
            return self._receipt(row) | revision_status(row["revision"], head["revision"])

    @staticmethod
    def _receipt(row):
        return {k: v for k, v in row.items() if k not in ("owner", "key", "request")}

    def _clear(self):
        if self.inputs is not None:
            clear_worker_view(self.inputs)
        self.job.clear()

    def execute(self, row, files, stdin, target, attachments):
        with self.lock:
            row["state"] = "running"
        stopped = True
        try:
            if self.inputs is not None:
                worker_view(self.inputs, self.projects.root / row["project"] / "blobs", attachments)
            relative = [name for name, item in attachments.items() if item["relative"]]
            options = {"target": row["target"]} if "target" in row else {}
            if row["action"] == "run_command":
                outcome = self.results.execute(self.job, row, files, stdin, self.cancel, target, relative)
            else:
                outcome = self.job.run(row["action"], files, stdin, self.cancel, relative=relative, **options)
        except Exception as exc:
            logging.error("Project unit failed for run %s (%s)", row["run_id"], type(exc).__name__)
            outcome = {"state": "error", "error": exc.code if isinstance(exc, WorkspaceError) else "worker_failed",
                       "capture_state": "unavailable"}
            try:
                self.job.stop()
            except Exception:
                stopped = False
                with self.lock:
                    self.closed = True
                outcome["error"] = "worker_cleanup_failed"
        with self.lock:
            try:
                if stopped:
                    self._clear()
                row.update(outcome, finished_at=time.time())
                self.save()
            except Exception:
                row.update(state="error", error="receipt_or_cleanup_failed")
                self.closed = True
            finally:
                self.active = None
                self.finished.set()

    def get_run(self, run_id, project=None):
        with self.lock:
            try:
                row = self._receipt(self.row(run_id, project))
            except WorkspaceError:
                if self.results is None or project is None:
                    raise
                try:
                    manifest = self.results.manifest(project, run_id)
                except WorkspaceError:
                    raise WorkspaceError("run_missing") from None
                if manifest["owner"] != self.owner:
                    raise WorkspaceError("run_missing")
                row = manifest["receipt"]
        try:
            current = (self.projects.revision(row["project"]) if self.projects is not None
                       else self.edit.get_workspace_info()["revision"])
        except WorkspaceError:
            current = None
        return row | revision_status(row["revision"], current)

    def completion(self, run_id):
        with self.lock:
            self.row(run_id)
            if self.active == run_id:
                return self.finished
            done = threading.Event()
            done.set()
            return done

    def cancel_run(self, run_id, project=None):
        with self.lock:
            row = self.row(run_id, project)
            if self.active == run_id and not self.cancel.is_set():
                self.audit.record("cancel_run", "run_intent", time.monotonic(), revision=row["revision"])
                row["cancel_requested"] = True
                self.cancel.set()
            return self.get_run(run_id)

    def close(self):
        with self.lock:
            self.closed = True
            self.cancel.set()
        try:
            self.pool.shutdown(wait=True)
            self.job.stop()
            self._clear()
        finally:
            os.close(self.lease)
