"""Run an exact, reviewed fiction fixture on Windows. This worker is not a sandbox."""

import ctypes as c
import os
import threading
import time
import uuid
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import winfs
from .gitworker import JobLimits, JobRunError, run_bounded
from .runtime_environments import describe_environment, lease_environment
from .task_storage import canonical_parts, digest, directory_entries
from .test_profiles import UNITTEST_ARGS, snapshot_digest
from .workspace import MAX_FILE_BYTES, Workspace, WorkspaceError

LOCK_NAME = ".gcb-tests.lock"
SUITE_NAME = "test_inventory.py"
INTERPRETER_LIMIT = 8 * 1024 * 1024
FILE_DISPOSITION_INFORMATION = 13


@dataclass(frozen=True)
class WorkerResult:
    state: str
    exit_code: int | None = None
    output: bytes = b""
    output_truncated: bool = False
    environment_id: str | None = None


@contextmanager
def _verified_interpreter(interpreter, expected_sha256):
    path = Path(interpreter)
    if not path.is_absolute() or path.name.casefold() != "python.exe":
        raise OSError("interpreter denied")
    with Workspace(path.parent) as workspace:
        with workspace.open_parts((path.name,), directory=False) as (handle, _, entry):
            if not 0 < entry.size <= INTERPRETER_LIMIT:
                raise OSError("interpreter denied")
            raw = winfs.read_bytes(handle, entry.size + 1)
            if len(raw) != entry.size or digest(raw) != expected_sha256:
                raise OSError("interpreter denied")
            yield str(path)


def _delete_known(parent, parent_name, name, directory, identity):
    """Close a verified delete-pending handle for only the file or directory we created."""
    access = winfs.DELETE | winfs.SYNCHRONIZE | winfs.FILE_READ_ATTRIBUTES
    with winfs._child(parent, parent_name, name, directory, access=access, share=0,
                      disposition=winfs.FILE_OPEN) as (handle, _, current):
        if current.identity != identity:
            raise OSError("test staging entry changed")
        delete = c.c_ubyte(1)
        io = winfs.IOStatus()
        status = winfs.set_information(handle, c.byref(io), c.byref(delete), c.sizeof(delete),
                                       FILE_DISPOSITION_INFORMATION)
        if status != 0:
            raise c.WinError(winfs.dos_error(status))


class ReviewedWorker:
    """Execute only an exact approved snapshot and a separately pinned unittest suite."""

    def __init__(self, scratch_dir, reviewed_snapshots, suite_source, suite_sha256):
        self._approved = frozenset(reviewed_snapshots)
        self._mutex = threading.Lock()
        self._closed = False
        with Workspace(suite_source.parent) as suite_parent:
            self._suite = suite_parent.raw((suite_source.name,), limit=MAX_FILE_BYTES)
        if digest(self._suite) != suite_sha256:
            raise OSError("reviewed test suite changed")
        with ExitStack() as startup:
            self._scratch = startup.enter_context(Workspace(scratch_dir))
            with self._scratch.open_parts((), directory=True) as (parent, parent_name, _):
                if self._scratch_is_empty():
                    winfs.write_new_child(parent, parent_name, LOCK_NAME, b"")
                self._verify_scratch_layout()
                startup.enter_context(winfs.open_child(parent, parent_name, LOCK_NAME, False, exclusive=True))
            self._handles = startup.pop_all()

    def _scratch_is_empty(self):
        with ExitStack() as entries:
            stream = self._scratch.names(())
            entries.callback(stream.close)
            return next(stream, None) is None

    def _verify_scratch_layout(self):
        with ExitStack() as entries:
            stream = self._scratch.names(())
            entries.callback(stream.close)
            first = next(stream, None)
            if (first is None or first[0] != LOCK_NAME or first[1] & (winfs.UNSAFE_ATTRIBUTES | winfs.DIRECTORY)
                    or next(stream, None) is not None):
                raise OSError("test scratch has residual files")

    def close(self):
        with self._mutex:
            if not self._closed:
                self._closed = True
                self._handles.close()

    def run(self, profile, files, cancel_event, *, environment=None):
        with self._mutex:
            if self._closed:
                return WorkerResult("worker_error")
            snapshot = dict(files)
            if snapshot_digest(snapshot) not in self._approved:
                return WorkerResult("unreviewed_snapshot")
            if cancel_event.is_set():
                return WorkerResult("cancelled")
            try:
                self._verify_scratch_layout()
                registered = getattr(profile, "environment", None)
                if environment is not None and environment != registered:
                    return WorkerResult("worker_error")
                active = registered or describe_environment(profile.interpreter, profile.interpreter_sha256)
                with lease_environment(active, profile.interpreter, profile.interpreter_sha256) as interpreter:
                    return self._run_copy(profile, interpreter, snapshot, cancel_event, active.id)
            except (OSError, ValueError, WorkspaceError):
                return WorkerResult("worker_error")

    def _run_copy(self, profile, interpreter, files, cancel_event, environment_id):
        if cancel_event.is_set():
            return WorkerResult("cancelled")
        self._verify_scratch_layout()
        if SUITE_NAME.casefold() in {name.casefold() for name in files}:
            return WorkerResult("worker_error")

        files = files | {SUITE_NAME: self._suite}
        folder = "run-" + uuid.uuid4().hex
        created = {}
        can_remove = True
        attempted = False
        try:
            with ExitStack() as handles:
                parent, parent_name, _ = handles.enter_context(self._scratch.open_parts((), directory=True))
                root = handles.enter_context(winfs.mkdir_child(parent, parent_name, folder))
                created[(folder,)] = (True, root[2].identity)
                work = handles.enter_context(winfs.mkdir_child(*root[:2], "work"))
                created[(folder, "work")] = (True, work[2].identity)
                temp = handles.enter_context(winfs.mkdir_child(*root[:2], "tmp"))
                created[(folder, "tmp")] = (True, temp[2].identity)
                self._populate_copy(handles, work, (folder, "work"), files, created, cancel_event)
                working_copy = self._scratch.root / folder / "work"
                temporary = self._scratch.root / folder / "tmp"
                env = {"SystemRoot": os.environ["SystemRoot"], "TEMP": str(temporary), "TMP": str(temporary)}
                limits = JobLimits(profile.cpu_seconds, profile.memory_bytes, profile.max_processes)
                attempted = True
                result = run_bounded(
                    [interpreter, "-X", f"pycache_prefix={temporary / 'pycache'}", *UNITTEST_ARGS],
                    cwd=working_copy, env=env,
                    deadline=time.monotonic() + profile.timeout_seconds, output_limit=profile.output_bytes,
                    limits=limits, cancel=cancel_event, merge_stderr=True,
                )
            return WorkerResult("completed", *result, environment_id=environment_id)
        except JobRunError as exc:
            can_remove = exc.state != "cleanup_error"
            return WorkerResult(exc.state, output=exc.output, output_truncated=exc.state == "output_limit",
                                environment_id=environment_id if attempted else None)
        finally:
            if can_remove:
                self._clean_copy(created)

    @staticmethod
    def _populate_copy(handles, root, folder, files, created, cancel_event):
        directories = {(): root}
        for path, raw in files.items():
            if cancel_event.is_set():
                raise JobRunError("cancelled")
            parts = canonical_parts(path)
            for depth, name in enumerate(parts[:-1]):
                prefix = parts[:depth + 1]
                if prefix not in directories:
                    parent, parent_name, _ = directories[parts[:depth]]
                    child = handles.enter_context(winfs.mkdir_child(parent, parent_name, name))
                    directories[prefix] = child
                    created[folder + prefix] = (True, child[2].identity)
            parent, parent_name, _ = directories[parts[:-1]]
            wrote = winfs.write_new_child(parent, parent_name, parts[-1], raw)
            created[folder + parts] = (False, wrote.identity)
            handle, _, pinned = handles.enter_context(winfs.open_child(parent, parent_name, parts[-1], False))
            if pinned.identity != wrote.identity or pinned.size != len(raw):
                raise OSError("test staging file changed")
            if winfs.read_bytes(handle, pinned.size + 1) != raw:
                raise OSError("test staging file changed")

        for directory, expected in directory_entries(files).items():
            current = {name: attributes for name, attributes in winfs.entries(directories[directory][0])}
            if current.keys() != expected.keys() or any(
                attributes & winfs.UNSAFE_ATTRIBUTES or bool(attributes & winfs.DIRECTORY) != expected[name]
                for name, attributes in current.items()
            ):
                raise OSError("test staging inventory changed")

    def _clean_copy(self, created):
        for parts in reversed(created):
            directory, identity = created[parts]
            with self._scratch.open_parts(parts[:-1], directory=True) as (parent, parent_name, actual):
                if len(parts) > 1 and actual.identity != created[parts[:-1]][1]:
                    raise OSError("test staging directory changed")
                _delete_known(parent, parent_name, parts[-1], directory, identity)
