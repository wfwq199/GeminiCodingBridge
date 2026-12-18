"""Private workspace generations with an append-only, atomically published revision record."""

import hashlib
import json
import os
import re
import threading
import uuid
from contextlib import ExitStack, contextmanager
from functools import lru_cache
from pathlib import Path

from . import capacity
from .config import TaskLimits
from .workspace import fs
from .publication import Publication, SHA256
from .workspace import MAX_FILE_BYTES, Workspace, WorkspaceError, parse_path, safe_text, visible_component

MAX_TASK_FILES = TaskLimits.max_files
MAX_TASK_BYTES = TaskLimits.max_bytes
MAX_ORPHAN_ENTRIES = 4

MAX_RECORD_BYTES = (8 if capacity.ENABLED else 2) * 1024 * 1024
LOCK_NAME = ".gcb-task.lock"
JOURNAL = re.compile(r"r-([0-9]{4})\.json")
GENERATION = re.compile(r"g-[0-9a-f]{32}")
PENDING = re.compile(r"p-[0-9a-f]{32}")
OPERATIONS = {"task_init", "apply_patch", "create_file", "replace_text", "rollback_changes"}
RECORD_FIELDS = {"schema", "revision", "base", "previous", "generation", "operation", "target", "files"}


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode_record(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


def canonical_parts(path, *, file=True, project=False):
    if not isinstance(path, str):
        raise WorkspaceError("path_denied")
    parts = parse_path(path, file=file, project=project)
    if "/".join(parts) != path:
        raise WorkspaceError("path_denied")
    return parts


def directory_entries(paths, *, project=False):
    """Map each directory to its precise expected children and their types."""
    result = {(): {}}
    for path, value in paths.items():
        parts = canonical_parts(path, file=value is not None, project=project)
        parent = ()
        for part in parts[:-1]:
            result[parent][part] = True
            parent += (part,)
            result.setdefault(parent, {})
        result[parent][parts[-1]] = value is None
        if value is None:
            result.setdefault(parts, {})
    return result


class _ProjectJournal:
    """Keep only the current project tree and a verified index while the lock is held."""

    def __init__(self, workspace):
        self.workspace = workspace
        self.headers = []
        self.head = None

    def __len__(self):
        return len(self.headers)

    def append(self, record, sha256):
        header = {key: record[key] for key in ("revision", "generation", "operation", "target")}
        header["sha256"] = sha256
        self.headers.append(header)
        self.head = record

    def same_file_layout(self, files):
        # Project path rules depend on names and file/directory kinds, never file hashes.
        if self.head is None:
            return False
        prior = self.head["files"]
        return (files.keys() == prior.keys()
                and all((value is None) == (prior[name] is None) for name, value in files.items()))

    def __getitem__(self, index):
        header = self.headers[index]
        if header is self.headers[-1]:
            return self.head
        # These exact bytes already passed the full schema, layout and chain checks.
        try:
            name = TaskStore._filename(header["revision"])
            raw = self.workspace.raw((name,), limit=MAX_RECORD_BYTES)
        except (OSError, WorkspaceError):
            raise WorkspaceError("task_drift") from None
        if digest(raw) != header["sha256"]:
            raise WorkspaceError("task_drift")
        return json.loads(raw)


class TaskStore:
    schema = 1
    operations = OPERATIONS

    def __init__(self, root, base, record, limits=None, *, protected_files=()):
        self.protected_files = tuple(protected_files)
        self.limits = limits or TaskLimits()
        self.base = dict(base)
        self.base_hashes = self._hashes(base)
        self.base_id = digest(encode_record(self.base_hashes))
        if self.schema == 1:
            self.allowed_dirs = frozenset(directory_entries(base))
        self.mutex = threading.RLock()
        self.record = record
        self._handles = ExitStack()
        self._broken = False
        self._validate_bytes(self.base)
        try:
            created = self._create_root(root)
            self.workspace = self._handles.enter_context(Workspace(root))
            with self.workspace.open_parts((), directory=True) as (parent, name, _):
                if created:
                    fs.write_new_child(parent, name, LOCK_NAME, b"")
                self._handles.enter_context(fs.open_child(parent, name, LOCK_NAME, False, exclusive=True))
            self.revisions = self._load_journal()
            if self.revisions:
                verified = self.current()
                if self.schema == 2:
                    self._opened = verified
            else:
                self.commit(base, "task_init")
        except (OSError, ValueError, WorkspaceError) as exc:
            self.close()
            if isinstance(exc, WorkspaceError):
                raise
            raise WorkspaceError("task_storage") from None
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _create_root(root):
        root = Path(root)
        if not root.is_absolute() or not visible_component(root.name):
            raise WorkspaceError("path_denied")
        with Workspace(root.parent) as parent_workspace:
            with parent_workspace.open_parts((), directory=True) as (parent, name, _):
                try:
                    with fs.mkdir_child(parent, name, root.name):
                        return True
                except FileExistsError:
                    return False

    def close(self):
        with self.mutex:
            self._broken = True
            self._opened = None
            self._handles.close()

    @staticmethod
    def _hashes(data):
        return {path: digest(raw) if raw is not None else None for path, raw in data.items()}

    def _validate_paths(self, paths):
        if (len(paths) > self.limits.max_files or self.base.keys() - paths.keys()
                or len(paths.keys() - self.base.keys()) > self.limits.max_new_files):
            raise WorkspaceError("edit_limit")
        seen = set()
        for path in paths:
            parts = canonical_parts(path)
            folded = path.casefold()
            if parts[:-1] not in self.allowed_dirs or folded in seen or parts in self.allowed_dirs:
                raise WorkspaceError("path_denied")
            seen.add(folded)

    def _validate_bytes(self, data):
        if any(name not in self.base or data.get(name) != self.base[name] for name in self.protected_files):
            raise WorkspaceError("path_denied")
        self._validate_paths(data)
        size = 0
        changed = 0
        for path, raw in data.items():
            if len(raw) > MAX_FILE_BYTES:
                raise WorkspaceError("file_too_large")
            safe_text(raw)
            size += len(raw)
            if raw != self.base.get(path):
                changed += len(raw)
        if size > self.limits.max_bytes or changed > self.limits.max_changed_bytes:
            raise WorkspaceError("edit_limit")

    def _layout(self):
        journals, generations, pending = set(), set(), set()
        lease = False
        for name, attributes in self.workspace.names(()):
            directory = bool(attributes & fs.DIRECTORY)
            if attributes & fs.UNSAFE_ATTRIBUTES:
                raise WorkspaceError("task_drift")
            if name == LOCK_NAME and not directory:
                lease = True
            elif JOURNAL.fullmatch(name) and not directory:
                journals.add(name)
            elif GENERATION.fullmatch(name) and directory:
                generations.add(name)
            elif PENDING.fullmatch(name) and not directory:
                pending.add(name)
            else:
                raise WorkspaceError("task_drift")
            if len(journals) + len(generations) + len(pending) > 2 * (self.limits.max_revisions + 1) + MAX_ORPHAN_ENTRIES:
                raise WorkspaceError("edit_limit")
        if not lease:
            raise WorkspaceError("task_drift")
        return journals, generations, pending

    @staticmethod
    def _filename(revision):
        return f"r-{revision:04d}.json"

    def _headers(self, records):
        return records.headers if self.schema == 2 else records

    def _append_record(self, records, item, raw):
        sha256 = digest(raw)
        if self.schema == 2:
            records.append(item, sha256)
        else:
            records.append(item)
        return sha256

    def _load_journal(self):
        journals, generations, _ = self._layout()
        if self.schema == 2:
            from .attachments import raw_path, validate_layout
            # Names recur across revisions. Never reuse checks across store opens.
            parse_asset = lru_cache(maxsize=capacity.ENTRIES)(raw_path)
            records = _ProjectJournal(self.workspace)
        else:
            records = []
        used_generations = set()
        previous = None
        for index, filename in enumerate(sorted(journals)):
            raw = self.workspace.raw((filename,), limit=MAX_RECORD_BYTES)
            try:
                item = json.loads(raw)
                generation = item["generation"]
                operation = item["operation"]
                target = item["target"]
                files = item["files"]
                if not isinstance(files, dict):
                    raise WorkspaceError("task_drift")
                extra = {"attachments"} if self.schema == 2 and "attachments" in item else set()
                if "upload_id" in item and self.schema == 2:
                    if not re.fullmatch("[0-9a-f]{32}", item["upload_id"]):
                        raise WorkspaceError("task_drift")
                    extra.add("upload_id")
                if "attachments" in extra:
                    validate_layout(files, item["attachments"], parse_path=parse_asset)
                if (item.keys() != RECORD_FIELDS | extra or encode_record(item) != raw
                        or type(item["schema"]) is not int or item["schema"] != self.schema
                        or type(item["revision"]) is not int or item["revision"] != index
                        or filename != self._filename(index) or index > self.limits.max_revisions
                        or item["base"] != self.base_id
                        or item["previous"] != previous
                        or generation not in generations or generation in used_generations
                        or operation not in self.operations or (operation == "task_init") != (index == 0)
                        or (index == 0 and files != self.base_hashes)
                        or any(not isinstance(value, str) or not SHA256.fullmatch(value)
                               for value in files.values() if self.schema == 1 or value is not None)):
                    raise WorkspaceError("task_drift")
                if operation == "rollback_changes":
                    if type(target) is not int or not 0 <= target < index:
                        raise WorkspaceError("task_drift")
                    restored = records[target]
                    if files != restored["files"] or item.get("attachments") != restored.get("attachments"):
                        raise WorkspaceError("task_drift")
                elif target is not None:
                    raise WorkspaceError("task_drift")
                if self.schema != 2 or not records.same_file_layout(files):
                    self._validate_paths(files)
            except (ValueError, TypeError, KeyError, RecursionError, UnicodeError):
                raise WorkspaceError("task_drift") from None
            previous = self._append_record(records, item, raw)
            used_generations.add(generation)
        return records

    def _check_head(self, *, staging=()):
        if self._broken:
            raise WorkspaceError("task_storage")
        journals, generations, pending = self._layout()
        if any(name in generations or name in pending for name in staging):
            raise WorkspaceError("task_storage")
        headers = self._headers(self.revisions)
        committed = {r["generation"] for r in headers}
        if (journals != {self._filename(r["revision"]) for r in headers}
                or not committed.issubset(generations)):
            raise WorkspaceError("task_drift")
        if self.revisions:
            head = self.revisions[-1]
            if self.workspace.raw((self._filename(head["revision"]),), limit=MAX_RECORD_BYTES) != encode_record(head):
                raise WorkspaceError("task_drift")
        return len(generations - committed) + len(pending)

    @contextmanager
    def view(self, revision):
        publication = Publication({
            canonical_parts(path, project=self.schema == 2): sha
            for path, sha in sorted(revision["files"].items()) if sha is not None
        }, {})
        with Workspace(self.workspace.root / revision["generation"], publication, project=self.schema == 2) as view:
            yield view

    def read_revision(self, revision):
        try:
            raw = self.workspace.raw((self._filename(revision["revision"]),), limit=MAX_RECORD_BYTES)
        except WorkspaceError:
            raise WorkspaceError("task_drift") from None
        if raw != encode_record(revision):
            raise WorkspaceError("task_drift")
        return self._read_generation(revision)

    def _read_generation(self, revision):
        try:
            with self.view(revision) as view:
                for directory, expected in directory_entries(revision["files"], project=self.schema == 2).items():
                    seen = set()
                    for name, attributes in view.names(directory):
                        if (name not in expected or attributes & fs.UNSAFE_ATTRIBUTES
                                or bool(attributes & fs.DIRECTORY) != expected[name]):
                            raise WorkspaceError("task_drift")
                        seen.add(name)
                    if seen != expected.keys():
                        raise WorkspaceError("task_drift")
                data = {}
                total = 0
                for path in revision["files"]:
                    if revision["files"][path] is None:
                        data[path] = None
                        continue
                    raw = view.published_raw(canonical_parts(path, project=self.schema == 2))
                    total += len(raw)
                    if total > self.limits.max_bytes:
                        raise WorkspaceError("task_drift")
                    data[path] = raw
                self._validate_bytes(data)
                return data
        except (OSError, WorkspaceError):
            raise WorkspaceError("task_drift") from None

    @staticmethod
    def _require_revision(head, expected):
        if expected is not None and (type(expected) is not int or expected != head["revision"]):
            raise WorkspaceError("edit_conflict", hint="revision")

    def current(self, expected=None):
        self._check_head()
        head = self.revisions[-1]
        self._require_revision(head, expected)
        return head, self._read_generation(head)

    def _write_generation(self, parent, parent_name, generation, data):
        layout = directory_entries(data, project=self.schema == 2)

        def write(directory, prefix):
            handle, name, _ = directory
            for leaf, is_dir in layout[prefix].items():
                parts = prefix + (leaf,)
                if is_dir:
                    with fs.mkdir_child(handle, name, leaf) as child:
                        write(child, parts)
                else:
                    fs.write_new_child(handle, name, leaf, data["/".join(parts)])

        with fs.mkdir_child(parent, parent_name, generation) as root:
            write(root, ())


    def commit(self, data, operation, *, target=None, attachments=None, upload_id=None):
        self._validate_bytes(data)
        generation, pending = "g-" + uuid.uuid4().hex, "p-" + uuid.uuid4().hex
        orphan_count = self._check_head(staging=(generation, pending))
        index = len(self.revisions)
        if index > self.limits.max_revisions or orphan_count >= MAX_ORPHAN_ENTRIES - 1:
            raise WorkspaceError("edit_limit")
        record = {
            "schema": self.schema, "revision": index, "base": self.base_id,
            "previous": digest(encode_record(self.revisions[-1])) if self.revisions else None,
            "generation": generation, "operation": operation, "target": target,
            "files": self._hashes(data),
        }
        if upload_id is not None:
            record["upload_id"] = upload_id
        if attachments:
            record["attachments"] = attachments
        if (self.revisions and record["files"] == self.revisions[-1]["files"]
                and not upload_id and record.get("attachments") == self.revisions[-1].get("attachments")):
            raise WorkspaceError("edit_conflict")
        payload = encode_record(record)
        if len(payload) > MAX_RECORD_BYTES:
            raise WorkspaceError("edit_limit")
        try:
            self.record(operation, index)
        except OSError:
            raise WorkspaceError("audit_unavailable") from None

        try:
            with self.workspace.open_parts((), directory=True) as (parent, name, _):
                self._write_generation(parent, name, record["generation"], data)
                self._read_generation(record)
                if self.revisions:
                    self.current()
                fs.write_new_child(parent, name, pending, payload, publish_as=self._filename(index))
        except (OSError, WorkspaceError) as exc:
            # A failed directory sync can leave a published revision. Check the chain first.
            if self._recover_commit(record, pending):
                return record
            if isinstance(exc, WorkspaceError):
                raise
            raise WorkspaceError("task_storage") from None
        self._append_record(self.revisions, record, payload)
        return record

    def _recover_commit(self, expected, pending):
        try:
            recovered = self._load_journal()
            before = self._headers(self.revisions)
            after = self._headers(recovered)
            if after == before:
                # Only this attempt's names, verified absent under the same exclusive lock.
                if os.name == "posix":
                    with self.workspace.open_parts((), directory=True) as (parent, _, _):
                        fs.discard_unpublished(parent, expected["generation"], pending)
                return False
            if len(after) != len(before) + 1 or after[:-1] != before or recovered[-1] != expected:
                raise WorkspaceError("task_drift")
            self.read_revision(expected)
            if os.name == "posix":
                with self.workspace.open_parts((), directory=True) as (parent, _, _):
                    os.fsync(parent)
            self.revisions = recovered
            return True
        except (OSError, WorkspaceError):
            self._broken = True
            raise WorkspaceError("task_storage") from None
