"""A project revision is a UTF-8 file tree. A null entry is a real directory."""
import io
import stat
import zipfile
import zlib

from . import capacity
from .config import TaskLimits
from .edits import checked_text, unique_match
from .errors import WorkspaceError
from .task_storage import TaskStore, canonical_parts
from .workspace import PROJECT_FILE_BYTES, safe_text

LIMITS = TaskLimits(max_files=capacity.ENTRIES, max_bytes=capacity.TEXT, max_new_files=capacity.ENTRIES,
                    max_revisions=256, max_changed_bytes=capacity.TEXT)
ZIP_LIMIT = capacity.SOURCE_ZIP
OMITTED = {".git", ".venv", "venv", "__pycache__", "node_modules", "build", "dist",
           ".deps", ".npm", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".idea", ".vscode"}


def omit_entry(name):
    lower = name.casefold()
    return lower in OMITTED or lower == ".env" or lower.startswith(".env.") or lower.endswith((".pyc", ".pyo"))


def _check_entry(tree, name, parts, seen):
    folded = name.casefold()
    if folded in seen or any(omit_entry(p) for p in parts):
        raise WorkspaceError("path_denied")
    if len(parts) > 1 and tree.get(name.rsplit("/", 1)[0], False) is not None:
        raise WorkspaceError("path_denied")
    seen.add(folded)


def check_layout(tree):
    if len(tree) > LIMITS.max_files:
        raise WorkspaceError("edit_limit")
    seen = set()
    for name, value in tree.items():
        parts = canonical_parts(name, file=value is not None, project=True)
        _check_entry(tree, name, parts, seen)


class TreeStore(TaskStore):
    schema = 2
    operations = {"task_init", "edit_tree", "rollback_changes"}

    def __init__(self, *args, initial_import=None, **kwargs):
        self.initial_import = initial_import
        super().__init__(*args, **kwargs)

    @classmethod
    def from_archive(cls, root, raw, record):
        # The constructor checks layout and text for the entire decoded base.
        try:
            base, _ = _decode_zip(raw)
        except (zlib.error, NotImplementedError) as exc:
            raise WorkspaceError("task_drift") from exc
        return cls(root, base, record, LIMITS)

    @classmethod
    def discard_initial(cls, parent):
        """Remove a staged initial generation before its only ownership record."""
        from . import linuxfs as fs
        from .attachments import raw_path
        from .task_storage import LOCK_NAME, MAX_RECORD_BYTES, PENDING, digest, encode_record

        entries = dict(fs.entries(parent))
        if entries.get(LOCK_NAME) == 0:
            del entries[LOCK_NAME]
        if not entries:
            return
        name = next((key for key, kind in entries.items() if not kind and
                     (key == cls._filename(0) or PENDING.fullmatch(key))), None)
        if not name:
            raise WorkspaceError("task_drift")
        with fs.open_child(parent, None, name, False) as (fd, _, info):
            if info.size > MAX_RECORD_BYTES:
                raise WorkspaceError("task_drift")
            record = cls.decode_record(fs.read_bytes(fd, info.size), parse_asset=raw_path)
        generation = record["generation"]
        files = record["files"]
        if (record["revision"] != 0 or record["previous"] is not None
                or record["base"] != digest(encode_record(files))
                or name not in (cls._filename(0), "p-" + generation[2:])
                or not entries.items() <= {name: 0, generation: fs.DIRECTORY}.items()):
            raise WorkspaceError("task_drift")
        if generation in entries:
            check_layout(files)
            cls.check_generation_subset(parent, record)
        fs.discard_unpublished(parent, generation, name)

    def opened(self, expected=None):
        """Consume the already checked tree while still holding the catalog lock."""
        if self._broken or self._opened is None:
            return self.current(expected)
        head, tree = self._opened
        self._opened = None
        self._require_revision(head, expected)
        return head, tree

    def commit(self, data, operation, *, target=None, attachments=None, upload_id=None, link_objects=None):
        self._opened = None
        if operation == "task_init" and self.initial_import:
            attachments, upload_id, link_objects = self.initial_import
        if attachments is None and self.revisions:
            attachments = self.revisions[-1].get("attachments", {})
        if attachments:
            from .attachments import validate_layout
            validate_layout(data, attachments, report_blockers=operation == "edit_tree")
        budget = sum(len(v) for v in data.values() if v) + 8192 * len(data)
        with capacity.reserve(self.workspace.root, budget, minimum_free=capacity.RESERVE + self.limits.max_bytes):
            prepare = (lambda: link_objects(self.workspace.root.parent / "blobs")) if link_objects else None
            return super().commit(data, operation, target=target, attachments=attachments,
                                  upload_id=upload_id, prepare=prepare)

    def _validate_paths(self, paths):
        check_layout(paths)

    def _validate_bytes(self, data):
        check_layout(data)
        total = 0
        for path, raw in data.items():
            if raw is not None:
                if len(raw) > PROJECT_FILE_BYTES:
                    raise WorkspaceError("file_too_large")
                total += len(raw)
                # Disk reads and publication digests are still checked for every file.
                if data is self.base or raw != self.base.get(path):
                    safe_text(raw)
        if total > self.limits.max_bytes:
            raise WorkspaceError("edit_limit")


def _decode_zip(raw):
    if len(raw) > ZIP_LIMIT:
        raise WorkspaceError("edit_limit")
    tree, entries = {}, set()
    omitted = 0
    total = 0
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
        if len(members) > max(2048, capacity.ENTRIES):
            raise WorkspaceError("edit_limit")
        for item in members:
            directory = item.is_dir()
            path = item.filename.removesuffix("/")
            parts = path.split("/")
            if (item.orig_filename != item.filename or "\\" in path or ":" in path
                    or any(p in ("", ".", "..") for p in parts)):
                raise WorkspaceError("path_denied")
            if any(omit_entry(part) for part in parts):
                omitted += 1
                continue
            try:
                canonical_parts(path, file=not directory, project=True)
            except WorkspaceError as exc:
                raise ValueError(f"Unsupported project path: {path!r}") from exc
            kind = stat.S_IFMT(item.external_attr >> 16)
            if (path in entries or kind not in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                    or item.flag_bits & 1 or directory and item.file_size):
                raise WorkspaceError("path_denied")
            entries.add(path)
            total += item.file_size
            if item.file_size > PROJECT_FILE_BYTES or total > LIMITS.max_bytes:
                raise WorkspaceError("edit_limit")
            for i in range(1, len(parts)):
                tree.setdefault("/".join(parts[:i]), None)
            if directory:
                tree.setdefault(path, None)
            else:
                tree[path] = archive.read(item)
            if len(tree) > LIMITS.max_files:
                raise WorkspaceError("edit_limit")
    return tree, omitted


def read_zip(raw):
    tree, omitted = _decode_zip(raw)
    check_layout(tree)
    for path, content in tree.items():
        if content is not None:
            try:
                safe_text(content)
            except WorkspaceError as exc:
                raise ValueError(f"Unsupported project content in {path!r}: {exc}") from exc
    return tree, omitted


def project_zip(tree):
    out = io.BytesIO()
    write_project_zip(tree, out)
    return out.getvalue()


def write_project_zip(tree, out):
    with zipfile.ZipFile(out, "w") as archive:
        for path, raw in sorted(tree.items()):
            name = path + "/" if raw is None else path
            info = zipfile.ZipInfo(name)
            info.create_system = 3
            info.external_attr = ((stat.S_IFDIR | 0o755) if raw is None else (stat.S_IFREG | 0o644)) << 16
            archive.writestr(info, raw or b"", compress_type=zipfile.ZIP_DEFLATED)


def apply_edits(tree, operations, attachments=None):
    """Validate and edit a disposable in-memory copy. Publish only after all operations succeed."""
    fields = {"mkdir": set(), "write": {"content"}, "move": {"to"}, "delete": set(),
              "replace": {"old", "content"}}
    if not 1 <= len(operations) <= 64:
        raise WorkspaceError("edit_limit")
    seen = None
    for index, op in enumerate(operations):
        action, path = op.get("op"), op.get("path")
        if action not in fields or set(op) != {"op", "path"} | fields[action]:
            raise WorkspaceError("invalid_arguments", hint="edit_fields")
        if action in ("move", "delete") and path not in tree:
            raise WorkspaceError("path_missing")
        simple = action in ("write", "replace")
        parts = canonical_parts(path, file=simple or tree.get(path) is not None, project=True)
        if action == "mkdir":
            if path in tree:
                raise WorkspaceError("edit_conflict")
            tree[path] = None
        elif action == "write":
            if path in tree and tree[path] is None:
                raise WorkspaceError("edit_conflict", hint="path_type")
            value = checked_text(op["content"], limit=PROJECT_FILE_BYTES)
            if path not in tree:
                if seen is None:
                    seen = {name.casefold() for name in tree}
                for depth in range(1, len(parts) + 1):
                    name = "/".join(parts[:depth])
                    if name in tree:
                        continue
                    if len(tree) >= LIMITS.max_files:
                        raise WorkspaceError("edit_limit")
                    _check_entry(tree, name, parts[:depth], seen)
                    if name != path:
                        tree[name] = None
            tree[path] = value
        elif action == "replace":
            before, old = tree.get(path), checked_text(op["old"], limit=PROJECT_FILE_BYTES)
            if before is None:
                raise WorkspaceError("edit_conflict", hint="match_missing")
            position = unique_match(before, old)
            new = checked_text(op["content"], limit=PROJECT_FILE_BYTES)
            tree[path] = before[:position] + new + before[position + len(old):]
        else:
            subtree = [p for p in tree if p == path or p.startswith(path + "/")]
            if action == "move":
                dest = op["to"]
                canonical_parts(dest, file=tree[path] is not None, project=True)
                if dest in tree or dest.startswith(path + "/"):
                    raise WorkspaceError("edit_conflict")
                if attachments and tree[path] is None:
                    # Only exported assets belong to this subtree. Independent
                    # inputs with the same prefix retain their paths and privacy.
                    for name in list(attachments):
                        if name.startswith(path + "/") and attachments[name]["relative"]:
                            target = dest + name[len(path):]
                            if target in attachments:
                                raise WorkspaceError("edit_conflict", hint="asset_target")
                            attachments[target] = attachments.pop(name)
                for p in subtree:
                    tree[dest + p[len(path):]] = tree.pop(p)
            else:
                for p in subtree:
                    del tree[p]
        # New files are checked incrementally. Structural changes invalidate the index.
        if not simple or index == len(operations) - 1:
            check_layout(tree)
            seen = None
