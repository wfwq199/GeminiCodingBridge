"""Version-bound editing operations for a single local task."""

import difflib
import hmac
import secrets

from .patches import PatchError, apply_unified_patch
from .task_storage import TaskStore, canonical_parts, digest
from .workspace import MAX_FILE_BYTES, MAX_OUTPUT_BYTES, WorkspaceError, clip_utf8, safe_text

MAX_DIFF_LINES = 2000


def checked_text(text, *, limit=MAX_FILE_BYTES):
    try:
        raw = text.encode("utf-8")
    except UnicodeError:
        raise WorkspaceError("text_denied") from None
    if len(raw) > limit:
        raise WorkspaceError("file_too_large")
    safe_text(raw)
    return raw


def unique_match(body, old):
    position = body.find(old)
    if not old or position < 0:
        raise WorkspaceError("edit_conflict", hint="match_missing")
    if body.find(old, position + 1) >= 0:
        raise WorkspaceError("edit_conflict", hint="match_multiple")
    return position


def describe_changes(before, after, *, cursor=0):
    changes = []
    remaining = MAX_OUTPUT_BYTES
    truncated = False
    paths = sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path))
    for path in paths[cursor:]:
        old, new = before.get(path), after.get(path)
        remaining -= len(path.encode("utf-8")) + 300
        if remaining <= 0:
            truncated = True
            break
        old_lines = safe_text(old or b"").splitlines(keepends=True)
        new_lines = safe_text(new or b"").splitlines(keepends=True)
        lines = []
        clipped = max(len(old_lines), len(new_lines)) > MAX_DIFF_LINES
        if not clipped:
            for line in difflib.unified_diff(old_lines, new_lines,
                                             fromfile=f"a/{path}" if old is not None else "/dev/null",
                                             tofile=f"b/{path}" if new is not None else "/dev/null"):
                if not line.endswith("\n"):
                    line += "\n\\ No newline at end of file\n"
                fragment, clipped = clip_utf8(line, remaining)
                lines.append(fragment)
                remaining -= len(fragment.encode("utf-8"))
                if clipped:
                    break
        changes.append({
            "path": path, "kind": "added" if old is None else "removed" if new is None else "modified",
            "base_sha256": digest(old) if old is not None else None, "sha256": digest(new) if new is not None else None,
            "diff": "".join(lines), "diff_truncated": clipped,
        })
        truncated |= clipped
    position = cursor + len(changes)
    return {"changes": changes, "truncated": truncated,
            "next_cursor": position if position < len(paths) else None}


class EditTask:
    def __init__(self, root, base, record, limits=None, *, protected_files=()):
        self.store = TaskStore(root, base, record, limits, protected_files=protected_files)
        self._preview_key = secrets.token_bytes(32)

    def close(self):
        self.store.close()

    def _view(self, operation, *args):
        with self.store.mutex:
            head, _ = self.store.current()
            with self.store.view(head) as view:
                result = getattr(view, operation)(*args)
            result["revision"] = head["revision"]
            return result

    def get_workspace_info(self):
        with self.store.mutex:
            revision, _ = self.store.current()
            return {"revision": revision["revision"], "base_id": self.store.base_id,
                    "operation": revision["operation"]}

    def get_file_info(self, path):
        canonical_parts(path)
        with self.store.mutex:
            head, data = self.store.current()
            if path not in data:
                raise WorkspaceError("path_denied")
            return {"path": path, "size_bytes": len(data[path]), "revision": head["revision"],
                    "sha256": head["files"][path], "base_sha256": self.store.base_hashes.get(path)}

    def list_files(self, path, limit):
        return self._view("list_files", path, limit)

    def read_file(self, path, start_line, max_lines):
        return self._view("read_file", path, start_line, max_lines)

    def search_code(self, query, path, limit):
        return self._view("search_code", query, path, limit)

    def _patch(self, patch, data):
        try:
            changed = apply_unified_patch(patch, data)
            if any(path in changed for path in self.store.protected_files):
                raise WorkspaceError("path_denied")
            return changed
        except PatchError as exc:
            raise WorkspaceError(exc.code) from None

    def _preview_id(self, patch, head):
        # Include the exact approved patch and the committed generation, which binds all input files.
        binding = f'{self.store.base_id}:{head["generation"]}:{head["revision"]}:'.encode("ascii")
        return hmac.digest(self._preview_key, binding + patch.encode("utf-8"), "sha256").hex()

    def preview_patch(self, patch, expected_revision):
        with self.store.mutex:
            head, data = self.store.current(expected_revision)
            changed = self._patch(patch, data)
            self.store._validate_bytes(data | changed)
            result = describe_changes({path: data[path] for path in changed}, changed)
            return {"revision": head["revision"], "preview_id": self._preview_id(patch, head), **result}

    def apply_patch(self, patch, expected_revision, preview_id):
        with self.store.mutex:
            head, data = self.store.current(expected_revision)
            changed = self._patch(patch, data)
            if not preview_id.isascii() or not hmac.compare_digest(self._preview_id(patch, head), preview_id):
                raise WorkspaceError("edit_conflict")
            record = self.store.commit(data | changed, "apply_patch")
            return {"revision": record["revision"], "paths": sorted(changed)}

    def create_file(self, path, content, expected_revision):
        canonical_parts(path)
        raw = checked_text(content)
        with self.store.mutex:
            _, data = self.store.current(expected_revision)
            if any(name.casefold() == path.casefold() for name in data):
                raise WorkspaceError("edit_conflict")
            record = self.store.commit(data | {path: raw}, "create_file")
            return {"revision": record["revision"], "path": path, "sha256": record["files"][path]}

    def replace_text(self, path, old_text, new_text, expected_revision, expected_sha256):
        canonical_parts(path)
        old = checked_text(old_text)
        new = checked_text(new_text)
        if not old:
            raise WorkspaceError("edit_conflict")
        with self.store.mutex:
            head, data = self.store.current(expected_revision)
            if path not in data:
                raise WorkspaceError("path_denied")
            raw = data[path]
            # Keep a UTF-8 BOM as a file property rather than a target of a text edit.
            bom, body = (raw[:3], raw[3:]) if raw.startswith(b"\xef\xbb\xbf") else (b"", raw)
            if head["files"][path] != expected_sha256:
                raise WorkspaceError("edit_conflict")
            position = unique_match(body, old)
            revised = bom + body[:position] + new + body[position + len(old):]
            record = self.store.commit(data | {path: revised}, "replace_text")
            return {"revision": record["revision"], "path": path, "sha256": record["files"][path]}

    def get_changes(self, cursor=0, *, expected_revision=None, include_history=True):
        with self.store.mutex:
            head, data = self.store.current(expected_revision)
            result = {"revision": head["revision"], "base_id": self.store.base_id,
                      **describe_changes(self.store.base, data, cursor=cursor)}
            if include_history:
                result["history"] = [{"revision": item["revision"], "operation": item["operation"],
                                      "target_revision": item["target"]} for item in self.store.revisions]
            return result

    def rollback_changes(self, target_revision, expected_revision):
        with self.store.mutex:
            head, data = self.store.current(expected_revision)
            if type(target_revision) is not int or not 0 <= target_revision < head["revision"]:
                raise WorkspaceError("edit_conflict")
            restored = self.store.read_revision(self.store.revisions[target_revision])
            changed = set(data) ^ set(restored) | {
                path for path in data.keys() & restored.keys() if data[path] != restored[path]
            }
            record = self.store.commit(restored, "rollback_changes", target=target_revision)
            return {"revision": record["revision"], "target_revision": target_revision, "paths": sorted(changed)}
