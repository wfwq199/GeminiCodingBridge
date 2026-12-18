"""Apply a bounded unified diff to approved in-memory text file bytes."""

import re
from codecs import BOM_UTF8
from collections.abc import Mapping

from .workspace import MAX_FILE_BYTES, WorkspaceError, parse_path, safe_text

MAX_PATCH_BYTES = 32 * 1024
MAX_PATCH_FILES = 8

HUNK = re.compile(r"@@ -([0-9]{1,8})(?:,([0-9]{1,8}))? \+([0-9]{1,8})(?:,([0-9]{1,8}))? @@(?: .*)?")
GIT_INDEX = re.compile(r"index [0-9a-f]{4,64}\.\.[0-9a-f]{4,64}(?: 100(?:644|755))?")
NO_NEWLINE = "\\ No newline at end of file"

MESSAGES = {
    "invalid_patch": "The patch has an unsupported format or exceeds its limits.",
    "patch_conflict": "The patch does not match the current file.",
    "path_denied": "The patch can only modify an approved existing workspace file.",
    "file_too_large": "The patched file exceeds the size limit.",
    "text_denied": "The source or result does not meet the workspace text policy.",
}


class PatchError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(MESSAGES[code])


def _text(raw):
    if len(raw) > MAX_FILE_BYTES:
        raise PatchError("file_too_large")
    try:
        return safe_text(raw)
    except WorkspaceError as exc:
        raise PatchError(exc.code) from None


def _header_path(old, new, git_header):
    old = old.removeprefix("--- ")
    new = new.removeprefix("+++ ")
    prefixed = old.startswith("a/") and new.startswith("b/")
    if prefixed:
        old, new = old[2:], new[2:]
    if old != new or old == "/dev/null":
        raise PatchError("invalid_patch")
    if git_header is not None and (not prefixed or git_header != f"diff --git a/{old} b/{old}"):
        raise PatchError("invalid_patch")
    try:
        canonical = "/".join(parse_path(old, file=True))
    except WorkspaceError:
        raise PatchError("path_denied") from None
    if canonical != old:
        raise PatchError("path_denied")
    return canonical


def _position(start, count):
    start = int(start)
    count = 1 if count is None else int(count)
    if not count:
        return start, count
    if start == 0:
        raise PatchError("invalid_patch")
    return start - 1, count


def _apply_file(lines, cursor, raw):
    text = _text(raw)
    normalized = text.replace("\r\n", "\n")
    uses_crlf = "\r\n" in text
    if "\r" in normalized or (uses_crlf and text.count("\r\n") != normalized.count("\n")):
        raise PatchError("text_denied")
    text_lines = normalized.split("\n")
    source = [line + "\n" for line in text_lines[:-1]]
    if text_lines[-1]:
        source.append(text_lines[-1])

    output = []
    consumed = 0
    previous_start = -1
    while cursor < len(lines) and lines[cursor].startswith("@@ "):
        header = HUNK.fullmatch(lines[cursor])
        if header is None:
            raise PatchError("invalid_patch")
        cursor += 1
        old_start, old_count = _position(*header.group(1, 2))
        new_start, new_count = _position(*header.group(3, 4))
        if old_start <= previous_start or old_start < consumed or not (old_count or new_count):
            raise PatchError("invalid_patch")
        if old_start + old_count > len(source) or new_start != len(output) + old_start - consumed:
            raise PatchError("patch_conflict")
        output.extend(source[consumed:old_start])
        consumed = old_start
        previous_start = old_start

        while old_count or new_count:
            if cursor >= len(lines) or not lines[cursor] or lines[cursor][0] not in " +-":
                raise PatchError("invalid_patch")
            prefix, body = lines[cursor][0], lines[cursor][1:]
            cursor += 1
            if cursor < len(lines) and lines[cursor] == NO_NEWLINE:
                cursor += 1
            else:
                body += "\n"
            if prefix != "+":
                if not old_count:
                    raise PatchError("invalid_patch")
                if body != source[consumed]:
                    raise PatchError("patch_conflict")
                consumed += 1
                old_count -= 1
            if prefix != "-":
                if not new_count:
                    raise PatchError("invalid_patch")
                output.append(body)
                new_count -= 1

    if previous_start == -1:
        raise PatchError("invalid_patch")
    output.extend(source[consumed:])
    if any(not line.endswith("\n") for line in output[:-1]):
        raise PatchError("invalid_patch")
    updated = "".join(output)
    if uses_crlf:
        updated = updated.replace("\n", "\r\n")
    encoded = updated.encode("utf-8")
    if raw.startswith(BOM_UTF8):
        encoded = BOM_UTF8 + encoded
    if encoded == raw:
        raise PatchError("invalid_patch")
    _text(encoded)
    return cursor, encoded


def apply_unified_patch(patch: str, files: Mapping[str, bytes]) -> dict[str, bytes]:
    """Return changed files only. New files are created through the separate write tool."""
    if not patch or len(patch) > MAX_PATCH_BYTES:
        raise PatchError("invalid_patch")
    try:
        patch_bytes = patch.encode("utf-8")
    except UnicodeError:
        raise PatchError("invalid_patch") from None
    if len(patch_bytes) > MAX_PATCH_BYTES:
        raise PatchError("invalid_patch")

    lines = [line.removesuffix("\r") for line in patch.removesuffix("\n").split("\n")]
    if any("\r" in line for line in lines):
        raise PatchError("invalid_patch")
    changed = {}
    cursor = 0
    while cursor < len(lines):
        git_header = None
        if lines[cursor].startswith("diff --git "):
            git_header = lines[cursor]
            cursor += 1
            if cursor < len(lines) and GIT_INDEX.fullmatch(lines[cursor]):
                cursor += 1
        if (cursor + 2 >= len(lines) or not lines[cursor].startswith("--- ")
                or not lines[cursor + 1].startswith("+++ ")):
            raise PatchError("invalid_patch")
        path = _header_path(lines[cursor], lines[cursor + 1], git_header)
        if path in changed or len(changed) >= MAX_PATCH_FILES:
            raise PatchError("invalid_patch")
        if path not in files:
            raise PatchError("path_denied")
        cursor, changed[path] = _apply_file(lines, cursor + 2, files[path])
    return changed
