"""Workspace path policy, resource budgets, and read-only file operations."""

import hashlib
import re
import sys
import time
import unicodedata
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import capacity

if sys.platform == "linux":
    from . import linuxfs as fs
else:
    from . import winfs as fs
from .errors import WorkspaceError

MAX_FILE_BYTES = 256 * 1024
PROJECT_FILE_BYTES = capacity.FILE
MAX_OUTPUT_BYTES = 16 * 1024
MAX_LIST_ENTRIES = 100
MAX_SEARCH_MATCHES = 40
MAX_READ_LINES = 200
MAX_SCANNED_ENTRIES = 1000
MAX_SCANNED_FILES = 200
MAX_SCANNED_BYTES = 4 * 1024 * 1024
MAX_SCAN_SECONDS = 2.0
MAX_PATH_LENGTH = capacity.MAX_PATH_LENGTH
MAX_DEPTH = 16

DEVICES = re.compile(r"^(?:con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(?:\s*\.|$)", re.I)
FORBIDDEN_CHARS = set('<>:"|?*%~')
SOURCE_SUFFIXES = set("""
asm bat c cc cfg clj cmake cpp cs css csv cu dart ex exs go gradle h hpp htm html ini java js json
jsx kt kts lua m md mjs php pl ps1 py pyi r rb rs rst sh sql svelte swift tcl tex toml ts tsx txt
vue xml yaml yml zig
""".split())
SOURCE_NAMES = {"makefile", "dockerfile", "readme", "license", "copying", "cmakelists.txt"}
PRIVATE_SEGMENT = re.compile(
    r"(^|[._ -])(?:secrets?|credentials?|tokens?|passwords?|passwd|keyrings?|private[._ -]?keys?"
    r"|api[._ -]?keys?|service[._ -]?accounts?|client[._ -]?secrets?|auth[._ -]?tokens?"
    r"|oauth|keystores?|certs?|certificates?)(?:[._ -]|$)", re.I,
)
PRIVATE_NAMES = {"node_modules", "__pycache__", "venv", "backup", "personal", "id_rsa", "id_ed25519",
                 "id_ecdsa", "authorized_keys", "known_hosts", "netrc"}
PRIVATE_APPLICATION_DIRS = {".agents", ".antigravity", ".claude", ".codex", ".cursor", ".gemini"}
PRIVATE_CONTENT = re.compile(
    r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)-----"
    r"|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|"
    r"AIza[A-Za-z0-9_-]{35}|ya29\.[A-Za-z0-9_-]{12,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
    r"|\b(?:password|passwd|client[ _-]?secret|api[ _-]?key|access[ _-]?token|refresh[ _-]?token)"
    r"""['"]?\s*[:=]\s*(?:['"][^'"\r\n]{4,}['"]|[^\s'"\[\]{},]{8,})""",
    re.I,
)

def component_valid(name):
    return (
        0 < len(name) <= 255 and name != "." and not name.endswith((".", " "))
        and not any(ch in FORBIDDEN_CHARS or ch in "/\\" or unicodedata.category(ch).startswith("C")
                    for ch in name)
        and not DEVICES.match(name)
    )


def private_component(name):
    return (name.casefold() in PRIVATE_NAMES or PRIVATE_SEGMENT.search(name)
            or PRIVATE_CONTENT.search(name))


def visible_component(name):
    return component_valid(name) and not name.startswith(".") and not private_component(name)


def source_file(name):
    return name.casefold() in SOURCE_NAMES or Path(name).suffix[1:].casefold() in SOURCE_SUFFIXES


PROJECT_METADATA = {".gitignore", ".gitattributes", ".editorconfig"}


def parse_path(path, *, allow_root=False, file=False, project=False):
    if path == "." and allow_root:
        return ()
    parts = tuple(path.replace("\\", "/").split("/"))
    metadata = project and file and parts[-1] in PROJECT_METADATA
    project_source = project and Path(parts[-1]).suffix.lower() in {".cjs", ".cts", ".mts", ".scss", ".sass", ".less", ".svg", ".lock", ".webmanifest"}
    if (len(path) > MAX_PATH_LENGTH or len(parts) > MAX_DEPTH
            or not all(visible_component(part) for part in (parts[:-1] if metadata else parts))
            or ((project or sys.platform == "linux") and any(len(part.encode("utf-8")) > 255 for part in parts))
            or (file and not metadata and not project_source and not source_file(parts[-1]))):
        raise WorkspaceError("path_denied")
    return parts


def safe_text(raw, *, sensitive_error="text_denied"):
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise WorkspaceError("text_denied") from None
    if PRIVATE_CONTENT.search(text):
        raise WorkspaceError(sensitive_error)
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", text):
        raise WorkspaceError("text_denied")
    return text


def clip_utf8(text, limit):
    data = text.encode("utf-8")
    if len(data) <= limit:
        return text, False
    return data[:limit].decode("utf-8", errors="ignore"), True


def read_text(path, text, start_line, max_lines, start_char=0):
    lines = text.splitlines(keepends=True)
    if start_char and (start_line > len(lines) or start_char >= len(lines[start_line - 1])):
        raise WorkspaceError("invalid_arguments", hint="start_char")
    selected = []
    remaining = MAX_OUTPUT_BYTES
    for line in lines[start_line - 1:start_line - 1 + max_lines]:
        if not selected:
            line = line[start_char:]
        fragment, clipped = clip_utf8(line, remaining)
        if clipped and selected:
            break
        if clipped:
            return {"path": path, "start_line": start_line, "content": fragment,
                    "next_line": start_line + 1 if start_line < len(lines) else None,
                    "line_byte_limit_reached": True, "truncated": True}
        selected.append(fragment)
        remaining -= len(fragment.encode("utf-8"))
    next_line = start_line + len(selected)
    has_more = next_line <= len(lines)
    return {"path": path, "start_line": start_line, "next_line": next_line if has_more else None,
            "line_byte_limit_reached": False, "content": "".join(selected), "truncated": has_more}


def search_hit(path, number, line, column):
    offset = max(0, column - 30)
    snippet, clipped = clip_utf8(line[offset:], 240)
    size = len(path.encode("utf-8")) + len(snippet.encode("utf-8")) + 120
    return {"path": path, "line": number, "column": column + 1,
            "snippet": snippet, "snippet_clipped": bool(offset or clipped)}, size


@dataclass
class ScanBudget:
    deadline: float
    entries: int = 0
    files: int = 0
    bytes: int = 0
    truncated: bool = False

    @classmethod
    def start(cls):
        return cls(time.monotonic() + MAX_SCAN_SECONDS)

    def take_entry(self):
        self.entries += 1
        if self.entries > MAX_SCANNED_ENTRIES or time.monotonic() >= self.deadline:
            self.truncated = True
            return False
        return True

    def take_file(self, size):
        self.files += 1
        self.bytes += size
        if self.files > MAX_SCANNED_FILES or self.bytes > MAX_SCANNED_BYTES or time.monotonic() >= self.deadline:
            self.truncated = True
            return False
        return True


class Workspace:
    def __init__(self, root, publication=None, *, project=False):
        self.root = Path(root)
        self.publication = publication
        self.project = project
        parts = self.root.parts
        local_root = self.root.anchor == "/" if sys.platform == "linux" else re.fullmatch(r"[A-Za-z]:\\", self.root.anchor)
        if (not self.root.is_absolute() or not local_root
                or len(parts) < 2 or len(parts) > 32 or not all(component_valid(p) for p in parts[1:])
                or PRIVATE_APPLICATION_DIRS.intersection(part.casefold() for part in parts[1:])):
            raise WorkspaceError("path_denied")
        self._handles = ExitStack()
        with ExitStack() as startup:
            try:
                root_node = startup.enter_context(fs.open_volume(self.root.drive))
                for part in parts[1:]:
                    parent = root_node
                    root_node = startup.enter_context(fs.open_ancestor(*parent[:2], part))
            except FileNotFoundError:
                raise WorkspaceError("path_missing") from None
            except OSError:
                raise WorkspaceError("path_denied") from None
            self._parent = parent
            self._root = root_node
            self._handles = startup.pop_all()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self._root = None
        self._handles.close()

    @contextmanager
    def open_parts(self, parts, *, directory, data=True):
        """Parts must come from the public parser, verified enumeration, or fixed Git metadata names."""
        if self._root is None:
            raise WorkspaceError("path_denied")
        with ExitStack() as stack:
            try:
                # A new handle has its own directory enumeration cursor. The service retains
                # the original root and ancestor handles without sharing delete access.
                handle, name, entry = stack.enter_context(
                    fs.open_ancestor(*self._parent[:2], self.root.name)
                )
                if entry.identity != self._root[2].identity:
                    raise WorkspaceError("path_denied")
                for i, part in enumerate(parts):
                    is_dir = directory or i < len(parts) - 1
                    handle, name, entry = stack.enter_context(
                        fs.open_child(handle, name, part, is_dir, data=data)
                    )
            except FileNotFoundError:
                raise WorkspaceError("path_missing") from None
            except OSError:
                raise WorkspaceError("path_denied") from None
            yield handle, name, entry

    def names(self, parts):
        with self.open_parts(parts, directory=True) as (handle, _, _):
            try:
                yield from fs.entries(handle)
            except OSError:
                raise WorkspaceError("path_denied") from None

    def raw(self, parts, limit=MAX_FILE_BYTES, *, budget=None):
        with self.open_parts(parts, directory=False) as (handle, _, entry):
            if budget is not None and not budget.take_file(min(entry.size, limit)):
                raise WorkspaceError("scan_budget")
            if entry.size > limit:
                raise WorkspaceError("file_too_large")
            try:
                raw = fs.read_bytes(handle, entry.size + 1)
            except OSError:
                raise WorkspaceError("path_denied") from None
            if len(raw) != entry.size:
                raise WorkspaceError("path_denied")
            return raw

    def published_raw(self, parts, *, budget=None):
        if self.publication is None:
            return self.raw(parts, budget=budget)
        expected = self.publication.files.get(parts)
        if expected is None:
            raise WorkspaceError("path_denied")
        data = self.raw(parts, PROJECT_FILE_BYTES if self.project else MAX_FILE_BYTES, budget=budget)
        if hashlib.sha256(data).hexdigest() != expected:
            raise WorkspaceError("unpublished_content")
        return data

    def scan_targets(self, parts, budget, *, recursive):
        if self.publication is None:
            for target, is_dir, _ in self.iter_visible(parts, budget, recursive=recursive):
                yield target, is_dir
            return
        seen = set()
        found = not parts
        depth = len(parts)
        for target in self.publication.files:
            if len(target) <= depth or target[:depth] != parts:
                continue
            found = True
            if recursive:
                if not budget.take_entry():
                    return
                yield target, False
            else:
                child = target[:depth + 1]
                if child in seen:
                    continue
                seen.add(child)
                if not budget.take_entry():
                    return
                yield child, len(child) != len(target)
        if not found:
            raise WorkspaceError("path_denied")

    def iter_visible(self, parts, budget, *, recursive):
        for name, attrs in self.names(parts):
            if not budget.take_entry():
                return
            if attrs & fs.UNSAFE_ATTRIBUTES or not visible_component(name):
                continue
            is_dir = bool(attrs & fs.DIRECTORY)
            target = (*parts, name)
            if not is_dir and not source_file(name):
                continue
            if len(target) > MAX_DEPTH or len("/".join(target)) > MAX_PATH_LENGTH:
                continue
            try:
                with self.open_parts(target, directory=is_dir, data=False) as (_, _, entry):
                    yield target, is_dir, entry.size
                if is_dir and recursive:
                    yield from self.iter_visible(target, budget, recursive=True)
            except WorkspaceError:
                continue
            if budget.truncated:
                return

    def get_file_info(self, path):
        parts = parse_path(path, file=True)
        if self.publication is not None:
            raw = self.published_raw(parts)
            safe_text(raw)
            return {"path": "/".join(parts), "size_bytes": len(raw)}
        with self.open_parts(parts, directory=False, data=False) as (_, _, entry):
            return {"path": "/".join(parts), "size_bytes": entry.size}

    def list_files(self, path, limit):
        parts = parse_path(path, allow_root=True)
        budget = ScanBudget.start()
        entries = []
        remaining = MAX_OUTPUT_BYTES
        for target, is_dir in self.scan_targets(parts, budget, recursive=False):
            relative = "/".join(target)
            remaining -= len(relative.encode("utf-8")) + 100
            if len(entries) == limit or remaining < 0:
                budget.truncated = True
                break
            try:
                if not is_dir and self.publication is not None:
                    data = self.published_raw(target, budget=budget)
                    safe_text(data)
                    size = len(data)
                else:
                    with self.open_parts(target, directory=is_dir, data=False) as (_, _, entry):
                        size = entry.size
            except WorkspaceError:
                if budget.truncated:
                    break
                continue
            entries.append({"path": relative, "kind": "directory" if is_dir else "file",
                            "size_bytes": None if is_dir else size})
        return {"path": "/".join(parts) or ".", "entries": sorted(entries, key=lambda e: e["path"].casefold()),
                "truncated": budget.truncated}

    def read_file(self, path, start_line, max_lines):
        parts = parse_path(path, file=True, project=self.project)
        return read_text("/".join(parts), safe_text(self.published_raw(parts)), start_line, max_lines)

    def search_code(self, query, path, limit):
        parts = parse_path(path, allow_root=True)
        budget = ScanBudget.start()
        matches = []
        remaining = MAX_OUTPUT_BYTES
        for target, is_dir in self.scan_targets(parts, budget, recursive=True):
            if is_dir:
                continue
            try:
                lines = safe_text(self.published_raw(target, budget=budget)).splitlines()
            except WorkspaceError:
                if budget.truncated:
                    break
                continue
            for number, line in enumerate(lines, 1):
                if time.monotonic() >= budget.deadline:
                    return {"matches": matches, "truncated": True}
                column = line.find(query)
                if column < 0:
                    continue
                hit, size = search_hit("/".join(target), number, line, column)
                remaining -= size
                if remaining < 0:
                    return {"matches": matches, "truncated": True}
                matches.append(hit)
                if len(matches) == limit:
                    budget.truncated = True
                    return {"matches": matches, "truncated": True}
        return {"matches": matches, "truncated": budget.truncated}
