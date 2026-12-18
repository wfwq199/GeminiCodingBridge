"""Read a bounded Git projection from a private scratch repository."""

import difflib
import hashlib
import os
import re
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from . import winfs
from .gitworker import run_git
from .workspace import (
    MAX_FILE_BYTES, MAX_OUTPUT_BYTES, ScanBudget, Workspace, WorkspaceError, clip_utf8, component_valid,
    parse_path, safe_text,
)

OID = re.compile(r"[0-9a-f]{40}")
LOOSE_PREFIX = re.compile(r"[0-9a-f]{2}")
LOOSE_NAME = re.compile(r"[0-9a-f]{38}")
PACK = re.compile(r"pack-[0-9a-f]{40}\.(?:idx|pack)")
REF_PART = re.compile(r"[A-Za-z0-9_.-]+")
REGULAR_MODES = {b"100644", b"100755"}
MAX_METADATA_BYTES = 48 * 1024 * 1024
MAX_GIT_ENTRIES = 3000
MAX_GIT_STDOUT = 2 * 1024 * 1024
MAX_DIFF_LINES = 2000


class ScratchRepo:
    def __init__(self, ws, executable, directory):
        self.ws = ws
        self.executable = executable
        self.directory = directory
        self.meta = directory / ".git"
        self.deadline = time.monotonic() + 12
        self.remaining_bytes = MAX_METADATA_BYTES
        self.remaining_entries = MAX_GIT_ENTRIES
        self.worktree = directory / "worktree"
        self.worktree.mkdir()
        for name in ("objects", "refs"):
            (self.meta / name).mkdir(parents=True)
        (self.meta / "config").write_text("[core]\nrepositoryformatversion = 0\nbare = true\n", encoding="ascii")
        self.copy_metadata()

    def next_to_deadline(self):
        seconds = self.deadline - time.monotonic()
        if seconds <= 0:
            raise WorkspaceError("git_budget")
        return seconds

    def read_metadata(self, parts, limit, *, optional=False):
        self.next_to_deadline()
        try:
            raw = self.ws.raw((".git", *parts), min(limit, self.remaining_bytes))
        except WorkspaceError as exc:
            if exc.code == "path_missing" and optional:
                return None
            if exc.code == "file_too_large":
                raise WorkspaceError("git_budget") from None
            raise WorkspaceError("git_unavailable") from None
        self.remaining_bytes -= len(raw)
        return raw

    def copy(self, parts, limit, *, optional=False):
        raw = self.read_metadata(parts, limit, optional=optional)
        if raw is not None:
            target = self.meta.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)

    def names(self, parts):
        for name, attrs in self.ws.names((".git", *parts)):
            self.next_to_deadline()
            self.remaining_entries -= 1
            if self.remaining_entries < 0:
                raise WorkspaceError("git_budget")
            yield name, bool(attrs & winfs.DIRECTORY)

    def copy_metadata(self):
        head = self.read_metadata(("HEAD",), 1024)
        try:
            head_text = head.decode("ascii").rstrip("\n")
        except UnicodeError:
            raise WorkspaceError("git_unavailable") from None
        if head_text.startswith("ref: refs/heads/"):
            ref = tuple(head_text.removeprefix("ref: ").split("/"))
            if (len(ref) > 12 or not all(component_valid(p) and REF_PART.fullmatch(p) and not p.startswith(".")
                                         and not p.endswith((".", ".lock")) and ".." not in p for p in ref)):
                raise WorkspaceError("git_unavailable")
            raw_ref = self.read_metadata(ref, 128, optional=True)
            if raw_ref is not None:
                if not re.fullmatch(rb"[0-9a-f]{40}\n?", raw_ref):
                    raise WorkspaceError("git_unavailable")
                target = self.meta.joinpath(*ref)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw_ref)
        elif not OID.fullmatch(head_text):
            raise WorkspaceError("git_unavailable")
        (self.meta / "HEAD").write_bytes(head)
        self.copy(("index",), 4 * 1024 * 1024, optional=True)
        self.copy(("packed-refs",), 2 * 1024 * 1024, optional=True)
        self.copy(("info", "exclude"), 65536, optional=True)

        for prefix, is_dir in self.names(("objects",)):
            if not is_dir or (prefix != "pack" and not LOOSE_PREFIX.fullmatch(prefix)):
                continue
            pattern = PACK if prefix == "pack" else LOOSE_NAME
            for name, is_subdir in self.names(("objects", prefix)):
                if not is_subdir and pattern.fullmatch(name):
                    self.copy(("objects", prefix, name), MAX_METADATA_BYTES)

    def run(self, *args, output_limit=MAX_GIT_STDOUT, acceptable=(0,), input_data=None):
        env = {
            key: os.environ[key] for key in ("SystemRoot", "SYSTEMDRIVE") if key in os.environ
        }
        env.update({
            "PATH": str(self.executable.parent) + os.pathsep + str(Path(env["SystemRoot"]) / "System32"),
            "HOME": str(self.directory), "USERPROFILE": str(self.directory),
            "XDG_CONFIG_HOME": str(self.directory), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1",
            "GIT_ALLOW_PROTOCOL": "", "GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C",
        })
        command = [str(self.executable), "--no-pager", "--no-replace-objects", "--git-dir", str(self.meta),
                   "--work-tree", str(self.worktree), "-c", "core.fsmonitor=false", *args]
        returncode, output = run_git(command, cwd=self.directory, env=env,
                                     deadline=min(self.deadline, time.monotonic() + 4),
                                     output_limit=output_limit, input_data=input_data)
        if returncode not in acceptable:
            raise WorkspaceError("git_unavailable")
        return output

    def ignored(self, files):
        if not files:
            return set()
        parents = {parts[:depth] for parts in files for depth in range(len(parts))}
        for parent in parents:
            try:
                raw = self.ws.raw((*parent, ".gitignore"), min(65536, self.remaining_bytes))
            except WorkspaceError as exc:
                if exc.code == "path_missing":
                    continue
                if exc.code == "file_too_large":
                    raise WorkspaceError("git_budget") from None
                raise WorkspaceError("git_unavailable") from None
            self.next_to_deadline()
            self.remaining_bytes -= len(raw)
            target = self.worktree.joinpath(*parent, ".gitignore")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)

        paths = b"".join("/".join(parts).encode("utf-8") + b"\0" for parts in files)
        result = self.run("check-ignore", "--no-index", "-z", "--stdin", acceptable=(0, 1), input_data=paths)
        return {path.decode("utf-8") for path in result.split(b"\0") if path}

    def baselines(self):
        index = self.path_map(self.run("ls-files", "--stage", "-z"), index=True)
        revision = self.run("rev-parse", "--verify", "--quiet", "HEAD", output_limit=64, acceptable=(0, 1))
        head = self.path_map(self.run("ls-tree", "-r", "-z", "HEAD"), index=False) if revision else ({}, set())
        return head, index

    @staticmethod
    def path_map(output, *, index):
        paths = {}
        entries = output.split(b"\0")
        if len(entries) > MAX_GIT_ENTRIES:
            raise WorkspaceError("git_budget")
        excluded = set()
        for entry in entries:
            if not entry:
                continue
            metadata, tab, name = entry.partition(b"\t")
            fields = metadata.split()
            if not tab or len(fields) != 3:
                raise WorkspaceError("git_unavailable")
            mode, object_id = (fields[0], fields[1]) if index else (fields[0], fields[2])
            try:
                path = name.decode("utf-8")
                if "\\" in path:
                    continue
                parse_path(path, file=True)
                sha = object_id.decode("ascii")
            except (UnicodeError, WorkspaceError):
                continue
            if not OID.fullmatch(sha):
                raise WorkspaceError("git_unavailable")
            if (index and fields[2] != b"0") or mode not in REGULAR_MODES:
                excluded.add(path)
                paths.pop(path, None)
            elif path not in excluded:
                paths[path] = (sha, mode)
        return paths, excluded

    def blob(self, entry, approved=None):
        if entry is None:
            return ""
        sha, _ = entry
        size = self.run("cat-file", "-s", sha, output_limit=64).strip()
        if not size.isdigit():
            raise WorkspaceError("git_unavailable")
        if int(size) > MAX_FILE_BYTES:
            raise WorkspaceError("file_too_large")
        raw = self.run("cat-file", "blob", sha, output_limit=MAX_FILE_BYTES)
        if approved is not None and hashlib.sha256(raw).hexdigest() not in approved:
            raise WorkspaceError("unpublished_content")
        return safe_text(raw).replace("\r\n", "\n")


def staged_change(head, index):
    if head == index:
        return None
    if head is None:
        return "added"
    if index is None:
        return "deleted"
    return "modified"


def blob_oid(content):
    header = f"blob {len(content)}\0".encode("ascii")
    return hashlib.sha1(header + content, usedforsecurity=False).hexdigest()


def git_path_match(paths, requested):
    folded = requested.casefold()
    matches = [name for name in paths if name.casefold() == folded]
    if len(matches) > 1:
        raise WorkspaceError("path_denied")
    return matches[0] if matches else requested


class GitView:
    def __init__(self, ws, executable, *, scratch_root=None):
        self.ws = ws
        self.executable = executable
        self.slot = threading.BoundedSemaphore(1)
        self.scratch_root = scratch_root
        self._scratch_workspace = None
        self._lease = None
        if scratch_root is not None:
            if scratch_root.resolve().is_relative_to(ws.root.resolve()):
                raise WorkspaceError("git_unavailable")
            self._scratch_workspace = Workspace(scratch_root)
            marker = scratch_root / ".gcb-scratch.lock"
            try:
                descriptor = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                self._lease = marker, descriptor
                self._check_scratch()
            except (OSError, WorkspaceError):
                self.close()
                raise WorkspaceError("git_unavailable") from None

    def _check_scratch(self):
        if self._scratch_workspace is None:
            return
        marker, _ = self._lease
        entries = self._scratch_workspace.names(())
        try:
            item = next(entries, None)
            if item is None or item[0] != marker.name or next(entries, None) is not None:
                raise WorkspaceError("git_unavailable")
        finally:
            entries.close()

    def close(self):
        try:
            if self._lease is not None:
                marker, descriptor = self._lease
                self._lease = None
                os.close(descriptor)
                marker.unlink(missing_ok=True)
        finally:
            if self._scratch_workspace is not None:
                self._scratch_workspace.close()
                self._scratch_workspace = None

    @contextmanager
    def scratch(self):
        if (not self.executable or (self.scratch_root is not None and self._lease is None)
                or (self.scratch_root is None and Path(tempfile.gettempdir()).resolve().is_relative_to(self.ws.root))):
            raise WorkspaceError("git_unavailable")
        if not self.slot.acquire(blocking=False):
            raise WorkspaceError("too_busy")
        try:
            self._check_scratch()
            with tempfile.TemporaryDirectory(prefix="gcb-git-", dir=self.scratch_root) as temp:
                yield ScratchRepo(self.ws, self.executable, Path(temp))
        except OSError:
            raise WorkspaceError("git_unavailable") from None
        finally:
            self.slot.release()

    def status(self, limit):
        changes = []
        truncated = False
        remaining = MAX_OUTPUT_BYTES
        budget = ScanBudget.start()
        publication = self.ws.publication

        def add(path, staged, worktree):
            nonlocal remaining, truncated
            remaining -= len(path.encode("utf-8")) + 110
            if len(changes) >= limit or remaining < 0:
                truncated = True
                return False
            changes.append({"path": path, "staged": staged, "worktree": worktree})
            return True

        with self.scratch() as repo:
            (head, head_excluded), (index, index_excluded) = repo.baselines()
            excluded = {name.casefold() for name in head_excluded | index_excluded}
            tracked = head.keys() | index.keys()
            seen = {name.casefold() for name in tracked} | excluded
            # The working-tree walk gets its own deadline after copying Git metadata.
            budget.deadline = ScanBudget.start().deadline
            for path in sorted(tracked):
                if not budget.take_entry():
                    break
                if path.casefold() in excluded:
                    continue
                parts = parse_path(path, file=True)
                if publication is not None and parts not in publication.git_blobs:
                    continue
                staged = staged_change(head.get(path), index.get(path))
                worktree = None
                if publication is None or parts in publication.files:
                    try:
                        raw = self.ws.published_raw(parts, budget=budget)
                        safe_text(raw)
                        if path not in index:
                            worktree = "untracked"
                        elif index[path][0] not in {blob_oid(raw), blob_oid(raw.replace(b"\r\n", b"\n"))}:
                            worktree = "modified"
                    except WorkspaceError as exc:
                        if budget.truncated:
                            break
                        if exc.code != "path_missing":
                            continue
                        if path in index:
                            worktree = "deleted"
                if (staged or worktree) and not add(path, staged, worktree):
                    break

            if not (truncated or budget.truncated):
                untracked = []
                for parts, is_dir in self.ws.scan_targets((), budget, recursive=True):
                    if is_dir:
                        continue
                    path = "/".join(parts)
                    if path.casefold() in seen:
                        continue
                    if publication is not None and parts not in publication.git_blobs:
                        continue
                    try:
                        safe_text(self.ws.published_raw(parts, budget=budget))
                    except WorkspaceError:
                        if budget.truncated:
                            break
                        continue
                    untracked.append(parts)
                ignored = repo.ignored(untracked)
                for parts in untracked:
                    path = "/".join(parts)
                    if path in ignored:
                        continue
                    if not add(path, None, "untracked"):
                        break
        return {"changes": changes, "truncated": truncated or budget.truncated}

    def diff(self, path, staged):
        parts = parse_path(path, file=True)
        path = "/".join(parts)
        publication = self.ws.publication
        approved = None
        if publication is not None:
            approved = publication.git_blobs.get(parts)
            if approved is None or (not staged and parts not in publication.files):
                raise WorkspaceError("path_denied")
        with self.scratch() as repo:
            (head, head_excluded), (index, index_excluded) = repo.baselines()
            if path.casefold() in {name.casefold() for name in head_excluded | index_excluded}:
                raise WorkspaceError("path_denied")
            worktree = None
            if not staged or publication is None:
                try:
                    worktree = safe_text(self.ws.published_raw(parts)).replace("\r\n", "\n")
                except WorkspaceError as exc:
                    if exc.code != "path_missing":
                        raise
            head_path = git_path_match(head, path)
            index_path = git_path_match(index, path)
            if publication is not None and (head_path != path or index_path != path):
                raise WorkspaceError("path_denied")
            before, after = (head.get(head_path), index.get(index_path)) if staged else (index.get(index_path), worktree)
            after_entry = after if staged else None
            if not staged and before is None and worktree is not None and repo.ignored([parts]):
                raise WorkspaceError("path_denied")
            if staged:
                exists_after = after is not None
                after = repo.blob(after, approved)
            else:
                exists_after = after is not None
            if before is None and not exists_after and head_path not in head and index_path not in index:
                raise WorkspaceError("path_missing")
            old = repo.blob(before, approved).splitlines(keepends=True)
            new = (after or "").splitlines(keepends=True)
        if max(len(old), len(new)) > MAX_DIFF_LINES:
            raise WorkspaceError("git_budget")
        delta = difflib.unified_diff(old, new, fromfile=f"a/{path}" if before else "/dev/null",
                                     tofile=f"b/{path}" if exists_after else "/dev/null")
        result = []
        remaining = MAX_OUTPUT_BYTES
        truncated = False
        for line in delta:
            if not line.endswith("\n"):
                line += "\n\\ No newline at end of file\n"
            fragment, clipped = clip_utf8(line, remaining)
            result.append(fragment)
            remaining -= len(fragment.encode("utf-8"))
            if clipped:
                truncated = True
                break
        if not result:
            metadata = ""
            if before is None and exists_after:
                mode = after_entry[1].decode("ascii") if after_entry else "100644"
                metadata = f"new file mode {mode}\n"
            elif before and not exists_after:
                metadata = f"deleted file mode {before[1].decode('ascii')}\n"
            elif before and after_entry and before[1] != after_entry[1]:
                metadata = f"old mode {before[1].decode('ascii')}\nnew mode {after_entry[1].decode('ascii')}\n"
            if metadata:
                result.extend((f"diff --git a/{path} b/{path}\n", metadata))
        return {"path": path, "staged": staged, "diff": "".join(result), "truncated": truncated}
