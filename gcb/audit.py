"""Bounded audit log. Callers supply only known tool names and outcome codes."""

import ctypes as c
import json
import re
import time
from contextlib import ExitStack
from ctypes import wintypes as w
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from . import winfs
from .workspace import component_valid

MAX_LOG_BYTES = 1024 * 1024
LOG_NAMES = ("events.jsonl", "events.jsonl.1", "events.jsonl.2", "events.jsonl.3")
APPEND_DATA = 0x4
OPEN_ALWAYS = 4
OPEN_REPARSE_POINT = 0x00200000
WRITE_THROUGH = 0x80000000

write_file = winfs.bind(winfs.kernel, "WriteFile", w.BOOL, w.HANDLE, c.c_void_p,
                        w.DWORD, c.POINTER(w.DWORD), c.c_void_p)


class Audit:
    def __init__(self, directory):
        directory = Path(directory)
        if (not re.fullmatch(r"[A-Za-z]:\\", directory.anchor) or not 2 <= len(directory.parts) <= 32
                or not all(component_valid(part) and part != ".." for part in directory.parts[1:])):
            raise OSError("Audit requires a valid absolute local directory")
        self._mutex = Lock()
        self._pins = ExitStack()
        self._active = None
        self._closed = False
        try:
            parent, name, _ = self._pins.enter_context(winfs.open_volume(directory.drive))
            for part in directory.parts[1:]:
                try:
                    child = self._pins.enter_context(winfs.open_child(parent, name, part, True))
                except FileNotFoundError:
                    self._path(name, part).mkdir(exist_ok=True)
                    child = self._pins.enter_context(winfs.open_child(parent, name, part, True))
                parent, name, _ = child
            self._directory = parent
            self._directory_name = name
            self._pins.callback(winfs.close, self._open_log(".events.lock", share=0))
            self._verify_segments()
            self._active = self._open_log(LOG_NAMES[0], share=winfs.SHARE_READ)
        except BaseException:
            self._pins.close()
            raise

    @staticmethod
    def _path(parent, component):
        return Path(parent.rstrip("\\") + "\\" + component)

    def _open_log(self, name, *, share):
        path = str(self._path(self._directory_name, name))
        handle = winfs.create(path, winfs.SYNCHRONIZE | winfs.FILE_READ_ATTRIBUTES | APPEND_DATA,
                              share, None, OPEN_ALWAYS, OPEN_REPARSE_POINT | WRITE_THROUGH, None)
        if handle == c.c_void_p(-1).value:
            raise c.WinError(c.get_last_error())
        try:
            winfs.inspect(handle, False)
            winfs.matching_name(handle, path)
        except BaseException:
            winfs.close(handle)
            raise
        return handle

    def _verify_segments(self):
        for name in LOG_NAMES:
            try:
                with winfs.open_child(self._directory, self._directory_name, name, False, data=False) as (_, _, entry):
                    if entry.size > MAX_LOG_BYTES:
                        raise OSError("Audit segment exceeds its size limit")
            except FileNotFoundError:
                continue

    def _rotate(self):
        winfs.close(self._active)
        self._active = None
        self._verify_segments()
        for index in range(len(LOG_NAMES) - 1, 0, -1):
            source = self._path(self._directory_name, LOG_NAMES[index - 1])
            destination = self._path(self._directory_name, LOG_NAMES[index])
            try:
                source.replace(destination)
            except FileNotFoundError:
                continue
        self._active = self._open_log(LOG_NAMES[0], share=winfs.SHARE_READ)

    def close(self):
        with self._mutex:
            if self._closed:
                return
            self._closed = True
            if self._active is not None:
                winfs.close(self._active)
                self._active = None
            self._pins.close()

    def record(self, tool, outcome, started, *, revision=None):
        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "tool": tool,
            "outcome": outcome,
            "duration_ms": round((time.monotonic() - started) * 1000),
        }
        if revision is not None:
            if type(revision) is not int or not 0 <= revision <= 9999:
                raise OSError("Invalid audit revision")
            record["revision"] = revision
        event = json.dumps(record, separators=(",", ":"))
        payload = (event + "\n").encode("utf-8")
        if len(payload) > MAX_LOG_BYTES:
            raise OSError("Audit record exceeds its size limit")
        with self._mutex:
            if self._closed:
                raise OSError("Audit log is closed")
            if self._active is None:
                self._verify_segments()
                self._active = self._open_log(LOG_NAMES[0], share=winfs.SHARE_READ)
            entry = winfs.inspect(self._active, False)
            if entry.size + len(payload) > MAX_LOG_BYTES:
                self._rotate()
            written = w.DWORD()
            if not write_file(self._active, payload, len(payload), c.byref(written), None) or written.value != len(payload):
                raise OSError("Tool audit is unavailable")
