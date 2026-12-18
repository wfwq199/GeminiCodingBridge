"""Run one preinstalled systemd service. The unit, paths and entrypoints are operator-owned."""
import json
import logging
import os
import re
import signal
import stat
import subprocess
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

from . import capacity
from .config import WORKER_IO as IO
from .errors import JobStartupError
from .workspace import PRIVATE_CONTENT

UNIT = "gcb-p43a-worker.service"
OUTPUT_LIMIT = 8192
CONTROL_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "SYSTEMD_PAGER": "cat"}
CACHE_LIMIT = 128 * 1024**2
CAPTURES = {"sources.out": ("sources.zip", capacity.SOURCE_ZIP),
            "artifact.out": ("artifact.zip", capacity.BUILD_ZIP), "cache.out": ("cache.tar", CACHE_LIMIT)}


@contextmanager
def regular_file(path, *, write=False, slot=False):
    flags = os.O_WRONLY if write else os.O_RDONLY
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "wb" if write else "rb") as stream:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or (slot and (s.st_uid != 0 or s.st_nlink != 1)):
            raise RuntimeError("Unexpected job exchange inode")
        if write:
            stream.truncate(0)
        yield stream


def copy_bounded(source, destination, size, limit):
    if size > limit:
        raise ValueError("Job exchange limit exceeded")
    remaining = size
    while remaining:
        chunk = source.read(min(1024**2, remaining))
        if not chunk:
            raise ValueError("Job exchange input changed")
        destination.write(chunk)
        remaining -= len(chunk)
    if source.read(1):
        raise ValueError("Job exchange input grew")


class Output:
    def __init__(self):
        self.size = 0
        self.tail = bytearray()

    def drain(self, fd, *, final=False):
        reads = 0
        while final or reads < 16:
            reads += 1
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                if final:
                    raise RuntimeError("A project output FIFO still has a writer")
                break
            if not chunk:
                break
            self.size += len(chunk)
            self.tail.extend(chunk)
            del self.tail[:-OUTPUT_LIMIT]

    def text(self):
        value = self.tail.decode("utf8", errors="replace")
        value = re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", "", value)
        return PRIVATE_CONTENT.sub("[redacted]", value)


class LinuxJob:
    def __init__(self, unit=UNIT, io=IO, *, development=False):
        self.unit = unit
        self.io = io
        self.cgroup = Path("/sys/fs/cgroup/system.slice") / unit
        self.development = development

    def ctl(self, verb, *options, deadline=None):
        timeout = 12 if deadline is None else min(12, deadline - time.monotonic())
        if timeout <= 0:
            raise subprocess.TimeoutExpired(["systemctl", verb, self.unit], 0)
        return subprocess.run(["/usr/bin/systemctl", "--no-ask-password", verb, *options, self.unit],
                              env=CONTROL_ENV, stdin=subprocess.DEVNULL, capture_output=True,
                              check=True, text=True, timeout=timeout).stdout

    def status(self, *, deadline=None):
        fields = "LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,InvocationID"
        return dict(line.split("=", 1) for line in self.ctl("show", "-p", fields, deadline=deadline).splitlines())

    def stop(self, *, deadline=None):
        self.ctl("stop", deadline=deadline)
        prop = self.status(deadline=deadline)
        try:
            populated = "populated 1" in (self.cgroup / "cgroup.events").read_text().splitlines()
        except FileNotFoundError:
            populated = False
        if prop["LoadState"] != "loaded" or prop["ActiveState"] not in ("inactive", "failed") or populated:
            raise JobStartupError(f"{self.unit} did not stop (state={prop['ActiveState']}, populated={populated})")

    def startup_stop(self):
        deadline = time.monotonic() + 4
        last_denial = ""
        denials = 0
        while True:
            try:
                self.stop(deadline=deadline)
                if denials:
                    logging.warning("GCB worker stop authorized after %d denial(s): %s", denials, last_denial)
                return
            except subprocess.CalledProcessError as exc:
                reason = (exc.stderr or str(exc)).strip()
                if exc.cmd[2] != "stop" or not any(s in reason.lower() for s in
                        ("access denied", "permission denied", "interactive authentication required")):
                    raise JobStartupError(f"{self.unit}: {reason}") from exc
                denials += 1
                last_denial = reason
            except subprocess.TimeoutExpired as exc:
                raise JobStartupError(f"{self.unit}: startup deadline exceeded: {last_denial or exc}") from exc
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise JobStartupError(f"{self.unit}: startup deadline exceeded: {last_denial}")
            time.sleep(min(0.2, remaining))

    def check_isolation(self, inputs=None):
        # Verify the bind source, not just the worker's read-only mount flags.
        if (inputs is not None) != (self.development and capacity.ENABLED):
            raise JobStartupError("Unexpected worker attachment configuration")
        identity = None
        if inputs is not None:
            info = inputs.stat()
            identity = (info.st_dev, info.st_ino)
        probe = f"from fare import check\ncheck(development={self.development!r}, attachment_id={identity!r})\n"
        files = {"main.py": probe.encode(), "fare.py": Path(__file__).with_name("job_probe.py").read_bytes()}
        try:
            if self.development:
                props = dict(line.split("=", 1) for line in self.ctl(
                    "show", "-p", "RuntimeMaxUSec,PrivateNetwork,KillMode").splitlines())
                if (props.get("RuntimeMaxUSec") not in ("3min", "180s") or props.get("PrivateNetwork") != "yes"
                        or props.get("KillMode") != "control-group"):
                    raise JobStartupError("Unexpected development timeout, network, or cgroup cleanup setting")
            try:
                result = self.run("run_program", files, "", threading.Event())
            except Exception:
                self.stop()
                self.clear()
                raise
            self.clear()
        except subprocess.SubprocessError as exc:
            raise JobStartupError(f"Isolation check: {getattr(exc, 'stderr', None) or exc}") from exc
        if result["exit_code"] != 0 or result["state"] != "succeeded":
            raise JobStartupError(f"Isolation check {result['state']}: {result['stdout']} {result['stderr']}")
        if json.loads(result["stdout"])["uid"] == os.geteuid():
            raise JobStartupError("Worker and controller must have different UIDs")
        logging.warning("GCB worker isolation passed: %s", result["stdout"].strip())

    def clear(self):
        slots = ("input.json", "cache.in", *CAPTURES) if self.development else ("input.json",)
        for name in slots:
            with regular_file(self.io / name, write=True, slot=True):
                pass

    def collect(self, exchange, target):
        # The unit and its entire cgroup have stopped. Treat every byte as
        # untrusted; project validation and content identities belong to the controller.
        created = []
        try:
            for name, (filename, limit) in CAPTURES.items():
                if name == "cache.out" and not target["reuse_cache"]:
                    continue
                if name == "artifact.out" and target["artifact_dir"] is None:
                    continue
                with regular_file(self.io / name, slot=True) as source:
                    size = os.fstat(source.fileno()).st_size
                    if not size and name == "artifact.out":
                        continue
                    if not size:
                        raise ValueError("Worker did not complete command capture")
                    dest = Path(exchange) / filename
                    with dest.open("xb") as output:
                        created.append(dest)
                        copy_bounded(source, output, size, limit)
            artifact = "not_requested" if target["artifact_dir"] is None else (
                "captured" if Path(exchange) / "artifact.zip" in created else "missing")
            return {"capture_state": "captured", "artifact_state": artifact}
        except Exception:
            for dest in created:
                dest.unlink()
            raise

    def run(self, action, files, stdin, cancel, *, target=None, exchange=None, cache=None, relative=()):
        outputs = {name: Output() for name in ("stdout", "stderr")}
        result = {"state": "error", "exit_code": None, "signal": None}
        timeout = 40
        command = action == "run_command"
        if self.development:
            self.clear()
        if command:
            if not self.development or not isinstance(target, dict) or exchange is None:
                raise ValueError("A development worker and private exchange are required")
            timeout = target.get("timeout_s", 120)
            if type(timeout) is not int or not 1 <= timeout <= 150:
                raise ValueError("Invalid command timeout")
            result.update(capture_state="unavailable", artifact_state="unavailable")
            if cache is not None and target["reuse_cache"]:
                with regular_file(cache) as source, regular_file(self.io / "cache.in", write=True, slot=True) as dest:
                    copy_bounded(source, dest, os.fstat(source.fileno()).st_size, CACHE_LIMIT)
        elif cache is not None or exchange is not None:
            raise ValueError("Unexpected exchange for a Python target")
        with ExitStack() as stack:
            fds = {}
            for name in outputs:
                fd = os.open(self.io / name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
                stack.callback(os.close, fd)
                if not stat.S_ISFIFO(os.fstat(fd).st_mode):
                    raise RuntimeError("Expected a stream FIFO")
                fds[name] = fd
            payload = {"action": action, "files": {k: v.decode("utf8") if v is not None else None
                                                     for k, v in files.items()}, "stdin": stdin}
            if capacity.ENABLED:
                payload["relative_attachments"] = relative
                payload["limits"] = [capacity.ENTRIES, capacity.FILE, capacity.TEXT, capacity.BUILD_ENTRIES, capacity.BUILD]
            if target is not None:
                payload["target"] = target
            with (self.io / "input.json").open("w", encoding="utf8") as stream:
                json.dump(payload, stream, ensure_ascii=False)
            if cancel.is_set():
                return result | {"state": "cancelled"}
            deadline = time.monotonic() + timeout
            try:
                self.ctl("start", deadline=deadline)
            except subprocess.TimeoutExpired:
                if time.monotonic() < deadline:
                    raise
                result["state"] = "timed_out"
            while result["state"] != "timed_out":
                for name, fd in fds.items():
                    outputs[name].drain(fd)
                if cancel.is_set() or time.monotonic() >= deadline:
                    result["state"] = "cancelled" if cancel.is_set() else "timed_out"
                    break
                try:
                    state = self.status(deadline=deadline)
                except subprocess.TimeoutExpired:
                    if time.monotonic() < deadline:
                        raise
                    result["state"] = "timed_out"
                    break
                result["invocation_id"] = state["InvocationID"]
                if state["Result"] == "timeout":
                    result["state"] = "timed_out"
                    break
                if state["Result"] == "oom-kill":
                    result["state"] = "out_of_memory"
                    break
                if state["SubState"] in ("exited", "failed", "dead"):
                    code = int(state["ExecMainStatus"])
                    if state["ExecMainCode"] == "1":
                        result.update(state="succeeded" if code == 0 and state["Result"] == "success" else "failed",
                                      exit_code=code)
                    elif state["ExecMainCode"] in ("2", "3"):
                        result.update(state="failed", signal=code)
                    break
                cancel.wait(0.04)
            self.stop()
            for name, fd in fds.items():
                log = outputs[name]
                log.drain(fd, final=True)
                result[name] = log.text()
                result[name + "_bytes"] = log.size
                result[name + "_truncated"] = log.size > OUTPUT_LIMIT
            if command and result["state"] in ("succeeded", "failed") and result["exit_code"] is not None:
                try:
                    result.update(self.collect(exchange, target))
                except (ValueError, OSError) as exc:
                    logging.warning("Command capture failed (%s)", type(exc).__name__)
                    result.update(state="error", error="command_capture_failed")
            elif command and result["signal"] == signal.SIGUSR2:
                result.update(state="error", error="command_capture_failed")
        return result
