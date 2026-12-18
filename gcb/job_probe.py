"""Fixed operator self-check executed inside the project worker before accepting runs."""
import errno
import json
import os
from pathlib import Path
import socket
import stat
import tempfile


def attachment_mount_ok(mounts, expected):
    if expected is None:
        return "/attachments" not in mounts
    if mounts.get("/attachments", (None, None))[1] != "ro":
        return False
    path = Path("/attachments")
    info = path.stat()
    return (info.st_dev, info.st_ino) == expected and not any(path.iterdir())


def check(*, development=False, attachment_id=None):
    import resource

    mounts = {}
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        _, _, _, _, path, flags, *_ = left.split()
        mounts[path] = (right.split()[0], flags.split(",")[0])
    roots = {"/", "/tmp", "/var/tmp", "/dev/shm", "/run/host", "/var", "/run", "/dev", "/dev/mqueue"}
    roots.update(path for path, (_, mode) in mounts.items() if mode == "rw" and Path(path).is_dir())
    for folder, dirs, _ in os.walk("/run"):
        roots.add(folder)
        dirs[:] = [d for d in dirs if not (Path(folder) / d).is_symlink()]
    writes = {}
    for folder in sorted(roots):
        try:
            with tempfile.NamedTemporaryFile(dir=folder) as file:
                file.write(b"probe")
                file.flush()
        except OSError as exc:
            if exc.errno not in (errno.ENOENT, errno.EACCES, errno.EPERM, errno.EROFS):
                raise
            writes[folder] = errno.errorcode[exc.errno]
        else:
            writes[folder] = "writable"
    fs = os.statvfs("/work")
    capacity = fs.f_frsize * fs.f_blocks
    try:
        with socket.socket(socket.AF_INET):
            net = "allowed"
    except OSError as exc:
        net = errno.errorcode[exc.errno]
    status = dict(line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":\t" in line)
    group = Path("/sys/fs/cgroup") / Path("/proc/self/cgroup").read_text().strip().split("::")[-1].lstrip("/")
    limits = {key: (group / key).read_text().strip() for key in ("memory.max", "memory.swap.max", "pids.max", "cpu.max")}
    quota, period = limits["cpu.max"].split()
    report = dict(uid=os.geteuid(), no_new_privs=status["NoNewPrivs"], caps=status["CapEff"],
                  mounts={p: mounts[p] for p in sorted(mounts) if p in roots},
                  writes=writes, work_bytes=capacity, ipv4=net, cgroup=limits,
                  peak_bytes=(group / "memory.peak").read_text().strip())
    expected_work, expected_memory, expected_pids = (768, 1024, 96) if development else (64, 384, 48)
    cpu_valid = int(quota) == int(period) if development else int(quota) * 4 == int(period) * 3
    interfaces_valid = attachment_mount_ok(mounts, attachment_id)
    if development:
        readonly = {"/input.json", "/cache.in", "/terminal_worker.py", "/worker.py"}
        writable = {"/sources.out", "/cache.out", "/artifact.out"}
        regular_rw = {p for p, (_, mode) in mounts.items() if mode == "rw" and Path(p).is_file()}
        fsize = resource.getrlimit(resource.RLIMIT_FSIZE)
        report.update(rw_file_mounts=sorted(regular_rw), fsize_bytes=fsize,
                      supply_readonly=mounts.get("/supply", (None, None))[1] == "ro")
        interfaces_valid = (interfaces_valid and regular_rw == writable
                            and fsize == ((320 if attachment_id else 160) * 1024**2,) * 2
                            and report["supply_readonly"]
                            and all((Path("/supply") / x).is_dir() for x in ("npm-cache", "wheels"))
                            and all(mounts.get(p, (None, None))[1] == "ro" for p in readonly)
                            and all(Path(p).lstat().st_uid == 0 and stat.S_ISREG(Path(p).lstat().st_mode)
                                    for p in readonly | writable)
                            and all(os.access(p, os.W_OK) for p in writable))
    print(json.dumps(report, sort_keys=True), flush=True)
    if ({p for p, result in writes.items() if result == "writable"} != {"/work"}
            or mounts.get("/work") != ("tmpfs", "rw") or capacity != expected_work * 1024**2
            or not os.geteuid() or status["NoNewPrivs"] != "1" or int(status["CapEff"], 16)
            or net not in ("EPERM", "EAFNOSUPPORT", "EACCES")
            or limits["memory.max"] != str(expected_memory * 1024**2) or limits["memory.swap.max"] != "0"
            or limits["pids.max"] != str(expected_pids) or not cpu_valid or not interfaces_valid):
        raise RuntimeError("Unexpected project job isolation")
