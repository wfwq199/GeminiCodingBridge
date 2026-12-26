"""Capacity profile shared by the operator tools and controller. Byte settings use bytes."""

import logging
import os
import shutil
import uuid
from contextlib import contextmanager
from pathlib import Path

from .errors import WorkspaceError

MIB = 1024**2


def _extended_capacity():
    # The controller, worker and operator must agree on uploads and disk admission.
    legacy = os.environ.get("GCB_P53")
    value = os.environ.get("GCB_EXTENDED_CAPACITY")
    if value is None:
        return legacy == "1"
    if value not in ("0", "1") or (legacy is not None and value != legacy):
        raise ValueError("GCB_EXTENDED_CAPACITY must be 0 or 1 and agree with GCB_P53")
    return value == "1"


ENABLED = _extended_capacity()


def setting(name, default, *, legacy=None):
    if not ENABLED:
        return default if legacy is None else legacy
    value = int(os.environ.get("GCB_" + name, default))
    if value <= 0:
        raise ValueError("Invalid GCB capacity: " + name)
    return value


PROJECTS = setting("PROJECTS", 64, legacy=16)
ENTRIES = setting("TREE_ENTRIES", 4096, legacy=512)
TEXT = setting("TREE_BYTES", 32 * MIB, legacy=8 * MIB)
FILE = setting("TEXT_FILE_BYTES", 4 * MIB, legacy=MIB)
MAX_PATH_LENGTH = 512
# The local header and central directory both carry the UTF-8 name. Allow
# for directory slashes, fixed headers, DEFLATE expansion and the ZIP trailer.
SOURCE_ZIP = TEXT + max(4 * MIB, ENTRIES * (2 * 4 * MAX_PATH_LENGTH + 128) + TEXT // 100 + 22)
BUILD = setting("BUILD_BYTES", 256 * MIB, legacy=32 * MIB)
BUILD_ZIP = setting("BUILD_ZIP_BYTES", 256 * MIB, legacy=40 * MIB)
BUILD_ENTRIES = setting("BUILD_ENTRIES", 8192, legacy=2048)
CHUNK = setting("CHUNK_BYTES", 16 * MIB)
UPLOAD_FILE = setting("UPLOAD_FILE_BYTES", 100 * MIB)
BATCH = setting("BATCH_BYTES", 512 * MIB)
PROJECT_ATTACHMENTS = setting("PROJECT_ATTACHMENT_BYTES", 1024 * MIB)
ATTACHMENTS = setting("ATTACHMENT_BYTES", 5120 * MIB)
RESERVE = setting("RESERVE_BYTES", 5120 * MIB, legacy=1024 * MIB)


def require_free(root, minimum):
    if shutil.disk_usage(root).free < minimum:
        raise WorkspaceError("storage_low")


# A short directory flock protects admission across the controller and IAP processes.
# A held flock on each reservation disappears automatically if its writer dies.
@contextmanager
def reserve(root, amount, *, minimum_free=0):
    """Check the operation's free-space floor and, in extended mode, reserve its actual budget."""
    if not ENABLED:
        if minimum_free:
            require_free(root, minimum_free)
        yield
        return
    import fcntl

    ledger = Path(os.environ.get("GCB_CAPACITY_ROOT", "/var/lib/gcb-p43c-projects")) / ".capacity"
    ledger.mkdir(mode=0o700, exist_ok=True)
    parent = os.open(ledger, os.O_DIRECTORY)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX)
        total = amount
        for path in ledger.iterdir():
            with path.open("rb") as f:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    total += int(path.name.split("-")[0])
                else:
                    # The exclusive lock already proves this reservation is idle.
                    try:
                        path.unlink()
                    except PermissionError:
                        logging.getLogger(__name__).warning("Idle reservation cleanup deferred: %s", path)
        require_free(root, max(minimum_free, RESERVE + total))
        name = ledger / (str(amount) + "-" + uuid.uuid4().hex)
        # Closing the file releases the reservation, just as on process exit.
        # The next admission reaps unlocked entries under the directory lock.
        with name.open("xb") as entry:
            fcntl.flock(entry, fcntl.LOCK_EX)
            fcntl.flock(parent, fcntl.LOCK_UN)
            yield
    finally:
        os.close(parent)
