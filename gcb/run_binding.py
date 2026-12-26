"""Portable revision bindings shared by the Windows test and Linux project runners."""

from .task_storage import digest, encode_record


def public_receipt(row):
    return {key: value for key, value in row.items() if key not in ("owner", "key", "request")}


def snapshot_digest(files):
    return digest(encode_record({path: digest(raw) for path, raw in files.items()}))


def revision_status(tested, current):
    return {"current_revision": current, "is_current": current == tested,
            "revision_status": "unknown" if current is None else "current" if tested == current else "stale"}
