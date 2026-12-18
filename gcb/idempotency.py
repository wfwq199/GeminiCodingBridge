"""Process-local receipts for authenticated, optionally keyed tool mutations."""

import hashlib
import json
import threading
import time
from copy import deepcopy
from dataclasses import dataclass

from .errors import WorkspaceError

CAPACITY = 128
TTL_SECONDS = 300


@dataclass
class Receipt:
    digest: bytes
    expires: float | None = None
    result: dict | None = None
    error: str | None = None


class Idempotency:
    def __init__(self, *, capacity=CAPACITY, ttl=TTL_SECONDS, clock=time.monotonic):
        self._capacity = capacity
        self._ttl = ttl
        self._clock = clock
        self._lock = threading.Lock()
        self._receipts = {}

    def invoke(self, identity, operation, key, arguments, action):
        if key is None:
            return action()
        identity = (*identity, operation, key)
        digest = hashlib.sha256(json.dumps(arguments, sort_keys=True, separators=(",", ":"),
                                           ensure_ascii=True, allow_nan=False).encode("ascii")).digest()
        with self._lock:
            now = self._clock()
            for expired in [name for name, receipt in self._receipts.items()
                            if receipt.expires is not None and receipt.expires <= now]:
                del self._receipts[expired]
            existing = self._receipts.get(identity)
            if existing is not None:
                if existing.digest != digest:
                    raise WorkspaceError("idempotency_conflict")
                if existing.expires is None:
                    raise WorkspaceError("idempotency_in_progress")
                if existing.error is not None:
                    raise WorkspaceError(existing.error)
                return deepcopy(existing.result)
            if len(self._receipts) >= self._capacity:
                raise WorkspaceError("idempotency_capacity")
            entry = self._receipts[identity] = Receipt(digest)
        try:
            result = action()
            entry.result = deepcopy(result)
            return result
        except WorkspaceError as exc:
            entry.error = exc.code
            raise
        except BaseException:
            entry.error = "internal_error"
            raise
        finally:
            with self._lock:
                entry.expires = self._clock() + self._ttl
