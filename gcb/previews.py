"""Materialize a verified static build. Entry links and host-only sessions use distinct signing contexts."""
import hmac
import mimetypes
import os
from pathlib import Path
import re
import shutil
from urllib.parse import quote
import zipfile

import anyio
from starlette.datastructures import Headers
from starlette.responses import Response

from . import capacity
from .command_results import verify_artifact
from .errors import WorkspaceError
from .task_storage import sync_dir
from .workspace import component_valid

OPEN = "/.gcb-open/"
COOKIE = "__Host-gcb-preview"
HEADERS = {"cache-control": "private, no-store", "referrer-policy": "no-referrer",
           "x-content-type-options": "nosniff", "origin-agent-cluster": "?1",
           "cross-origin-resource-policy": "same-origin",
           "permissions-policy": "document-domain=()"}
MIME = {".js":"text/javascript", ".mjs":"text/javascript", ".wasm":"application/wasm",
        ".json":"application/json", ".woff2":"font/woff2", ".webmanifest":"application/manifest+json"}


def valid_path(path):
    parts = path.split("/")
    return (len(parts) <= 32 and all(part not in (".", "..") and component_valid(part)
                                    and len(part.encode("utf8")) <= 255 for part in parts)
            and len(path.encode("utf8")) <= 4095)


def check_entry(entry):
    if (not valid_path(entry) or Path(entry).suffix.lower() not in (".htm", ".html")
            or entry.startswith(".gcb-open/")):
        raise WorkspaceError("preview_invalid")


def extract(build, sha256, target, entry, spa, remaining, reserve):
    check_entry(entry)
    try:
        verified = verify_artifact(build)
    except (ValueError, zipfile.BadZipFile, FileNotFoundError) as exc:
        raise WorkspaceError("task_drift") from exc
    if verified != sha256:
        raise WorkspaceError("task_drift")
    with zipfile.ZipFile(build) as archive:
        files = [item for item in archive.infolist() if not item.is_dir()]
        names = {item.filename for item in files}
        if (entry not in names or any(not valid_path(n) or len(os.fsencode(target/n)) >= 4096
                                     or n.split("/")[0] == ".gcb-open" for n in names)):
            raise WorkspaceError("preview_invalid")
        size = sum(item.file_size for item in files)
        if size > remaining or shutil.disk_usage(build.parent).free - size < reserve:
            raise WorkspaceError("storage_low")
        with capacity.reserve(build.parent,size + 8192*len(files)):
            target.mkdir(mode=0o700)
            for item in files:
                path = target / item.filename
                path.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(item) as src, path.open("xb") as dst:
                    shutil.copyfileobj(src, dst)
                    dst.flush()
                    os.fchmod(dst.fileno(), 0o400)
                    os.fsync(dst.fileno())
            for directory, _, _ in os.walk(target, topdown=False):
                sync_dir(directory)
    return dict(entry=entry, spa=spa, bytes=size, files=len(files))


def token(store, release, expiry, purpose):
    data = f"preview-v1/{purpose}/{store.policy.preview_domain}/{release}/{expiry}".encode("ascii")
    return f"{expiry}." + hmac.digest(store.secret, data, "sha256").hex()


def expiry_of(store, release, value, purpose):
    match = re.fullmatch(r"([0-9]{1,12})\.[a-f0-9]{64}", value)
    if match:
        expiry = int(match[1])
        if expiry > int(store.clock()) and hmac.compare_digest(value, token(store, release, expiry, purpose)):
            return expiry
    return None


def session_cookie(headers):
    values = [v.strip()[len(COOKIE)+1:] for line in headers.getlist("cookie") for v in line.split(";")
              if v.strip().startswith(COOKIE + "=")]
    return values[0] if len(values) == 1 else ""


def lookup(store, release, value, opening, path, navigation):
    import json
    from contextlib import closing

    expiry = expiry_of(store, release, value, "entry" if opening else "session")
    if expiry is None:
        return None
    with store.lock, closing(store.connect()) as db:
        now = int(store.clock())
        if expiry <= now:
            return None
        row = db.execute("""SELECT preview FROM releases WHERE id=? AND owner=? AND preview IS NOT NULL
                            AND revoked=0 AND removed IS NULL AND (retain_until IS NULL OR retain_until>?)""",
                         (release, store.runs.owner, now)).fetchone()
        if row is None:
            return None
        config = json.loads(row[0])
        if opening:
            return config["entry"], expiry
        root = store.root / release / "site"
        name = path[1:]
        if not name and "/" in config["entry"]:
            return "/" + config["entry"], None
        if not name:
            name = config["entry"]
        elif name.endswith("/"):
            name += "index.html"
        if not valid_path(name):
            return None
        file = root / name
        if len(os.fsencode(file)) >= 4096:
            return None
        if file.is_dir():
            if not path.endswith("/"):
                return path + "/", None
            file = file / "index.html"
        if not file.is_file():
            if not config["spa"] or not navigation or "." in path.rstrip("/").rsplit("/", 1)[-1]:
                return None
            file = root / config["entry"]
        return os.open(file, os.O_RDONLY | os.O_NOFOLLOW), file.name


async def serve(store, release, scope, receive, send):
    from .delivery_tools import send_file
    path = scope["path"]
    headers = Headers(scope=scope)
    def error(status):
        return Response(status_code=status, headers=HEADERS)(scope, receive, send)
    if scope["method"] not in ("GET", "HEAD"):
        return await Response(status_code=405, headers=HEADERS | {"allow": "GET, HEAD"})(scope, receive, send)
    if headers.get("service-worker") or headers.get("sec-fetch-dest") == "serviceworker":
        return await error(403)
    opening = path.startswith(OPEN)
    navigation = (headers.get("sec-fetch-mode", "navigate") == "navigate"
                  and headers.get("sec-fetch-dest", "document") in ("document", "iframe")
                  and "text/html" in headers.get("accept", "").lower())
    result = await anyio.to_thread.run_sync(lookup, store, release, path[len(OPEN):] if opening else session_cookie(headers),
                                            opening, path, navigation)
    if result is None:
        return await error(404)
    item, detail = result
    if opening or detail is None:
        # The grant is in a reserved path; the entire application query survives the clean redirect.
        dest = ("/" if item == "index.html" else "/" + item) if opening else item
        query = scope.get("query_string", b"")
        location = quote(dest, safe="/") + ("?" + quote(query, safe="!$&'()*+,;=:@/?%~-._") if query else "")
        response = Response(status_code=303, headers=HEADERS | {"location": location})
        if opening:
            response.set_cookie(COOKIE, token(store, release, detail, "session"), path="/", secure=True,
                                httponly=True, samesite="lax", max_age=max(0, detail - int(store.clock())))
        return await response(scope, receive, send)
    media = MIME.get(Path(detail).suffix.lower()) or mimetypes.guess_type(detail)[0] or "application/octet-stream"
    await send_file(item, media, HEADERS, None, scope, receive, send)
