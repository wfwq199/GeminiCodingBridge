"""The capability grants byte intake only. No upload endpoint reads uploaded content back."""

import hmac
import json
from functools import partial
import re
import tempfile
from pathlib import Path

import anyio
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response

from . import capacity as cap
from .errors import WorkspaceError

ROUTE = re.compile(
    r"/upload/([0-9a-f]{32})\.([0-9a-f]{64})/(|status|manifest|chunk/[0-9]{1,3}/[0-9]{1,12}|upload\.js|sha256\.js|upload\.css)"
)
UI = Path(__file__).with_name("upload_ui")
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
}


async def serve(store, scope, receive, send):
    req = Request(scope, receive)
    match = ROUTE.fullmatch(scope["path"])

    async def work(fn, *args):
        return await anyio.to_thread.run_sync(fn, *args)

    async def handle():
        if not match or scope.get("raw_path", scope["path"].encode()) != scope["path"].encode():
            raise WorkspaceError("upload_missing")
        task, signature, route = match.groups()
        if not hmac.compare_digest(store.ticket(task), signature):
            raise WorkspaceError("upload_missing")
        if req.method == "GET":
            if route == "status":
                return JSONResponse(await work(partial(store.status, task, web=True)))
            if route in ("", "upload.js", "sha256.js", "upload.css"):
                await work(store.check_task, task)
                mime = "text/javascript" if route.endswith(".js") else "text/css" if route else "text/html"
                return Response((UI / (route or "index.html")).read_bytes(), media_type=mime)
        if req.headers.getlist("origin") not in ([], [store.origin]):
            return Response(status_code=403)
        if (route, req.method) != ("manifest", "POST") and not (
            route.startswith("chunk/") and req.method == "PUT"
        ):
            return Response(status_code=405)
        lengths = req.headers.getlist("content-length")
        if len(lengths) != 1 or not re.fullmatch("[0-9]{1,10}", lengths[0]):
            return Response(status_code=411)
        length = int(lengths[0])
        if length > (65536 if route == "manifest" else cap.CHUNK):
            return Response(status_code=413)
        if route == "manifest":
            await work(store.check_task, task)
            data = bytearray()
            async for block in req.stream():
                if len(data) + len(block) > length:
                    return Response(status_code=413)
                data.extend(block)
            if len(data) != length:
                return Response(status_code=400)
            await work(store.declare, task, json.loads(data))
        else:
            sha = req.headers.get("x-chunk-sha256", "")
            if not re.fullmatch("[0-9a-f]{64}", sha):
                raise WorkspaceError("upload_digest")
            _, idx, offset = route.split("/")

            def preflight():
                with store.lock, store.db() as db:
                    store.check_chunk(db, task, int(idx), int(offset), length)

            # One transient chunk per controller. The worker slot stays available.
            if store.receiving:
                return Response(status_code=429, headers={"Retry-After": "1"})
            store.receiving = True
            try:
                await work(preflight)
                with (cap.reserve(store.root, length, minimum_free=cap.RESERVE + length),
                      tempfile.TemporaryFile(dir=store.root) as out):
                    size = 0
                    async for block in req.stream():
                        size += len(block)
                        if size > length:
                            return Response(status_code=413)
                        await work(out.write, block)
                    await work(store.chunk, task, int(idx), int(offset), length, sha, out)
            finally:
                store.receiving = False
        return JSONResponse({"ok": True})

    try:
        with anyio.fail_after(180):
            response = await handle()
    except WorkspaceError as exc:
        code = {"upload_missing": 404, "upload_conflict": 409, "storage_low": 507, "edit_limit": 413}.get(
            exc.code, 422
        )
        response = JSONResponse({"code": exc.code, "error": str(exc)}, status_code=code)
    except (ValueError, TypeError, ClientDisconnect):
        response = Response(status_code=400)
    except TimeoutError:
        response = Response(status_code=408)
    except OSError:
        response = Response(status_code=507)
    response.headers.update(HEADERS)
    await response(scope, receive, send)
