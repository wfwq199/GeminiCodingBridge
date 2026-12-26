"""Authenticated project management and the separate bearer-link download route."""
from functools import partial
import os
import re
from typing import Annotated, Literal

import anyio
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.types import ToolAnnotations
from pydantic import Field
from starlette.datastructures import Headers
from starlette.responses import FileResponse, Response

from .auth import IntrospectionUnavailable
from .config import SCOPE, WRITE_SCOPE
from .errors import WorkspaceError
from .project_tools import Key, PathArg, Project, Result, Revision, RunID

Kind = Literal["source_zip", "build_zip", "build_file"]
SINGLE_BYTE_RANGE = re.compile(r"bytes=([0-9]*)-([0-9]*)", re.IGNORECASE | re.ASCII)
RANGE_UNIT = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")


def invalid_range_status(ranges, size):
    value = ranges[0]
    if len(ranges) != 1 or len(value) > 80 or "," in value:
        return 416
    match = SINGLE_BYTE_RANGE.fullmatch(value.strip())
    if match is None:
        return 400
    first, last = match.groups()
    if first:
        if last and int(last) < int(first):
            return 400
        return 416 if int(first) >= size else None
    if not last:
        return 400
    return 416 if not size or int(last) == 0 else None


def register(tool, deliveries):
    write = partial(tool, required_scope=WRITE_SCOPE, audit_intent=True, annotations=ToolAnnotations(
        readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False))

    description = ("Publish directly, without an export step. For build_zip or build_file pass a successful run_id with unchanged "
                   "sources. For build_file also pass its exact ZIP member. Optional test_run_id must match the "
                   "snapshot. Reuse idempotency_key on retry. Report access_until as the current link deadline.")
    if deliveries.policy.access_mode == "owner_oauth":
        description += " Each download requires the owner's OAuth bearer token."
    else:
        description += " Anyone with objects[].url can download. Return clickable links."
    if deliveries.policy.preview_domain:
        description += (" For a site include build_zip and set preview_entry to its HTML path."
                        " Use spa for client-side routes. Return preview.url.")

    @partial(write, description=description)
    def publish_artifact(project: Project, revision: Revision,
                         objects: Annotated[list[Kind], Field(min_length=1, max_length=3)],
                         run_id: RunID | None = None, member: PathArg | None = None,
                         test_run_id: RunID | None = None, idempotency_key: Key | None = None,
                         preview_entry: PathArg | None = None, spa: bool = False) -> Result:
        return deliveries.publish(project, revision, objects, run_id, member, test_run_id, idempotency_key,
                                  preview_entry, spa)

    if deliveries.policy.preview_domain:
        @write
        def enable_static_preview(project: Project, delivery_id: RunID, entry: PathArg = "index.html",
                                  spa: bool = False) -> Result:
            """Enable a stable preview on a retained build ZIP without rebuilding. Return preview and download URLs."""
            return deliveries.enable_preview(project, delivery_id, entry, spa)

    @tool
    def list_deliveries(project: Project,
                        before: Annotated[int, Field(ge=1, le=2**63-1)] | None = None) -> Result:
        """List up to 20 frozen manifests newest first for this project. Continue with next_before."""
        return deliveries.listing(project, before)

    @partial(tool, annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False))
    def get_delivery(project: Project, delivery_id: RunID, issue_links: bool = False) -> Result:
        """Inspect a manifest. Set issue_links for fresh URLs. access_until also accounts for storage retention."""
        if issue_links and WRITE_SCOPE not in get_access_token().scopes:
            raise WorkspaceError("write_scope_required")
        return deliveries.get(project, delivery_id, issue_links)

    @partial(write, annotations=ToolAnnotations(
        readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False))
    def revoke_delivery(project: Project, delivery_id: RunID) -> Result:
        """Disable downloads and previews permanently, including open preview sessions.
        Uses the named project and delivery ID even after switching projects. Retained bytes are not deleted."""
        return deliveries.manage(project, delivery_id, "revoke")

    @partial(write, annotations=ToolAnnotations(
        readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False))
    def manage_delivery_retention(project: Project, delivery_id: RunID, action: Literal["extend", "keep", "delete"],
                                  days: Annotated[int, Field(ge=1, le=36500)] | None = None) -> Result:
        """Extend retention to at least 'days' from now, keep indefinitely, or delete retained bytes and links.
        Supply days only for extend. Historical manifest metadata remains queryable."""
        return deliveries.manage(project, delivery_id, action, days)


async def download(store, verifier, scope, receive, send):
    headers = {"cache-control": "private, no-store", "referrer-policy": "no-referrer",
               "x-content-type-options": "nosniff", "content-security-policy": "default-src 'none'; sandbox"}
    if scope["method"] not in ("GET", "HEAD"):
        return await Response(status_code=405, headers=headers | {"allow": "GET, HEAD"})(scope, receive, send)
    path = scope["path"]
    if scope.get("query_string") or scope.get("raw_path", path.encode()) != path.encode():
        return await Response(status_code=404, headers=headers)(scope, receive, send)
    if store.policy.access_mode == "owner_oauth":
        auth = Headers(scope=scope).getlist("authorization")
        scheme, _, value = auth[0].partition(" ") if len(auth) == 1 else ("", "", "")
        try:
            access = await verifier.introspect(value) if scheme.lower() == "bearer" else None
        except IntrospectionUnavailable:
            return await Response(status_code=503, headers=headers)(scope, receive, send)
        if access is None or SCOPE not in access.scopes:
            return await Response(status_code=401, headers=headers | {"www-authenticate": "Bearer"})(scope, receive, send)
    opened = await anyio.to_thread.run_sync(store.open_download, path[len("/files/"):])
    if opened is None:
        return await Response(status_code=404, headers=headers)(scope, receive, send)
    fd, obj = opened
    await send_file(fd, "application/octet-stream", headers | {"etag": '"' + obj["sha256"] + '"'},
                    obj["filename"], scope, receive, send)


async def send_file(fd, media_type, headers, filename, scope, receive, send):
    try:
        # Pin the inode across a concurrent revoke/delete and use Starlette's bounded file/range streamer.
        # Only a single range is needed for browser resume.
        info = os.fstat(fd)
        response = FileResponse(f"/proc/self/fd/{fd}", media_type=media_type, stat_result=info,
                                filename=filename, headers=headers)
        request_headers = Headers(scope=scope)
        ranges = request_headers.getlist("range")
        if ranges:
            validator = request_headers.get("if-range")
            unit, separator, _ = ranges[0].partition("=")
            unknown_unit = separator and unit.lower() != "bytes" and RANGE_UNIT.fullmatch(unit)
            validators = (response.headers["etag"], response.headers["last-modified"])
            if scope["method"] == "HEAD" or unknown_unit or (validator is not None and validator not in validators):
                scope = {**scope, "headers": [(name, value) for name, value in scope["headers"] if name != b"range"]}
            elif status := invalid_range_status(ranges, info.st_size):
                error_headers = headers | {"content-range": f"bytes */{info.st_size}"} if status == 416 else headers
                return await Response(status_code=status, headers=error_headers)(scope, receive, send)
        await response(scope, receive, send)
    finally:
        os.close(fd)
