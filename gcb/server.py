"""Authenticated Streamable HTTP application with opt-in loopback editing."""

import functools
import inspect
import json
import logging
import os
import re
import sys
import threading
import time
from contextlib import ExitStack, asynccontextmanager
from dataclasses import replace
from typing import Annotated, Any

import anyio
from jsonschema import Draft202012Validator
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import AnyHttpUrl, Field, UrlConstraints, ValidationError
from starlette.applications import Starlette
from starlette.datastructures import Headers, MutableHeaders
from starlette.middleware import Middleware
from starlette.responses import Response

from .auth import IntrospectionVerifier
from .config import (
    ACTIVE_RUN_STATES, B02_PROTECTED, EXECUTE_SCOPE, LINUX_CODING, LINUX_EXECUTION, LINUX_PROJECTS,
    MAX_REQUEST_BYTES, MAX_WAIT_MS, SCOPE, TEST_SCOPE, WRITE_SCOPE,
)
from .errors import MESSAGES, WorkspaceError
from .idempotency import Idempotency

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
SCOPE_ERRORS = {WRITE_SCOPE: "write_scope_required", TEST_SCOPE: "test_scope_required",
                EXECUTE_SCOPE: "execute_scope_required"}
SCHEMA_ERROR = "Tool arguments did not match the schema."
# Older clients use these ping labels. They do not select capabilities.
LEGACY_PHASES = {"minimal": "P4", "linux_coding": "P4.2", "linux_execution": "P4.3a",
                 "linux_projects": "P4.3b", "linux_development": "P4.3c"}
ToolOutput = dict[str, Any]


class IssuerUrl(AnyHttpUrl):
    # RFC 8414 compares the issuer identifier exactly, including an empty path.
    _constraints = UrlConstraints(allowed_schemes=["http", "https"], preserve_empty_path=True)


def tool_error(code, message=None, **details):
    text = MESSAGES[code] if message is None else message
    return CallToolResult(content=[TextContent(type="text", text=text)],
                          structuredContent={"code": code, "message": text, **details}, isError=True)


def compact_result(value):
    text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return CallToolResult(content=[TextContent(type="text", text=text)], structuredContent=value)


def _strip_titles(schema):
    if not isinstance(schema, dict):
        return
    schema.pop("title", None)
    for key in ("properties", "patternProperties", "$defs"):
        for item in schema.get(key, {}).values():
            _strip_titles(item)
    for key in ("anyOf", "allOf", "oneOf", "prefixItems"):
        for item in schema.get(key, ()):
            _strip_titles(item)
    for key in ("items", "additionalProperties", "not"):
        _strip_titles(schema.get(key))


class AuditedMCP(FastMCP):
    def __init__(self, audit, tests, *, uploads=None, **settings):
        self.uploads = uploads
        self.audit = audit
        self.tests = tests
        self.call_slots = anyio.CapacityLimiter(4)
        self.wait_slots = threading.BoundedSemaphore(2)
        self.audit_slot = anyio.CapacityLimiter(1)
        self.tool_scopes = {}
        self.argument_validators = {}
        super().__init__(**settings)

    async def list_tools(self):
        tools = await super().list_tools()
        for tool in tools:
            tool.inputSchema["additionalProperties"] = False
            _strip_titles(tool.inputSchema)
            _strip_titles(tool.outputSchema)
        return tools

    async def call_tool(self, name, arguments):
        started = time.monotonic()
        outcome = "internal_error"
        result_bytes = None
        known = name in self.tool_scopes

        def measured(result):
            nonlocal result_bytes
            if getattr(self.audit, "coding", False):
                result_bytes = len(result.model_dump_json(by_alias=True, exclude_none=True).encode("utf-8"))
            return result

        try:
            if not known:
                outcome = "unknown_tool"
                return measured(tool_error(outcome, "Unknown tool."))
            access = get_access_token()
            if access is None or SCOPE not in access.scopes:
                outcome = "read_scope_required"
                return measured(tool_error(outcome, f"This tool requires the {SCOPE} scope."))
            required = self.tool_scopes[name]
            if required is not None and required not in access.scopes:
                outcome = SCOPE_ERRORS[required]
                return measured(tool_error(outcome))
            # Check the raw JSON before FastMCP parses strings or coerces types.
            # Pydantic still builds nested models and enforces strict Python fields.
            if not self.argument_validators:
                self.argument_validators = {
                    tool.name: Draft202012Validator(tool.inputSchema) for tool in await self.list_tools()
                }
            if not self.argument_validators[name].is_valid(arguments):
                outcome = "invalid_arguments"
                return measured(tool_error(outcome, SCHEMA_ERROR))
            try:
                self.call_slots.acquire_nowait()
            except anyio.WouldBlock:
                outcome = "too_busy"
                return measured(tool_error(outcome))
            try:
                result = await super().call_tool(name, arguments)
            finally:
                self.call_slots.release()
            if isinstance(result, tuple) and len(result) == 2 and isinstance(result[1], dict):
                value = result[1]
                if arguments.get("wait_ms") and name in (
                    "run_tests", "run_program", "test_project", "run_command", "get_run"
                ):
                    value = await self._wait_for_run(value, arguments["wait_ms"])
                elif arguments.get("wait_ms") and name == "get_upload_status":
                    value = await self._wait_for_upload(value, arguments.get("cursor", 0), arguments["wait_ms"])
                result = compact_result(value)
            outcome = "ok"
            return measured(result)
        except anyio.get_cancelled_exc_class():
            outcome = "request_cancelled"
            raise
        except Exception as exc:
            cause = exc.__cause__ or exc
            if isinstance(cause, WorkspaceError):
                outcome = cause.code
                return measured(tool_error(outcome, cause.message, **cause.details))
            if isinstance(cause, ValidationError):
                outcome = "invalid_arguments"
                return measured(tool_error(outcome, SCHEMA_ERROR))
            return measured(tool_error(outcome))
        finally:
            try:
                record = functools.partial(self.audit.record, name if known else "unknown", outcome, started,
                                           **({"result_bytes": result_bytes} if result_bytes is not None else {}))
                # A native Task.cancel() can interrupt the request even inside an
                # AnyIO shield. Join a separate shielded writer before leaving.
                async with anyio.create_task_group() as group:
                    group.start_soon(self._write_audit, record)
            except* OSError:
                raise WorkspaceError("audit_unavailable") from None

    async def _write_audit(self, record):
        with anyio.CancelScope(shield=True):
            await anyio.to_thread.run_sync(record, limiter=self.audit_slot)

    async def _wait_for_run(self, accepted, wait_ms):
        # The optional budget begins after the initial read. Archived project
        # receipts already contain the terminal output.
        project = accepted.get("project")
        if project is not None and accepted["state"] not in ACTIVE_RUN_STATES:
            return accepted | {"wait_state": "completed"}
        run_id = accepted["run_id"]

        def wait(deadline, cancelled):
            event = self.tests.completion(run_id)
            while not cancelled.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if event.wait(min(remaining, 0.025)):
                    if cancelled.is_set() or time.monotonic() >= deadline:
                        break
                    return (self.tests.get_test_result(run_id) if project is None
                            else self.tests.get_run(run_id, project))

        return await self._bounded_wait(accepted, wait_ms, wait)

    async def _wait_for_upload(self, accepted, cursor, wait_ms):
        if accepted["state"] in ("ready", "imported"):
            return accepted | {"wait_state": "completed"}

        def wait(deadline, cancelled):
            while (remaining := deadline - time.monotonic()) > 0:
                final = remaining <= 0.16
                if cancelled.wait(max(0, remaining - 0.01) if final else 0.15):
                    break
                result = self.uploads.status(accepted["upload_id"], cursor, ready_only=not final)
                if result is not None:
                    if result["state"] in ("waiting", "receiving"):
                        result["wait_state"] = "wait_budget_elapsed"
                    return result

        return await self._bounded_wait(accepted, wait_ms, wait)

    async def _bounded_wait(self, accepted, wait_ms, wait):
        elapsed = accepted | {"wait_state": "wait_budget_elapsed"}
        deadline = time.monotonic() + wait_ms / 1000
        cancelled = threading.Event()

        def finish():
            # The worker owns its slot until it actually exits. A slow read
            # already in progress at timeout must not allow unbounded new reads.
            if not self.wait_slots.acquire(blocking=False):
                return accepted | {"wait_state": "wait_capacity"}
            try:
                if cancelled.is_set() or time.monotonic() >= deadline:
                    return elapsed
                result = wait(deadline, cancelled)
                if result is None or time.monotonic() >= deadline:
                    return elapsed
                return {"wait_state": "completed"} | result
            finally:
                self.wait_slots.release()

        try:
            with anyio.move_on_after(wait_ms / 1000):
                return await anyio.to_thread.run_sync(finish, abandon_on_cancel=True)
            return elapsed
        finally:
            cancelled.set()


class IngressGuard:
    """Reject unexpected authorities and bodies before OAuth or MCP processing."""

    def __init__(self, app, settings, deliveries=None, verifier=None):
        self.app = app
        self.deliveries = deliveries
        self.verifier = verifier
        self.bounded_app = RequestBodyLimitMiddleware(app, MAX_REQUEST_BYTES)
        self.hosts = settings.allowed_hosts
        self.origins = settings.allowed_origins
        scopes = [SCOPE]
        if settings.edit_enabled:
            scopes.append(WRITE_SCOPE)
        if settings.tool_profile in LINUX_EXECUTION:
            scopes.append(EXECUTE_SCOPE)
        if settings.test_enabled:
            scopes.append(TEST_SCOPE)
        metadata_routes = create_protected_resource_routes(
            AnyHttpUrl(settings.resource_url), [IssuerUrl(settings.issuer_url)], scopes,
        )
        self.challenge_scopes = " ".join(scopes) if settings.tool_profile in LINUX_CODING else SCOPE
        self.metadata_path = metadata_routes[0].path
        self.metadata_app = Starlette(routes=metadata_routes)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = Headers(scope=scope)
        hosts = headers.getlist("host")
        origins = headers.getlist("origin")
        authorization = headers.getlist("authorization")
        if len(hosts) == 1 and self.deliveries and self.deliveries.policy.preview_domain:
            host = hosts[0]
            prefix, _, suffix = host.partition(".")
            if suffix == self.deliveries.policy.preview_domain and re.fullmatch("p-[0-9a-f]{32}", prefix):
                from .previews import serve
                return await serve(self.deliveries, prefix[2:], scope, receive, send)
        if len(hosts) != 1 or hosts[0] not in self.hosts:
            return await Response("Invalid Host header", 421)(scope, receive, send)
        if self.deliveries is not None and scope["path"].startswith("/files/"):
            from .delivery_tools import download
            return await download(self.deliveries, self.verifier, scope, receive, send)
        if self.deliveries and self.deliveries.uploads and scope["path"].startswith("/upload/"):
            from .upload_http import serve
            return await serve(self.deliveries.uploads, scope, receive, send)
        if origins and (len(origins) != 1 or origins[0] not in self.origins):
            return await Response("Invalid Origin header", 403)(scope, receive, send)
        if len(authorization) > 1:
            return await Response("Invalid Authorization header", 400)(scope, receive, send)

        if scope["path"] == self.metadata_path:
            return await self.metadata_app(scope, receive, send)
        if scope["path"] != "/mcp":
            return await Response("Not Found", 404)(scope, receive, send)

        async def send_challenge(message):
            if message["type"] == "http.response.start" and message["status"] in (401, 403):
                response_headers = MutableHeaders(scope=message)
                challenge = response_headers.get("www-authenticate", "")
                if challenge.startswith("Bearer "):
                    response_headers["www-authenticate"] = f'{challenge}, scope="{self.challenge_scopes}"'
            await send(message)

        if scope["method"] != "POST":
            return await self.app(scope, receive, send_challenge)

        deadline = time.monotonic() + 5

        async def bounded_receive():
            with anyio.fail_after(max(0, deadline - time.monotonic())):
                return await receive()

        try:
            return await self.bounded_app(scope, bounded_receive, send_challenge)
        except TimeoutError:
            return await Response("Request body timed out", 408)(scope, receive, send)


class DisableMcpGet:
    """Decline standalone SSE after authentication for this request-response server."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if (scope["type"] == "http" and scope["path"] == "/mcp" and scope["method"] == "GET"
                and SCOPE in scope["auth"].scopes):
            return await Response(status_code=405, headers={"allow": "POST"})(scope, receive, send)
        return await self.app(scope, receive, send)


def create_app(settings, secret, *, transport=None):
    with ExitStack() as startup:
        if sys.platform == "linux":
            audit, ws, edit, tests, deliveries = _open_linux_resources(settings, startup)
            git = None
        elif os.name == "nt":
            audit, ws, git, edit, tests = _open_windows_resources(settings, startup)
            deliveries = None
        else:
            raise ValueError("Unsupported GCB platform")
        verifier = IntrospectionVerifier(settings, secret, transport=transport)
        app = build_mcp_app(settings, verifier, audit, edit or ws, git, edit, tests, deliveries)
        resources = startup.pop_all()

    original_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(app):
        async def clean_periodically():
            while True:
                await anyio.sleep(3600)
                for resource in (deliveries, deliveries.uploads):
                    if resource is not None:
                        try:
                            await anyio.to_thread.run_sync(resource.clean)
                        except Exception:
                            logging.exception("%s cleanup failed", type(resource).__name__)

        try:
            async with original_lifespan(app):
                async with anyio.create_task_group() as group:
                    if deliveries is not None:
                        group.start_soon(clean_periodically)
                    try:
                        yield
                    finally:
                        group.cancel_scope.cancel()
        finally:
            try:
                await verifier.http.aclose()
            finally:
                resources.close()

    app.router.lifespan_context = lifespan
    return app


def _open_linux_resources(settings, startup):
    from .linux_audit import LinuxAudit

    settings.validate_linux_storage()
    profile = settings.tool_profile
    audit = LinuxAudit(settings.audit_dir, coding=profile in LINUX_CODING,
                       execution=profile in LINUX_EXECUTION, projects=profile in LINUX_PROJECTS)
    startup.callback(audit.close)
    if profile == "minimal":
        return audit, None, None, None, None
    if profile in LINUX_PROJECTS:
        projects, runs, deliveries = _open_projects(settings, startup, audit)
        return audit, projects, None, runs, deliveries

    from .linuxfs import check_task_parent
    from .publication import Publication
    from .workspace import Workspace

    check_task_parent(settings.edit_task_root.parent)
    publication = Publication.load(settings.manifest_path)
    ws = startup.enter_context(Workspace(settings.workspace_root, publication))
    edit = _open_edit(settings, startup, ws, audit)
    runs = None
    if profile == "linux_execution":
        from .project_runs import ProjectRuns
        runs = ProjectRuns(edit, audit, settings)
        startup.callback(runs.close)
    return audit, ws, edit, runs, None


def _open_projects(settings, startup, audit):
    from .project_runs import ProjectRuns
    from .projects import Projects

    def record(operation, revision):
        audit.record(operation, "edit_intent", time.monotonic(), revision=revision)

    projects = Projects(settings.edit_task_root, record)
    projects.clean_scratch()
    job = results = None
    if settings.tool_profile == "linux_development":
        from .command_results import CommandResults
        from .linux_job import LinuxJob
        results = CommandResults(projects)
        job = LinuxJob(development=True)
    runs = ProjectRuns(None, audit, settings, projects=projects, state=settings.project_run_dir,
                       results=results, job=job)
    startup.callback(runs.close)
    deliveries = None
    if settings.delivery:
        from . import capacity
        from .deliveries import Deliveries
        deliveries = Deliveries(settings.delivery, settings.resource_url, projects, runs)
        if capacity.ENABLED:
            from .uploads import Uploads
            deliveries.uploads = Uploads(deliveries)
    return projects, runs, deliveries


def _open_edit(settings, startup, ws, audit):
    from .edits import EditTask

    limits = settings.task_limits
    if len(ws.publication.files) > limits.max_files:
        raise WorkspaceError("edit_limit")
    base = {}
    total = 0
    for parts in ws.publication.files:
        raw = ws.published_raw(parts)
        total += len(raw)
        if total > limits.max_bytes:
            raise WorkspaceError("edit_limit")
        base["/".join(parts)] = raw

    def record_intent(operation, revision):
        audit.record(operation, "edit_intent", time.monotonic(), revision=revision)

    protected = B02_PROTECTED if settings.tool_profile == "linux_execution" else ()
    if protected:
        if set(base) != {"fare.py", *protected}:
            raise WorkspaceError("task_drift")
        limits = replace(limits, max_new_files=0)
    edit = EditTask(settings.edit_task_root, base, record_intent, limits, protected_files=protected)
    startup.callback(edit.close)
    return edit


def _open_windows_resources(settings, startup):
    from .audit import Audit
    from .gitview import GitView
    from .publication import Publication
    from .test_profiles import REVIEWED_SNAPSHOTS, SUITE_SHA256, SUITE_SOURCE, load_test_profiles
    from .test_runs import TestRunManager
    from .workspace import Workspace

    minimal = settings.tool_profile == "minimal"
    publication = None if minimal else Publication.load(settings.manifest_path)
    profiles = load_test_profiles(settings.test_profiles_file, protected_roots=(
        settings.workspace_root, settings.edit_task_root, settings.test_scratch_dir, settings.audit_dir,
        settings.git_scratch_dir, settings.manifest_path,
    )) if settings.test_enabled else {}
    uses_worker = any(profile.mode == "reviewed_fixture" for profile in profiles.values())
    if uses_worker and settings.test_scratch_dir is None:
        raise ValueError("Reviewed fixture testing requires a dedicated NTFS scratch directory")
    ws = None if minimal else startup.enter_context(Workspace(settings.workspace_root, publication))
    audit = Audit(settings.audit_dir)
    startup.callback(audit.close)
    git = None
    edit = None
    tests = None
    if settings.edit_enabled:
        edit = _open_edit(settings, startup, ws, audit)
    if profiles:
        worker = None
        if uses_worker:
            from .test_worker import ReviewedWorker

            worker = ReviewedWorker(settings.test_scratch_dir, REVIEWED_SNAPSHOTS, SUITE_SOURCE, SUITE_SHA256)
            startup.callback(worker.close)

        def capture_test_snapshot(expected):
            with edit.store.mutex:
                head, data = edit.store.current(expected)
                return head["revision"], data

        def record_test_intent(operation, revision):
            audit.record(operation, "test_intent", time.monotonic(), revision=revision)

        tests = TestRunManager(profiles, capture_test_snapshot, lambda: edit.get_workspace_info()["revision"],
                               record_test_intent, worker=worker)
        startup.callback(tests.close)
    if settings.git_enabled:
        executable = settings.find_git()
        if not executable or not publication.git_blobs:
            raise ValueError("Git requires an approved executable and explicit Git publication entries")
        git = GitView(ws, executable, scratch_root=settings.git_scratch_dir)
        startup.callback(git.close)
    return audit, ws, git, edit, tests


def _instructions(profile, edit, tests, deliveries):
    if profile == "minimal":
        return "Check the authenticated connection."
    if profile in LINUX_PROJECTS:
        instructions = ("Read a known project directly without selecting it. Create a new ID directly. "
                        "For direct edits and new runs, use select_project only if needed. Selection is shared. "
                        "Use the revision returned by create_project or select_project. "
                        "Batch edits and pin the revision. For short runs use wait_ms=1500. Only while starting or "
                        "running, use get_run with the same project, run_id and wait_ms=1500. Check revision_status.")
        if profile == "linux_development":
            instructions += (" Use run_command offline. If source_changes is positive, inspect source_change_preview. "
                             "Review details as needed. Apply only verified, authorized edits to the original project.")
    elif profile in LINUX_CODING:
        instructions = ("Edit the authorized task. Reads include revision. Preview before applying patches. "
                        "Use get_changes to check your edits.")
        if profile == "linux_execution":
            instructions += " Run the program or public tests on an exact revision. Read stderr and check revision_status."
    elif edit is not None:
        instructions = ("Edit the local fixture only. Read current revisions and file digests before editing. "
                        "Preview before applying patches. Use get_changes to verify edits.")
        if tests is not None:
            instructions += (" Test exact revisions with registered profiles. Simulation does not execute code. "
                             "Check execution and revision_status before using results.")
    else:
        return "Read the authorized workspace."
    if deliveries is not None:
        instructions += " Select the project for a new publication if needed."
        if deliveries.policy.access_mode == "owner_oauth":
            instructions += " publish_artifact downloads require the owner's OAuth bearer token. Never share tokens."
        else:
            instructions += " Use publish_artifact for requested downloads. Anyone with the HTTPS link can download."
        if deliveries.policy.preview_domain:
            instructions += (" For static apps publish the build ZIP with preview_entry set to its HTML entry. "
                             "Return preview.url and the download URLs as separate clickable Markdown links.")
        if deliveries.uploads:
            instructions += (" Create uploads by project without switching. Share the clickable URL. On return (including '已上传，继续'), resume "
                             "the original task. If mode and targets are clear, call import_upload directly. "
                             "Use the returned revision and any worker_path. Check status only for progress or unknown names. "
                             "For XLSX/PDF install openpyxl "
                             "and pypdf via python3 -m pip install --no-index --require-hashes -r /p53-processing.lock.")
    return instructions


def build_mcp_app(settings, verifier, audit, ws, git, edit, tests, deliveries=None):
    instructions = _instructions(settings.tool_profile, edit, tests, deliveries)
    mcp = AuditedMCP(
        audit, tests, uploads=deliveries.uploads if deliveries else None,
        name="Gemini Coding Bridge", instructions=instructions,
        stateless_http=True, json_response=True, max_request_body_size=MAX_REQUEST_BYTES,
        token_verifier=verifier,
        auth=AuthSettings(issuer_url=IssuerUrl(settings.issuer_url),
                          resource_server_url=AnyHttpUrl(settings.resource_url),
                          required_scopes=[SCOPE], validate_token_resource=True),
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True, allowed_hosts=settings.allowed_hosts,
            allowed_origins=list(settings.allowed_origins),
        ),
    )
    receipts = Idempotency()
    workspace = str(settings.edit_task_root or settings.workspace_root).casefold()

    def tool(fn, *, annotations=READ_ONLY, required_scope=None, keyed=False, description=None, audit_intent=False):
        signature = inspect.signature(fn)

        def invoke(*args, **kwargs):
            # Task commits and runs record their own intents. Other persistent
            # effects need a durable audit before entering the handler.
            if audit_intent:
                try:
                    audit.record(fn.__name__, "mutation_intent", time.monotonic())
                except OSError:
                    raise WorkspaceError("audit_unavailable") from None
            if not keyed:
                return fn(*args, **kwargs)
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            arguments = dict(bound.arguments)
            key = arguments.pop("idempotency_key")
            if key is None:
                return fn(**arguments)
            access = get_access_token()
            identity = (settings.issuer_url, access.subject, access.client_id, workspace)
            return receipts.invoke(identity, fn.__name__, key, arguments, lambda: fn(**arguments))

        @functools.wraps(fn)
        async def execute(*args, **kwargs):
            return await anyio.to_thread.run_sync(functools.partial(invoke, *args, **kwargs))

        mcp.tool(annotations=annotations, description=description)(execute)
        mcp.tool_scopes[fn.__name__] = required_scope
        return execute

    @tool
    def ping() -> ToolOutput:
        """Check authenticated connectivity. Use profile for project capabilities; phase is for older clients."""
        phase = LEGACY_PHASES.get(settings.tool_profile)
        if phase is None:
            phase = "P3" if tests is not None else "P2" if edit else "P1.2"
        reply = {"status": "ok", "bridge": "Gemini Coding Bridge", "phase": phase}
        if settings.tool_profile in LINUX_PROJECTS:
            reply["profile"] = settings.tool_profile
        return reply

    if settings.tool_profile in LINUX_PROJECTS:
        from .project_tools import register
        register(tool, ws, tests)
        if deliveries is not None:
            from .delivery_tools import register as register_deliveries
            register_deliveries(tool, deliveries)
            if deliveries.uploads:
                from .upload_tools import register as register_uploads
                register_uploads(tool, deliveries.uploads)
    elif settings.tool_profile != "minimal":
        _register_workspace_tools(tool, ws, git, edit, tests, settings)

    app = mcp.streamable_http_app()
    # This middleware needs authentication results. Keep it inside the SDK auth middleware.
    app.user_middleware.append(Middleware(DisableMcpGet))
    app.add_middleware(IngressGuard, settings=settings, deliveries=deliveries, verifier=verifier)
    return app


def _register_workspace_tools(tool, ws, git, edit, tests, settings):
    from .patches import MAX_PATCH_BYTES
    from .workspace import (
        MAX_FILE_BYTES, MAX_LIST_ENTRIES, MAX_PATH_LENGTH, MAX_READ_LINES, MAX_SEARCH_MATCHES,
    )

    FILE = Annotated[str, Field(strict=True, min_length=1, max_length=MAX_PATH_LENGTH,
                                description="Workspace-relative source-file path.")]
    DIRECTORY = Annotated[str, Field(strict=True, min_length=1, max_length=MAX_PATH_LENGTH,
                                     description="Workspace-relative directory. Use '.' for its root.")]
    FIRST_LINE = Annotated[int, Field(strict=True, ge=1, le=MAX_FILE_BYTES + 1, description="First line, 1-based.")]
    LINE_COUNT = Annotated[int, Field(strict=True, ge=1, le=MAX_READ_LINES, description="Maximum number of lines.")]
    LIST_COUNT = Annotated[int, Field(strict=True, ge=1, le=MAX_LIST_ENTRIES, description="Maximum directory entries.")]
    MATCH_COUNT = Annotated[int, Field(strict=True, ge=1, le=MAX_SEARCH_MATCHES, description="Maximum matching lines.")]
    QUERY = Annotated[str, Field(strict=True, min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f]+$",
                                  description="Literal case-sensitive text to find.")]
    STAGED = Annotated[bool, Field(strict=True, description="Compare HEAD to index when true, index to file otherwise.")]
    CREATES_RESOURCE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
    MODIFIES_FILES = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)
    REVISION = Annotated[int, Field(strict=True, ge=0, le=settings.task_limits.max_revisions)]
    CHANGE_CURSOR = Annotated[int, Field(strict=True, ge=0, le=settings.task_limits.max_files)]
    INCLUDE_HISTORY = Annotated[bool, Field(strict=True)]
    PATCH = Annotated[str, Field(strict=True, min_length=1, max_length=MAX_PATCH_BYTES)]
    EDIT_TEXT = Annotated[str, Field(strict=True, max_length=MAX_FILE_BYTES)]
    OLD_TEXT = Annotated[str, Field(strict=True, min_length=1, max_length=MAX_FILE_BYTES)]
    DIGEST = Annotated[str, Field(strict=True, min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")]
    IDEMPOTENCY_KEY = Annotated[str, Field(strict=True, min_length=16, max_length=64, pattern=r"^[A-Za-z0-9_-]{16,64}$")]
    WAIT_MS = Annotated[int, Field(strict=True, ge=0, le=MAX_WAIT_MS, description="Optional bounded wait in milliseconds.")]
    PROFILE_ID = Annotated[str, Field(strict=True, min_length=1, max_length=32, pattern=r"^[a-z][a-z0-9_-]{0,31}$")]
    RUN_ID = Annotated[str, Field(strict=True, min_length=32, max_length=32, pattern=r"^[0-9a-f]{32}$")]
    CANCELS_TEST = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)

    @tool
    def get_workspace_info() -> ToolOutput:
        """Get workspace revision and limits."""
        limits = {"root": ".", "read_only": edit is None, "max_file_bytes": MAX_FILE_BYTES,
                  "max_read_lines": MAX_READ_LINES, "max_list_entries": MAX_LIST_ENTRIES,
                  "max_search_matches": MAX_SEARCH_MATCHES}
        if settings.tool_profile in LINUX_CODING:
            limits["task_limits"] = vars(edit.store.limits).copy()
        if settings.tool_profile == "linux_execution":
            limits.update(project="b02", program="main.py", public_test="test_public.py",
                          protected_files=list(edit.store.protected_files))
        return limits if edit is None else limits | edit.get_workspace_info()

    @tool
    def list_files(path: DIRECTORY = ".", limit: LIST_COUNT = 50) -> ToolOutput:
        """List approved entries in one directory."""
        return ws.list_files(path, limit)

    @tool
    def read_file(path: FILE, start_line: FIRST_LINE = 1, max_lines: LINE_COUNT = 80) -> ToolOutput:
        """Read an approved UTF-8 line range."""
        return ws.read_file(path, start_line, max_lines)

    @tool
    def search_code(query: QUERY, path: DIRECTORY = ".", limit: MATCH_COUNT = 20) -> ToolOutput:
        """Search approved files for literal text."""
        return ws.search_code(query, path, limit)

    @tool
    def get_file_info(path: FILE) -> ToolOutput:
        """Get approved file size and task digest when editing."""
        return ws.get_file_info(path)

    if edit is not None:
        preview_tool = functools.partial(tool, required_scope=WRITE_SCOPE)
        create_tool = functools.partial(tool, annotations=CREATES_RESOURCE, required_scope=WRITE_SCOPE, keyed=True)
        modify_tool = functools.partial(tool, annotations=MODIFIES_FILES, required_scope=WRITE_SCOPE, keyed=True)

        @preview_tool
        def preview_patch(patch: PATCH, expected_revision: REVISION) -> ToolOutput:
            """Validate a unified patch for existing task files and return a revision-bound preview."""
            return edit.preview_patch(patch, expected_revision)

        @modify_tool
        def apply_patch(patch: PATCH, expected_revision: REVISION, preview_id: DIGEST,
                        idempotency_key: IDEMPOTENCY_KEY | None = None) -> ToolOutput:
            """Apply the exact preview at its revision."""
            return edit.apply_patch(patch, expected_revision, preview_id)

        @create_tool
        def create_file(path: FILE, content: EDIT_TEXT, expected_revision: REVISION,
                        idempotency_key: IDEMPOTENCY_KEY | None = None) -> ToolOutput:
            """Create a new UTF-8 text file in an existing approved task directory."""
            return edit.create_file(path, content, expected_revision)

        @modify_tool
        def replace_text(path: FILE, old_text: OLD_TEXT, new_text: EDIT_TEXT, expected_revision: REVISION,
                         expected_sha256: DIGEST, idempotency_key: IDEMPOTENCY_KEY | None = None) -> ToolOutput:
            """Replace exactly one literal occurrence in the expected task file."""
            return edit.replace_text(path, old_text, new_text, expected_revision, expected_sha256)

        @tool
        def get_changes(cursor: CHANGE_CURSOR = 0, expected_revision: REVISION | None = None,
                        include_history: INCLUDE_HISTORY = True) -> ToolOutput:
            """Page diffs against the immutable base. Pin the revision across pages."""
            return edit.get_changes(cursor, expected_revision=expected_revision, include_history=include_history)

        @modify_tool
        def rollback_changes(target_revision: REVISION, expected_revision: REVISION,
                             idempotency_key: IDEMPOTENCY_KEY | None = None) -> ToolOutput:
            """Restore an earlier state in a new revision."""
            return edit.rollback_changes(target_revision, expected_revision)

    if settings.tool_profile == "linux_execution":
        start = functools.partial(tool, annotations=CREATES_RESOURCE, required_scope=EXECUTE_SCOPE)
        STDIN = Annotated[str, Field(strict=True, max_length=4096)]

        @start
        def run_program(expected_revision: REVISION, idempotency_key: IDEMPOTENCY_KEY,
                        stdin: STDIN = "", wait_ms: WAIT_MS = 0) -> ToolOutput:
            """Run the project's main.py with text stdin on an isolated copy of the specified revision."""
            return tests.start("run_program", expected_revision, stdin, idempotency_key)

        @start
        def test_project(expected_revision: REVISION, idempotency_key: IDEMPOTENCY_KEY,
                         wait_ms: WAIT_MS = 0) -> ToolOutput:
            """Run the project's public unittest suite on an isolated copy of the specified revision."""
            return tests.start("test_project", expected_revision, "", idempotency_key)

        @tool
        def get_run(run_id: RUN_ID) -> ToolOutput:
            """Get run state, revision identity, exit status and bounded project stdout/stderr."""
            return tests.get_run(run_id)

        @functools.partial(tool, annotations=CANCELS_TEST, required_scope=EXECUTE_SCOPE)
        def cancel_run(run_id: RUN_ID) -> ToolOutput:
            """Request cancellation of this run and its descendants."""
            return tests.cancel_run(run_id)

    elif tests is not None:
        start_test = functools.partial(tool, annotations=CREATES_RESOURCE, required_scope=TEST_SCOPE, keyed=True)
        cancel_test = functools.partial(tool, annotations=CANCELS_TEST, required_scope=TEST_SCOPE, keyed=True)

        @tool
        def list_test_profiles() -> ToolOutput:
            """List operator-registered test profiles and their resource limits."""
            return tests.list_test_profiles()

        @start_test
        def run_tests(profile_id: PROFILE_ID, expected_revision: REVISION, wait_ms: WAIT_MS = 0,
                      idempotency_key: IDEMPOTENCY_KEY | None = None) -> ToolOutput:
            """Start tests for one revision. Optional bounded wait returns a result or ticket."""
            return tests.run_tests(profile_id, expected_revision)

        @tool
        def get_test_status(run_id: RUN_ID) -> ToolOutput:
            """Return job state, tested revision, snapshot digest and execution mode."""
            return tests.get_test_status(run_id)

        @tool
        def get_test_result(run_id: RUN_ID) -> ToolOutput:
            """Return bounded test diagnostics and the version they belong to."""
            return tests.get_test_result(run_id)

        @cancel_test
        def cancel_test_run(run_id: RUN_ID, idempotency_key: IDEMPOTENCY_KEY | None = None) -> ToolOutput:
            """Request termination of the active test job and all its child processes."""
            return tests.cancel_test_run(run_id)

    if git is not None:
        @tool
        def git_status(limit: LIST_COUNT = 50) -> ToolOutput:
            """List staged, unstaged and untracked changes for paths approved for Git."""
            return git.status(limit)

        @tool
        def git_diff(path: FILE, staged: STAGED = False) -> ToolOutput:
            """Return a bounded unified diff for one path and its approved content."""
            return git.diff(path, staged)
