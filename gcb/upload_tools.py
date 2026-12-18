import time
from functools import partial
from typing import Annotated, Literal

from mcp.types import ToolAnnotations
from pydantic import Field

from .config import WRITE_SCOPE
from .errors import WorkspaceError
from .project_tools import PathArg, Project, Result, Revision, RunID, Wait


def register(tool, uploads):
    write = partial(
        tool,
        required_scope=WRITE_SCOPE,
        audit_intent=True,
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False
        ),
    )

    @write
    def create_upload(
        project: Project,
        expected_revision: Revision | None = None,
        valid_hours: Annotated[int, Field(ge=1, le=168)] = 24,
    ) -> Result:
        """Create a private upload task. For existing selected projects pin expected_revision.
        Omit it to reserve the intent to create a new project on import. Show url as a clickable Markdown link.
        After uploading the user may return to this conversation and say '已上传，继续'."""
        return uploads.create(project, expected_revision, valid_hours)

    @tool
    def get_upload_status(
        upload_id: RunID,
        cursor: Annotated[int, Field(ge=0)] = 0,
        wait_ms: Wait = 0,
    ) -> Result:
        """Read uploaded names, byte offsets and SHA-256. If ready, call import_upload for the same task."""
        deadline = time.monotonic() + wait_ms / 1000
        while True:
            result = uploads.status(upload_id, cursor)
            delay = deadline - time.monotonic()
            if delay <= 0 or result["state"] in ("ready", "imported"):
                return result
            time.sleep(min(0.15, delay))

    @partial(
        write,
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=True, idempotentHint=True, openWorldHint=False
        ),
    )
    def import_upload(
        upload_id: RunID,
        mode: Literal["raw", "text", "unpack"] = "raw",
        paths: dict[str, PathArg] | None = None,
    ) -> Result:
        """Import all verified files in one revision. raw preserves arbitrary bytes under /attachments/<path>.
        text stores unchanged, eligible UTF-8 in the source tree. unpack classifies a single ZIP into editable
        sources and read-only assets at their original paths. paths maps uploaded names to target names for raw/text.
        Use a new raw path for private data. Raw cannot overwrite managed text. Replacing a relative asset
        keeps it in source ZIPs. Process inputs before publishing outputs."""
        return uploads.apply(upload_id, mode, paths or {})

    @tool
    def list_attachments(
        project: Project, revision: Revision | None = None, cursor: Annotated[int, Field(ge=0)] = 0
    ) -> Result:
        """Page the selected project's revision-bound binary inputs. Use worker_path to access exact bytes."""
        with uploads.projects.store(project) as store:
            if revision is None:
                revision = store.revisions[-1]["revision"]
            if revision >= len(store.revisions):
                raise WorkspaceError("edit_conflict")
            items = sorted(store.revisions[revision].get("attachments", {}).items())
            return dict(
                project=project,
                revision=revision,
                files=[
                    dict(path=k, worker_path="/attachments/" + k, **v) for k, v in items[cursor : cursor + 32]
                ],
                next_cursor=cursor + 32 if cursor + 32 < len(items) else None,
            )

    @partial(
        tool,
        required_scope=WRITE_SCOPE,
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False
        ),
    )
    def remove_attachment(project: Project, expected_revision: Revision, path: PathArg) -> Result:
        """Remove one attachment in a new revision. Older revisions and releases retain the original bytes."""
        with uploads.projects.store(project) as store:
            head, tree = store.opened(expected_revision)
            items = dict(head.get("attachments", {}))
            if path not in items:
                raise WorkspaceError("path_missing")
            del items[path]
            record = store.commit(tree, "edit_tree", attachments=items)
            return dict(project=project, revision=record["revision"], removed=path)
