"""MCP tools for the generic project profile. All content operations name their project."""
from functools import partial
from typing import Annotated, Any, Literal

from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field

from .config import EXECUTE_SCOPE, MAX_WAIT_MS, WRITE_SCOPE
from .projects import PROJECT_ID

Project = Annotated[str, Field(pattern=PROJECT_ID, min_length=1, max_length=40)]
PathArg = Annotated[str, Field(min_length=1, max_length=512)]
Revision = Annotated[int, Field(ge=0, le=9999)]
Key = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{16,64}$")]
RunID = Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
Wait = Annotated[int, Field(ge=0, le=MAX_WAIT_MS, description="Use 1500 for a bounded wait, 0 for immediate return.")]
Result = dict[str, Any]


class TreeEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    op: Literal["mkdir", "write", "replace", "move", "delete"]
    path: PathArg
    to: PathArg | None = None
    content: str | None = None
    old: str | None = None


def register(tool, projects, runs):
    mutation = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)
    create = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
    write = partial(tool, required_scope=WRITE_SCOPE, annotations=mutation)
    start = partial(tool, required_scope=EXECUTE_SCOPE, annotations=create)

    @tool
    def list_projects() -> Result:
        """List persistent project IDs and the currently selected ID."""
        return projects.listing()

    @partial(write, annotations=create, audit_intent=True)
    def create_project(project: Project) -> Result:
        """Create and select an empty project at revision zero."""
        return projects.create(project)

    @partial(write, audit_intent=True)
    def select_project(project: Project) -> Result:
        """Select an existing project and return its current revision. Other conversations share this selection."""
        return projects.select(project)

    @tool
    def get_workspace_info(project: Project) -> Result:
        """Read the named project's current revision and tree limits without selecting it."""
        return projects.info(project)

    @tool
    def list_files(project: Project, path: PathArg = ".", cursor: Annotated[int, Field(ge=0)] = 0,
                   limit: Annotated[int, Field(ge=1, le=32)] = 32, expected_revision: Revision | None = None) -> Result:
        """Page direct children including empty directories. Pin expected_revision across pages."""
        return projects.listing_files(project, path, cursor, limit, expected_revision)

    @tool
    def read_file(project: Project, path: PathArg, start_line: Annotated[int, Field(ge=1)] = 1,
                  max_lines: Annotated[int, Field(ge=1, le=200)] = 80,
                  start_char: Annotated[int, Field(ge=0)] = 0, expected_revision: Revision | None = None) -> Result:
        """Read UTF-8 lines. If next_char is present, resume on the same start_line at that zero-based character
        before using next_line. Pin expected_revision to the returned revision for subsequent reads."""
        return projects.read_file(project, path, start_line, max_lines, start_char, expected_revision)

    @tool
    def search_code(project: Project, query: Annotated[str, Field(min_length=1, max_length=128)],
                    path: PathArg = ".", limit: Annotated[int, Field(ge=1, le=40)] = 20,
                    cursor: Annotated[str, Field(pattern=r"^[0-9]{1,4}:[0-9]{1,10}:[1-9][0-9]{0,9}$")] | None = None) -> Result:
        """Search a file or subtree for literal text. Repeat the same search with next_cursor to continue."""
        return projects.search_code(project, query, path, limit, cursor)

    @write
    def edit_tree(project: Project, expected_revision: Revision,
                  operations: Annotated[list[TreeEdit], Field(min_length=1, max_length=64)]) -> Result:
        """Commit ordered edits (64 KiB total request). Each needs op and project-relative path.
        write needs content and creates missing parents. mkdir requires a new directory. delete needs no other fields.
        replace needs old (one match) and content.
        move needs to (destination). Directory moves include relative assets, never independent inputs.
        Delete removes source subtrees only. Remove relative assets explicitly before deleting their directory."""
        return projects.edit(project, expected_revision, [op.model_dump(exclude_none=True) for op in operations])

    @tool
    def project_history(project: Project) -> Result:
        """List revision numbers, operations and rollback targets for the named project."""
        return projects.history(project)

    @tool
    def get_changes(project: Project, revision: Revision | None = None, base_revision: Revision = 0,
                    cursor: Annotated[int, Field(ge=0)] = 0) -> Result:
        """Compare paths up to revision (default current). Pass the returned revision and same base with each cursor."""
        return projects.changes(project, revision, base_revision, cursor)

    @write
    def rollback_changes(project: Project, expected_revision: Revision, target_revision: Revision) -> Result:
        """Restore a complete project tree, including empty directories, as a new revision."""
        return projects.rollback(project, expected_revision, target_revision)

    @start
    def run_program(project: Project, expected_revision: Revision, target: PathArg, idempotency_key: Key,
                    stdin: Annotated[str, Field(max_length=4096)] = "", wait_ms: Wait = 0) -> Result:
        """Execute a selected project .py entry in the isolated Python worker with optional text stdin."""
        return runs.start("run_program", expected_revision, stdin, idempotency_key, project=project, target=target)

    @start
    def test_project(project: Project, expected_revision: Revision, target: PathArg, idempotency_key: Key,
                     wait_ms: Wait = 0) -> Result:
        """Execute unittest cases from a project .py file or discover test*.py in a directory ('.' for root)."""
        return runs.start("test_project", expected_revision, "", idempotency_key, project=project, target=target)

    @tool
    def get_run(project: Project, run_id: RunID, wait_ms: Wait = 0) -> Result:
        """Read this project's receipt even after switching. wait_ms adds up to 1500 ms after the initial read."""
        return runs.get_run(run_id, project)

    @partial(tool, required_scope=EXECUTE_SCOPE, annotations=mutation)
    def cancel_run(project: Project, run_id: RunID) -> Result:
        """Cancel a job belonging to the named project, including after selection changes."""
        return runs.cancel_run(run_id, project)

    @tool
    def export_project(project: Project, revision: Revision) -> Result:
        """Return deterministic ZIP hashes for operator download. For download links use publish_artifact if available."""
        import tempfile
        with tempfile.TemporaryFile(dir=projects.root) as out:
            return projects.write_export(project, revision, out, selected=False)

    if runs.results is None:
        return

    @partial(tool, required_scope=EXECUTE_SCOPE, annotations=mutation)
    def run_command(project: Project, expected_revision: Revision,
                    argv: Annotated[list[Annotated[str, Field(max_length=8192)]], Field(min_length=1, max_length=96)],
                    idempotency_key: Key, cwd: PathArg = ".", stdin: Annotated[str, Field(max_length=8192)] = "",
                    artifact_dir: PathArg | None = None, reuse_cache: bool = True,
                    timeout_s: Annotated[int, Field(ge=1, le=150)] = 120, wait_ms: Wait = 0) -> Result:
        """Run a command in this project's offline worker. Pass literal argv or ['/bin/sh','-c',script].
        cwd and optional new build output directory are project-relative. source_change_preview shows up to
        four changed paths. Inspect specific diffs as needed, then use apply_run_changes for authorized edits.
        reuse_cache=false bypasses .deps and node_modules caching for this run only. A successful build
        with unchanged sources can return a ZIP hash bound to this revision and run."""
        from .errors import WorkspaceError
        if not argv[0] or any("\x00" in arg for arg in argv):
            raise WorkspaceError("command_arguments")
        command = dict(argv=argv, cwd=cwd, artifact_dir=artifact_dir, reuse_cache=reuse_cache, timeout_s=timeout_s)
        return runs.start("run_command", expected_revision, stdin, idempotency_key, project=project, target=command)

    @tool
    def review_run_changes(project: Project, run_id: RunID, path: PathArg | None = None,
                           offset: Annotated[int, Field(ge=0)] = 0) -> Result:
        """List terminal-generated source edits; with path, read paginated before/after text at a character offset."""
        return runs.results.review(project, run_id, path, offset, owner=runs.owner)

    @write
    def apply_run_changes(project: Project, run_id: RunID, expected_revision: Revision) -> Result:
        """Apply to the run’s own project without switching if its original revision and snapshot are still current."""
        return runs.results.apply(project, run_id, expected_revision, owner=runs.owner)
