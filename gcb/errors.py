"""Tool error messages shared across platforms."""

class JobStartupError(RuntimeError):
    """An operator-visible failure of the fixed Linux execution unit."""


MESSAGES = {
    "preview_disabled": "Static preview origins are not configured.",
    "preview_invalid": "Choose a retained build ZIP with a valid HTML entry and static paths.",
    "invalid_arguments": "Tool arguments did not match the requested operation.",
    "delivery_missing": "No such delivery for this project and owner.",
    "delivery_inactive": "This delivery no longer permits the requested operation.",
    "delivery_limit": "The retained release limit has been reached. Delete or expire a release to publish another.",
    "storage_low": "Free project disk space before retrying. Source and history have been retained.",
    "attachments_unavailable": "This revision needs a development worker with extended attachment storage.",
    "upload_missing": "Upload link expired or task unavailable.",
    "upload_conflict": "Use the same selected files to resume and query the committed offset.",
    "upload_incomplete": "Wait for all declared files to pass length and SHA-256 verification.",
    "upload_digest": "Upload SHA-256 mismatch. Check the source and retry.",
    "upload_sensitive": "A private name or sensitive text cannot be included in a source ZIP. Remove it or import it separately as raw data.",
    "raw_source_conflict": "Raw data cannot replace managed text. Choose a different path or import eligible source as text.",
    "upload_archive": "Archive import rejected. Check get_upload_status.detail or import as a raw attachment.",
    "command_arguments": "Supply a nonempty argv with valid text arguments and a project working directory.",
    "artifact_source_overlap": "Choose an output directory outside the tracked source tree.",
    "run_result_missing": "This run has no retained output of the requested kind.",
    "project_exists": "This project ID already exists. Select it or choose a new ID.",
    "project_missing": "No such project. List available projects.",
    "project_selection": "Selection changed. Confirm the intended target. select_project returns its revision. Do not replay stale writes.",
    "project_target": "Choose a .py file in the revision, or a project directory for unittest discovery.",
    "path_denied": "Path is outside the workspace policy, missing, or unavailable.",
    "path_missing": "Path does not exist in the workspace.",
    "unpublished_content": "The file does not match the approved publication.",
    "scan_budget": "The workspace scan reached its resource limit.",
    "file_too_large": "File exceeds the read limit.",
    "text_denied": "File is not supported text or contains a sensitive pattern.",
    "git_unavailable": "Git metadata is unavailable or unsupported for this workspace.",
    "git_budget": "Git metadata or operation exceeds a P1 resource limit.",
    "too_busy": "Too many tool calls are running.",
    "audit_unavailable": "Tool audit is unavailable.",
    "invalid_patch": "The unified patch is invalid or unsupported.",
    "patch_conflict": "The patch does not match the current file bytes.",
    "edit_conflict": "The task version, file digest or exact match conflicts with current state.",
    "idempotency_conflict": "This idempotency key is already bound to different arguments for this operation.",
    "idempotency_in_progress": "This operation is already in progress. Retry with the same key and arguments.",
    "idempotency_capacity": "The retry receipt store is full. No operation was started for this key.",
    "edit_limit": "The edit exceeds a task resource limit.",
    "task_storage": "The task transaction could not be completed.",
    "task_drift": "The task workspace differs from its recorded state.",
    "write_scope_required": "This tool requires the workspace:write scope.",
    "execute_scope_required": "This tool requires the workspace:execute scope.",
    "run_busy": "The project execution slot is busy.",
    "run_missing": "The run is outside retained project history.",
    "run_unavailable": "Project execution is unavailable. Check the worker unit and run storage.",
    "run_history_unavailable": "Run history could not be saved. After storage and service recovery, check the same run_id. Do not rerun.",
    "test_scope_required": "This tool requires the workspace:test scope.",
    "test_profile": "The selected test profile is not registered.",
    "test_backend_unavailable": "The execution backend is unavailable or has no accepted isolation evidence.",
    "test_unreviewed": "This snapshot is outside the reviewed fixture execution allowlist.",
    "test_busy": "The test execution concurrency limit was reached.",
    "test_run_missing": "The test run was not found or is outside retained history.",
    "internal_error": "The tool could not complete.",
}


# Report revision numbers and known relative assets, never contents or arbitrary arguments.
HINTS = {
    "unpublished": "Unverified files remain in project history. Preserve the directory for operator recovery before writing again.",
    "new_project": "This upload is for a new project only. Do not supply an existing revision.",
    "archived": "This project ID is archived. It cannot be selected or reused. Use a new ID for a new project.",
    "upload_name_taken": "This upload is bound to a new project whose ID is now taken. Confirm the intended target and create a new upload for it.",
    "unknown_import": "Earlier upload outcome uncertain. Only the original mode and paths can recover it. If already used, check project history before uploading again.",
    "upload_revision": "Keep this upload. Review changes, then use fresh raw paths or pass the reviewed expected_revision.",
    "no_project": "No project selected. Select the intended project or create a new one.",
    "edit_fields": "Use op and path. Add content for write, old and content for replace, to for move, and no other fields for mkdir or delete.",
    "page_revision": "Pass the revision from the first get_changes page with its cursor.",
    "start_char": "Use next_char as start_char on the same start_line and revision.",
    "match_missing": "Replace requires nonempty old text present in the file. Read the current file first.",
    "match_multiple": "The old text matches more than once, including overlaps. Include more context.",
    "path_type": "A file or attachment conflicts with a directory. Choose a different target path.",
    "asset_parent": "A relative asset needs its parent. Move the directory or remove the asset explicitly first.",
    "asset_target": "An attachment occupies the destination. Choose a different path for the directory.",
}


class WorkspaceError(Exception):
    def __init__(self, code, *, hint=None, revisions=None, blocked_assets=None, imported=None):
        self.code = code
        self.details = {}
        if revisions is not None:
            expected, current = revisions
            self.details = {"expected_revision": expected, "current_revision": current}
            action = HINTS[hint] if hint else "Review the changes before retrying."
            self.message = f"The revision changed. Expected {expected}, current {current}. {action}"
        elif imported is not None:
            revision = imported["revision"]
            paths = [item["path"] for item in imported.get("files", ())]
            self.details = {key: value for key, value in imported.items() if key != "next"}
            self.details["paths"] = paths
            self.message = f"Already imported at revision {revision} with other settings."
            if paths:
                self.message += f" Original paths include {paths!r}."
        else:
            self.message = HINTS[hint] if hint is not None else MESSAGES[code]
        if blocked_assets:
            shown = blocked_assets[:4]
            self.details = {"blocked_assets": shown, "omitted": len(blocked_assets) - len(shown)}
            self.message += f" Affected in the proposed tree ({len(blocked_assets)} total) {shown!r}. No changes committed."
        super().__init__(self.message)
