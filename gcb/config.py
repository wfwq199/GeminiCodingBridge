"""Configuration for the Windows and Linux GCB tool profiles."""

import logging
import os
import platform
import re
import shutil
import struct
import sys
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import AnyHttpUrl

PROJECT = Path(__file__).absolute().parent.parent
DEMO = PROJECT / "demo_workspace"
DEMO_MANIFEST = PROJECT / "deploy" / "demo-publication.toml"
EDIT_DEMO = PROJECT / "demo_edit_workspace"
EDIT_MANIFEST = PROJECT / "deploy" / "demo-edit-publication.toml"
SCOPE = "workspace:read"
WRITE_SCOPE = "workspace:write"
EXECUTE_SCOPE = "workspace:execute"
B02_PROTECTED = ("main.py", "receipt.py", "test_public.py")
LINUX_PROJECTS = ("linux_projects", "linux_development")
LINUX_EXECUTION = ("linux_execution", *LINUX_PROJECTS)
LINUX_CODING = ("linux_coding", *LINUX_EXECUTION)
EXECUTION_RUN_ROOT = Path("/var/lib/gcb-p43a-runs")
WORKER_IO = Path("/var/lib/gcb-p43a-io")
RESULT_ROOT = Path("/var/lib/gcb-p43c-results")
MAX_WAIT_MS = 1500
ACTIVE_RUN_STATES = ("starting", "running")
TEST_SCOPE = "workspace:test"
SECRET_ENV = "GCB_INTROSPECTION_SECRET"
MAX_TOKEN_LIFETIME = 900
MAX_REQUEST_BYTES = 65536
LOOPBACK = {"127.0.0.1", "localhost"}
DNS_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
DNS_NAME = re.compile(rf"{DNS_LABEL}(?:\.{DNS_LABEL})+")
LINUX_AUDIT_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


class LinuxMinimalConfigError(ValueError):
    """A Linux platform or feature combination cannot serve."""


def check_linux_target():
    if sys.platform != "linux" or platform.machine() != "x86_64" or struct.calcsize("P") != 8:
        raise LinuxMinimalConfigError("Linux minimal requires amd64")


def check_linux_audit_path(path):
    if (not isinstance(path, Path) or path.anchor != "/" or not 3 <= len(path.parts) <= 32
            or not all(LINUX_AUDIT_COMPONENT.fullmatch(part) for part in path.parts[1:])):
        raise LinuxMinimalConfigError("Linux requires a dedicated absolute audit_dir with simple path components")


def checked_url(value):
    if not isinstance(value, str) or not value.isascii() or re.search(r"[\x00-\x20\\]", value):
        raise ValueError("OAuth URLs must be canonical absolute URLs")
    parsed = urlsplit(value)
    if (parsed.scheme not in {"https", "http"} or not parsed.hostname
            or parsed.username is not None or "?" in value or "#" in value
            or value.endswith("/") or "%" in parsed.path
            or any(part in (".", "..") for part in parsed.path.split("/"))
            or (parsed.scheme == "http" and parsed.hostname not in LOOPBACK)):
        raise ValueError("OAuth URLs require HTTPS or local loopback HTTP")
    normalized = str(AnyHttpUrl(value))
    if normalized.removesuffix("/") != value:
        raise ValueError("Use the canonical spelling of OAuth URLs")
    return parsed


def overlaps(a, b):
    return a.is_relative_to(b) or b.is_relative_to(a)


def local_path(path):
    return isinstance(path, Path) and re.fullmatch(r"[A-Za-z]:\\", path.anchor) is not None


@dataclass(frozen=True)
class TaskLimits:
    max_files: int = 32
    max_bytes: int = 1024 * 1024
    max_new_files: int = 8
    max_revisions: int = 24
    max_changed_bytes: int = 512 * 1024

    def __post_init__(self):
        # The journal on disk has four decimal revision digits.
        if (any(type(v) is not int for v in vars(self).values()) or self.max_files < 1
                or self.max_bytes < 1 or self.max_changed_bytes < 1 or self.max_new_files < 0
                or not 1 <= self.max_revisions <= 9999):
            raise ValueError("Invalid task limits (revision range 1..9999)")


@dataclass(frozen=True)
class DeliveryPolicy:
    root: Path
    access_mode: str = "shared"
    link_days: int = 7
    retention_days: int = 30  # zero keeps new releases indefinitely
    max_bytes: int = 1024**3
    max_releases: int = 1024
    reserve_bytes: int = 1536 * 1024**2
    preview_domain: str | None = None

    def __post_init__(self):
        check_linux_audit_path(self.root)
        if self.preview_domain is not None:
            if (not isinstance(self.preview_domain, str) or len(self.preview_domain) > 210
                    or not DNS_NAME.fullmatch(self.preview_domain)
                    or self.access_mode != "shared"):
                raise ValueError("Shared previews require a canonical DNS suffix and shared access mode")
        if self.access_mode not in ("shared", "owner_oauth"):
            raise ValueError("Unknown delivery access mode")
        for value, low, high in ((self.link_days, 1, 3650), (self.retention_days, 0, 36500),
                                 (self.max_releases, 1, 10**6),
                                 (self.max_bytes, 1, 2**50), (self.reserve_bytes, 0, 2**50)):
            if type(value) is not int or not low <= value <= high:
                raise ValueError("Invalid delivery policy")


@dataclass(frozen=True)
class Settings:
    resource_url: str
    issuer_url: str
    introspection_url: str
    introspection_client_id: str
    allowed_subject: str
    workspace_root: Path = DEMO
    audit_dir: Path = field(default_factory=lambda: PROJECT / "var" / "audit")
    bind_port: int = 8765
    allowed_origins: tuple[str, ...] = ()
    allowed_client_ids: tuple[str, ...] = ()
    git_executable: Path | None = None
    publication_manifest: Path | None = None
    git_enabled: bool = False
    git_scratch_dir: Path | None = None
    edit_enabled: bool = False
    edit_task_root: Path | None = None
    test_enabled: bool = False
    test_profiles_file: Path | None = None
    test_scratch_dir: Path | None = None
    tool_profile: str = "auto"
    task_limits: TaskLimits = field(default_factory=TaskLimits)
    delivery: DeliveryPolicy | None = None

    def __post_init__(self):
        if os.name != "nt" and sys.platform != "linux":
            raise ValueError("GCB requires Windows or Linux amd64 minimal")
        if sys.platform == "linux":
            self.validate_linux_profile()
        resource, issuer, introspection = map(
            checked_url, (self.resource_url, self.issuer_url, self.introspection_url)
        )
        if resource.path != "/mcp":
            raise ValueError("Resource URL must end with exactly /mcp")
        if self.delivery is not None and (self.tool_profile != "linux_development" or resource.scheme != "https"):
            raise ValueError("Deliveries require the HTTPS Linux development profile")
        same_authority = (issuer.scheme, issuer.netloc) == (introspection.scheme, introspection.netloc)
        local_backchannel = (issuer.scheme == "https" and introspection.scheme == "http"
                             and introspection.hostname == "127.0.0.1" and introspection.port is not None)
        shared_https = (self.tool_profile in ("minimal", *LINUX_CODING) and resource.scheme == issuer.scheme == "https"
                        and local_backchannel and re.fullmatch(r"/realms/[A-Za-z0-9_-]+", issuer.path)
                        and introspection.path == issuer.path + "/protocol/openid-connect/token/introspect")
        if (not (same_authority or local_backchannel) or (issuer.netloc == resource.netloc and not shared_https)
                or introspection.netloc == f"127.0.0.1:{self.bind_port}" or not introspection.path
                or (issuer.path and not introspection.path.startswith(issuer.path + "/"))):
            raise ValueError("Introspection must use the issuer or its private loopback backchannel")
        if (resource.scheme == "https" and issuer.scheme != "https") or (
            resource.scheme == "http" and resource.port != self.bind_port
        ):
            raise ValueError("Check the HTTPS requirement and local MCP port")
        if type(self.bind_port) is not int or not 1024 <= self.bind_port <= 65535:
            raise ValueError("bind_port must be an integer from 1024 to 65535")
        if any(not isinstance(value, str) or not value or len(value) > 256
               or re.search(r"[\x00-\x20\x7f]", value)
               for value in (self.introspection_client_id, self.allowed_subject)):
            raise ValueError("OAuth client ID and allowed subject are required")
        if (not isinstance(self.allowed_client_ids, tuple) or len(self.allowed_client_ids) > 20
                or any(not isinstance(item, str) or not item or len(item) > 256
                       or re.search(r"[\x00-\x20\x7f]", item) for item in self.allowed_client_ids)):
            raise ValueError("Invalid allowed OAuth client IDs")
        if resource.scheme == "https" and not self.allowed_client_ids:
            raise ValueError("HTTPS resources require explicit allowed OAuth client IDs")
        if self.tool_profile in LINUX_CODING and sys.platform != "linux":
            raise ValueError("linux_coding requires Linux")
        if self.tool_profile not in ("auto", "minimal", "read_only", "local_full", *LINUX_CODING):
            raise ValueError("Unknown MCP tool profile")
        if self.tool_profile in ("minimal", "read_only") and (self.git_enabled or self.edit_enabled or self.test_enabled):
            raise ValueError("Minimal and read-only tool profiles prohibit opt-in tools")
        if self.tool_profile == "minimal" and (self.workspace_root != DEMO or self.manifest_path != DEMO_MANIFEST
                                                or not self.allowed_client_ids):
            raise ValueError("Minimal diagnostics require the bundled fixture and explicit OAuth clients")
        if self.tool_profile == "local_full" and (not self.edit_enabled or not self.test_enabled or self.git_enabled):
            raise ValueError("The full local tool profile requires opt-in edit and test settings")
        if sys.platform == "linux":
            self._check_origins()
            return
        if (not local_path(self.workspace_root) or not local_path(self.audit_dir)
                or (self.workspace_root not in (DEMO, EDIT_DEMO) and overlaps(self.workspace_root, PROJECT))
                or overlaps(self.workspace_root, self.audit_dir)
                or overlaps(self.workspace_root, self.audit_dir.resolve())):
            raise ValueError("Workspace and audit paths must be absolute and isolated")
        if self.workspace_root != DEMO and self.publication_manifest is None:
            raise ValueError("An explicit publication manifest is required for a custom release")
        manifest = self.manifest_path
        if (not local_path(manifest) or manifest.suffix.lower() != ".toml"
                or any(overlaps(manifest, directory) or overlaps(manifest.resolve(), directory.resolve())
                       for directory in (self.workspace_root, self.audit_dir))):
            raise ValueError("The manifest must be a local TOML file outside the workspace and audit directory")
        if self.git_executable is not None and (not local_path(self.git_executable)
                or self.git_executable.name.casefold() != "git.exe"
                or overlaps(self.workspace_root, self.git_executable.resolve())):
            raise ValueError("Git executable must be an absolute trusted path outside the workspace")
        if type(self.git_enabled) is not bool:
            raise ValueError("git_enabled must be a TOML boolean")
        if self.git_enabled and (resource.scheme == "https" or self.git_executable is None
                                 or self.git_scratch_dir is None):
            raise ValueError("Git is loopback-only and requires an explicit executable and scratch directory")
        scratch = self.git_scratch_dir
        if scratch is not None and (
            not local_path(scratch)
            or any(overlaps(scratch, path) or overlaps(scratch.resolve(), path.resolve())
                   for path in (self.workspace_root, self.audit_dir, manifest))
        ):
            raise ValueError("Git scratch must be a separate local directory")
        if type(self.edit_enabled) is not bool:
            raise ValueError("edit_enabled must be a TOML boolean")
        if self.edit_enabled and (
            resource.scheme != "http" or issuer.hostname not in LOOPBACK or introspection.hostname not in LOOPBACK
            or self.workspace_root != EDIT_DEMO or manifest != EDIT_MANIFEST or not self.allowed_client_ids
            or self.git_enabled or self.edit_task_root is None
        ):
            raise ValueError("Editing requires the bundled fictional release, loopback OAuth and an explicit client and task directory")
        task = self.edit_task_root
        if task is not None:
            if not local_path(task):
                raise ValueError("The task directory must be an absolute local drive path")
            if (overlaps(task, PROJECT) and not task.is_relative_to(PROJECT / "var")
                    or task == PROJECT / "var"
                    or any(overlaps(task, path) or overlaps(task.resolve(), path.resolve())
                           for path in (self.workspace_root, self.audit_dir, manifest, scratch) if path is not None)):
                raise ValueError("The task directory must be separate from the source, manifest, audit and Git scratch")
        if type(self.test_enabled) is not bool:
            raise ValueError("test_enabled must be a TOML boolean")
        profiles_file = self.test_profiles_file
        if self.test_enabled and (resource.scheme != "http" or not self.edit_enabled or profiles_file is None):
            raise ValueError("Testing requires the enabled loopback edit task and a local profile file")
        separate_paths = (self.workspace_root, self.audit_dir, manifest, scratch, task)
        if profiles_file is not None and (
            not local_path(profiles_file) or profiles_file.suffix.lower() != ".toml"
            or any(overlaps(profiles_file, path) or overlaps(profiles_file.resolve(), path.resolve())
                   for path in separate_paths if path is not None)
        ):
            raise ValueError("The local test profile file must be outside the workspace and private runtime directories")
        test_scratch = self.test_scratch_dir
        if test_scratch is not None and (
            not local_path(test_scratch)
            or (overlaps(test_scratch, PROJECT) and not test_scratch.is_relative_to(PROJECT / "var"))
            or test_scratch == PROJECT / "var"
            or any(overlaps(test_scratch, path) or overlaps(test_scratch.resolve(), path.resolve())
                   for path in (*separate_paths, profiles_file) if path is not None)
        ):
            raise ValueError("Test scratch must be a separate local NTFS directory")
        self._check_origins()

    def _check_origins(self):
        if not isinstance(self.allowed_origins, tuple) or len(self.allowed_origins) > 10:
            raise ValueError("allowed_origins must contain up to 10 exact origins")
        for origin in self.allowed_origins:
            if checked_url(origin).path:
                raise ValueError("Each allowed origin must contain only scheme and authority")

    @property
    def project_run_dir(self):
        if not isinstance(self.edit_task_root, Path) or not self.edit_task_root.name:
            raise LinuxMinimalConfigError("Projects require edit_task_root")
        name = "gcb-p43c-runs" if self.tool_profile == "linux_development" else "gcb-p43b-runs"
        return self.edit_task_root.with_name(name)

    @property
    def linux_storage(self):
        paths = (self.audit_dir,)
        if self.tool_profile in LINUX_CODING:
            paths += (self.edit_task_root,)
        if self.tool_profile in LINUX_EXECUTION:
            paths += (WORKER_IO, self.project_run_dir if self.tool_profile in LINUX_PROJECTS else EXECUTION_RUN_ROOT)
        if self.tool_profile == "linux_development":
            paths += (RESULT_ROOT,)
        if self.delivery is not None:
            paths += (self.delivery.root,)
        return paths

    def _check_linux_endpoint(self):
        check_linux_target()
        back = checked_url(self.introspection_url)
        if back.scheme != "http" or back.hostname != "127.0.0.1" or back.port is None:
            raise LinuxMinimalConfigError("Linux requires numeric loopback introspection")

    def validate_linux_profile(self):
        if self.tool_profile not in LINUX_CODING:
            return self.validate_linux_minimal()
        self._check_linux_endpoint()
        if (self.edit_enabled is not True or self.test_enabled is not False or self.git_enabled is not False
                or not self.allowed_client_ids or any(p is not None for p in (self.git_executable,
                    self.git_scratch_dir, self.test_profiles_file, self.test_scratch_dir))):
            raise LinuxMinimalConfigError("Linux coding requires editing and explicit OAuth clients without Git or test profiles")
        if self.tool_profile in LINUX_EXECUTION and len(self.allowed_client_ids) != 1:
            raise LinuxMinimalConfigError("Execution requires one dedicated OAuth client")
        self.validate_linux_storage()

    def validate_linux_storage(self):
        # Frozen options cannot change between load and startup. Filesystem paths can.
        if self.tool_profile == "minimal":
            check_linux_audit_path(self.audit_dir)
            if overlaps(self.audit_dir, PROJECT):
                raise LinuxMinimalConfigError("Linux audit_dir must be separate from the application tree")
            return
        paths = self.linux_storage
        # Older project configs name a publication left over from the single-task profile.
        # Validate it if supplied, but the project catalog never opens it.
        if (self.tool_profile not in LINUX_PROJECTS or self.workspace_root != DEMO
                or self.publication_manifest is not None):
            paths += (self.workspace_root, self.publication_manifest)
        for index, path in enumerate(paths):
            check_linux_audit_path(path)
            if path.resolve() != path or any(overlaps(path, other) for other in (*paths[:index], PROJECT)):
                raise LinuxMinimalConfigError("Use separate canonical paths for coding data and application")

    def validate_linux_minimal(self):
        self._check_linux_endpoint()
        if self.tool_profile != "minimal":
            raise LinuxMinimalConfigError('Linux requires the explicit tool_profile = "minimal"')
        if any(value is not False for value in (self.git_enabled, self.edit_enabled, self.test_enabled)):
            raise LinuxMinimalConfigError("Linux minimal requires Git, editing and testing to be disabled")
        if (self.workspace_root != DEMO or any(value is not None for value in (
                self.publication_manifest, self.git_executable, self.git_scratch_dir, self.edit_task_root,
                self.test_profiles_file, self.test_scratch_dir))):
            raise LinuxMinimalConfigError("Linux minimal accepts only the bundled fixture defaults")
        self.validate_linux_storage()

    @property
    def manifest_path(self):
        return self.publication_manifest if self.publication_manifest is not None else DEMO_MANIFEST

    @property
    def allowed_hosts(self):
        local = f"127.0.0.1:{self.bind_port}"
        return list(dict.fromkeys([local, urlsplit(self.resource_url).netloc]))

    @classmethod
    def load(cls, path):
        return cls.from_toml(path, path.read_text(encoding="utf-8"))

    @classmethod
    def from_toml(cls, path, text):
        data = tomllib.loads(text)
        known = {item.name for item in fields(cls)}
        if data.keys() - known:
            raise ValueError("Unknown configuration key")
        if sys.platform == "linux" and "audit_dir" not in data:
            raise LinuxMinimalConfigError("Linux requires an explicit audit_dir")
        for key in ("workspace_root", "audit_dir", "git_executable", "publication_manifest", "git_scratch_dir",
                    "edit_task_root", "test_profiles_file", "test_scratch_dir"):
            if key in data:
                data[key] = Path(data[key])
        for key in ("allowed_origins", "allowed_client_ids"):
            if key in data:
                if not isinstance(data[key], list):
                    raise ValueError("Expected a TOML array")
                data[key] = tuple(data[key])
        if "task_limits" in data:
            if data.get("tool_profile") not in LINUX_CODING or not isinstance(data["task_limits"], dict):
                raise ValueError("task_limits requires a Linux coding profile and a TOML table")
            supplied = data["task_limits"]
            data["task_limits"] = TaskLimits(**supplied)
            if supplied and data["tool_profile"] in LINUX_PROJECTS:
                logging.getLogger(__name__).warning(
                    "Ignoring single-task [task_limits] for %s (%s). Project capacity uses the GCB environment.",
                    data["tool_profile"], ", ".join(sorted(supplied)))
        if "delivery" in data:
            options = data["delivery"]
            if not isinstance(options, dict) or not isinstance(options.get("root"), str):
                raise ValueError("delivery requires a separate storage root")
            if "access_mode" not in options:
                raise ValueError("Set delivery.access_mode explicitly: owner_oauth or shared")
            data["delivery"] = DeliveryPolicy(**(options | {"root": Path(options["root"])}))
        settings = cls(**data)
        location = path.resolve()
        if location.is_relative_to(settings.workspace_root):
            raise ValueError("The active configuration must be outside the workspace")
        if sys.platform == "linux" and any(location.is_relative_to(p) for p in settings.linux_storage):
            raise LinuxMinimalConfigError("Keep the configuration outside Linux runtime storage")
        return settings

    def find_git(self):
        candidate = self.git_executable or shutil.which("git.exe")
        if not candidate:
            return None
        path = Path(candidate).resolve()
        if not path.is_file() or path.is_relative_to(self.workspace_root):
            return None
        return path
