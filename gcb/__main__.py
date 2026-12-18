"""Production entry point. Always binds to loopback and requires OAuth configuration."""

import argparse
import logging
import os
import sys
from pathlib import Path

import uvicorn

from .config import LINUX_PROJECTS, LinuxMinimalConfigError, SECRET_ENV, Settings
from .errors import JobStartupError, WorkspaceError
from .server import create_app


def _secret(settings):
    if sys.platform != "linux":
        return os.environ.get(SECRET_ENV)
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    if directory:
        if SECRET_ENV in os.environ or not Path(directory).is_absolute():
            raise ValueError("Ambiguous introspection credential source")
        # The service manager owns the credential mount and supplies its pathname.
        with (Path(directory) / "introspection").open("rb") as stream:
            value = stream.read(1026).removesuffix(b"\n")
        if not 1 <= len(value) <= 1024 or any(byte < 33 or byte > 126 for byte in value):
            raise ValueError("Invalid introspection credential format")
        return value.decode("ascii")
    if settings.resource_url.startswith("https://"):
        raise LinuxMinimalConfigError("Linux HTTPS requires the service introspection credential file")
    return os.environ.get(SECRET_ENV)


def main():
    parser = argparse.ArgumentParser(description="Authenticated Gemini Coding Bridge with opt-in loopback editing")
    parser.add_argument("--config", type=Path, default=Path("config.toml"))
    parser.add_argument("--check-config", action="store_true", help="Validate settings without opening storage or listening")
    args = parser.parse_args()
    try:
        settings = Settings.load(args.config)
        if args.check_config:
            if settings.tool_profile in LINUX_PROJECTS:
                # The controller and transfer helper load these limits once, at import.
                try:
                    from . import capacity
                except ValueError:
                    parser.exit(2, "GCB: check capacity flags and positive integer limits.\n")
            return
        secret = _secret(settings)
        if not secret:
            parser.exit(2, f"Set {SECRET_ENV} before starting GCB.\n")
        app = create_app(settings, secret)
    except (LinuxMinimalConfigError, JobStartupError) as exc:
        parser.exit(2, f"GCB: {exc}.\n")
    except (OSError, TypeError, ValueError, WorkspaceError):
        parser.exit(2, "GCB could not open its configuration, publication, task or audit storage. See README.\n")

    # SDK diagnostics can contain malformed input. The audit file carries only fixed event fields.
    logger = logging.getLogger("mcp")
    logger.handlers[:] = [logging.NullHandler()]
    logger.propagate = False
    uvicorn.run(app, host="127.0.0.1", port=settings.bind_port, proxy_headers=False, access_log=False,
                limit_concurrency=24, timeout_keep_alive=5, ws="none")


if __name__ == "__main__":
    main()
