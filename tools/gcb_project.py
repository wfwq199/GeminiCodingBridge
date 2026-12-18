"""Transfer one project using gcloud/IAP. Set GCB_GCLOUD_PROJECT, GCB_GCLOUD_ZONE
and GCB_GCLOUD_INSTANCE to the target cloud project ID, zone and VM name."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from deploy.p43c.transfer import ARTIFACT_LIMIT, DIGEST, RECEIPT_LIMIT, read_frame, request_id, write_frame
from gcb.project_tree import LIMITS, ZIP_LIMIT, omit_entry, project_zip, read_zip
from gcb.workspace import PROJECT_FILE_BYTES


def pack_folder(folder, target):
    total = entries = 0
    def checked(path):
        attr = path.lstat()
        if (path.is_symlink() or getattr(attr, "st_file_attributes", 0) & 0x400
                or not (stat.S_ISDIR(attr.st_mode) or stat.S_ISREG(attr.st_mode) and attr.st_nlink == 1)):
            raise ValueError(f"Unsupported source entry: {path}")
        return attr
    def fail(exc):
        raise exc
    checked(folder)
    with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for parent, dirs, files in os.walk(folder, onerror=fail):
            skipped = [n for n in dirs + files if omit_entry(n)]
            for name in sorted(skipped):
                print("Excluded local metadata/cache:", (Path(parent) / name).relative_to(folder))
            dirs[:] = sorted(d for d in dirs if not omit_entry(d))
            for name in sorted(dirs + [f for f in files if not omit_entry(f)]):
                path = Path(parent) / name
                attr = checked(path)
                total += attr.st_size if path.is_file() else 0
                entries += 1
                if entries > LIMITS.max_files or total > LIMITS.max_bytes or path.is_file() and attr.st_size > PROJECT_FILE_BYTES:
                    raise ValueError("Source exceeds project limits")
                archive.write(path, path.relative_to(folder).as_posix())


def cloud_cli():
    cloud = shutil.which("gcloud")
    if not cloud and os.name == "nt":
        for variable in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            root = os.environ.get(variable)
            if root:
                path = Path(root) / "Google/Cloud SDK/google-cloud-sdk/bin/gcloud.cmd"
                if path.is_file():
                    return str(path)
    if not cloud:
        raise ValueError("Install Google Cloud CLI and sign in with your existing IAP operator identity")
    return cloud


def iap_target():
    # gcloud.cmd is a batch script on Windows. Only pass plain names, never shell syntax or flags.
    def name(key):
        value = os.environ.get(key, "")
        if not re.fullmatch(r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
            raise ValueError(f"Set {key} to a lowercase resource name using letters, digits and hyphens")
        return value

    return ["--project=" + name("GCB_GCLOUD_PROJECT"), "--zone=" + name("GCB_GCLOUD_ZONE"),
            "--tunnel-through-iap", name("GCB_GCLOUD_INSTANCE")]


def exchange(parts, payload=None, *, destination=None):
    identity = request_id(parts)
    target = iap_target()
    from gcb import capacity
    helper = "/opt/gcb-p53/app/deploy/p53/exchange.sh" if capacity.ENABLED else "/opt/gcb-p43c/app/deploy/p43c/exchange.sh"
    command = "bash " + helper + " " + identity
    windows_upload = os.name == "nt" and payload is not None
    if os.name == "nt":
        # PuTTY 0.83 opens the console independently of the session's pipes.
        # Fail locally if it would have to fall back to standard handles.
        try:
            for device, mode in (("CONIN$", "rb"), ("CONOUT$", "wb")):
                with open(device, mode, buffering=0) as console:
                    if not console.isatty():
                        raise OSError("Not a Windows console")
        except OSError as exc:
            raise ValueError("Run the transfer in an interactive Windows terminal for SSH verification.") from exc
    if windows_upload:
        # This fixed prefix runs only after SSH authentication. No import frame
        # can be mistaken for a host-key decision or keyboard-interactive reply.
        command = "echo GCB43C-READY; exec " + command
    args = [cloud_cli(), "compute", "ssh", "--quiet", *target, "--command", command]
    # Prevent gcloud from injecting "y" and enabling -legacy-stdio-prompts.
    env = os.environ | {"CLOUDSDK_SSH_PUTTY_FORCE_CONNECT": "false"}
    limit = {"artifact": ARTIFACT_LIMIT, "export": ZIP_LIMIT + (capacity.PROJECT_ATTACHMENTS if capacity.ENABLED else 0)}.get(parts[0], RECEIPT_LIMIT)
    response = identity if parts[0] in ("artifact", "export") else "receipt " + identity
    with ExitStack() as stack:
        source = subprocess.DEVNULL
        if windows_upload:
            source = subprocess.PIPE
        elif payload is not None:
            source = stack.enter_context(tempfile.TemporaryFile())
            write_frame(source, identity, payload)
            source.seek(0)
        with subprocess.Popen(args, stdin=source, stdout=subprocess.PIPE, env=env) as proc:
            try:
                if windows_upload:
                    if proc.stdout.readline(64) not in (b"GCB43C-READY\n", b"GCB43C-READY\r\n"):
                        raise ValueError("SSH did not start the remote import. No project bytes were sent.")
                    write_frame(proc.stdin, identity, payload)
                    proc.stdin.close()
                data = read_frame(proc.stdout, response, limit, destination)
                status = proc.wait(timeout=30)
                if status:
                    raise subprocess.CalledProcessError(status, args)
            except BaseException:
                proc.stdout.close()
                proc.kill()
                raise
    return data


def source_bytes(source):
    if source.is_dir():
        with tempfile.TemporaryDirectory() as tmp:
            local = Path(tmp) / "source.zip"
            pack_folder(source, local)
            with local.open("rb") as stream:
                raw = stream.read(ZIP_LIMIT + 1)
    else:
        attr = source.lstat()
        if (not stat.S_ISREG(attr.st_mode) or attr.st_nlink != 1
                or getattr(attr, "st_file_attributes", 0) & 0x400):
            raise ValueError("Source ZIP must be a regular file")
        with source.open("rb") as stream:
            raw = stream.read(ZIP_LIMIT + 1)
    if len(raw) > ZIP_LIMIT:
        raise ValueError("Source ZIP exceeds transfer limit")
    tree, omitted = read_zip(raw)
    data = project_zip(tree)
    if len(data) > ZIP_LIMIT:
        raise ValueError("Canonical ZIP exceeds transfer limit")
    print(f"Importing {len(tree)} entries, {len(data)} ZIP bytes, {omitted} excluded archive entries.", flush=True)
    return data


def save_new(destination, data):
    # Stage and verify on the destination filesystem. Publish without clobbering
    # even if another client creates the requested name during the transfer.
    with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".gcb-", delete=False) as stream:
        staged = Path(stream.name)
    try:
        with staged.open("wb") as out:
            if hasattr(data,"read"):
                data.seek(0)
                shutil.copyfileobj(data,out)
            else:
                out.write(data)
            out.flush()
            os.fsync(out.fileno())
        if os.name == "nt":
            staged.rename(destination)  # MoveFileEx without REPLACE_EXISTING
        else:
            os.link(staged, destination)
    finally:
        staged.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="op", required=True)
    imp = sub.add_parser("import")
    imp.add_argument("project")
    imp.add_argument("source", type=Path, help="source folder or ZIP with project files at its root")
    exp = sub.add_parser("export")
    exp.add_argument("project")
    exp.add_argument("revision", type=int)
    exp.add_argument("destination", type=Path)
    exp.add_argument("--sha256", help="expected zip_sha256 from the export_project tool")
    artifact = sub.add_parser("artifact", help="download the opaque artifact ZIP for one run")
    artifact.add_argument("project")
    artifact.add_argument("revision", type=int)
    artifact.add_argument("run_id")
    artifact.add_argument("destination", type=Path)
    artifact.add_argument("--sha256", help="expected artifact_sha256 from the run manifest")
    archive = sub.add_parser("archive", help="reserve the ID and archive the full revision history")
    archive.add_argument("project")
    archive.add_argument("revision", type=int, help="expected current revision")
    clean = sub.add_parser("clean-artifact", help="remove one artifact ZIP and retain its source and manifest")
    clean.add_argument("project")
    clean.add_argument("revision", type=int)
    clean.add_argument("run_id")
    sub.add_parser("clean-cache", help="clear one project's prepared dependency cache").add_argument("project")
    args = parser.parse_args(argv)
    parts = [args.op, args.project]
    if hasattr(args, "revision"):
        parts.append(str(args.revision))
    if hasattr(args, "run_id"):
        parts.append(args.run_id)
    request_id(parts)
    if args.op in ("export", "artifact"):
        if os.path.lexists(args.destination) or not args.destination.parent.is_dir():
            parser.error("Choose a new output file in an existing directory")
        if args.sha256 and not re.fullmatch(DIGEST, args.sha256.lower()):
            parser.error("Expected a 64-character SHA-256")
        with tempfile.TemporaryFile(dir=args.destination.parent) as out:
            sha = exchange(parts,destination=out)
            if args.sha256 and args.sha256.lower() != sha:
                raise ValueError("Downloaded bytes do not match the expected SHA-256")
            if args.op == "export":
                with zipfile.ZipFile(out) as archive:
                    if archive.testzip() is not None:
                        raise ValueError("Source ZIP CRC mismatch")
            save_new(args.destination,out)
        print(sha, args.destination)
    else:
        data = source_bytes(args.source) if args.op == "import" else None
        receipt = json.loads(exchange(parts, data))
        if receipt.get("project") != args.project or data is not None and receipt.get("zip_sha256") != hashlib.sha256(data).hexdigest():
            raise ValueError("Unexpected operator receipt")
        print(json.dumps(receipt))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
