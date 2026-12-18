"""Fingerprint the working sources for offline cloud tests, including uncommitted files."""
import argparse
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SUITES = ("test_cloud_profiles", "test_cloud_projects", "test_p43c_transfer", "test_p43c_job_transport",
          "test_deliveries", "test_uploads")
FILES = (
    "deploy/new_realm.py", "deploy/p43c/runtime.py", "deploy/systemd/prepare-state.sh",
    "tools/cloud_candidate.py", "tools/gcb_project.py", "deploy/cloud.example.toml",
    "deploy/render_nginx.py", "deploy/requirements-linux-amd64-cp314.lock",
    "deploy/public/nginx.conf", "deploy/public/realm.py", "deploy/public/render.py",
    "deploy/p43a/worker.py", "deploy/p43c/terminal_worker.py", "deploy/p43c/transfer.py",
    "deploy/p43c/exchange.sh", "deploy/p51/prepare.py", "deploy/p52/prepare.py",
    "deploy/p53/prepare.py", "deploy/p53/processing.lock", "deploy/p53/exchange.sh",
    "gcb/upload_ui/index.html", "gcb/upload_ui/upload.css", "gcb/upload_ui/upload.js",
    "gcb/upload_ui/sha256.js", "gcb/upload_ui/LICENSE.txt", "tests/test_p53_upload_ui.cjs",
    "tests/p53_tree_capacity.py", "tests/p53_attachment_capacity.py",
)


def candidate_files(root):
    names = set(FILES)
    names.update(p.relative_to(root).as_posix() for p in (root / "deploy/systemd").iterdir() if p.is_file())
    names.update(f"tests/{name}.py" for name in SUITES)
    names.update(f"gcb/{path.name}" for path in (root / "gcb").glob("*.py"))
    return sorted(names)


def manifest(root, names):
    rows = []
    for name in names:
        path = root / name
        if not path.is_file() or path.resolve() != path:
            raise ValueError(f"Expected a regular candidate file: {name}")
        rows.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
    return "".join(rows).encode("utf-8")


def check_origins(expected):
    for name, module in tuple(sys.modules.items()):
        if name in SUITES or name.partition(".")[0] in ("gcb", "deploy", "tools"):
            path = getattr(module, "__file__", None)
            if path and Path(path).resolve() not in expected:
                raise RuntimeError(f"Unexpected import for {name}: {path}")


def run_tests(profile, names):
    # Capacity is read on import. Each invocation is a fresh interpreter.
    for key in list(os.environ):
        if key.startswith("GCB_"):
            del os.environ[key]
    os.environ["GCB_EXTENDED_CAPACITY"] = "1" if profile == "extended" else "0"
    sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
    expected = {ROOT / name for name in names}
    # Ignore stale bytecode and keep even a missing fixture override off the service ledger.
    with tempfile.TemporaryDirectory(prefix="gcb-candidate-") as temp:
        sys.pycache_prefix = str(Path(temp) / "bytecode")
        os.environ["GCB_CAPACITY_ROOT"] = temp
        suite = unittest.defaultTestLoader.loadTestsFromNames(SUITES)
        check_origins(expected)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        check_origins(expected)
    return 0 if result.wasSuccessful() else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", help="expected SHA-256 of the reviewed manifest")
    parser.add_argument("--test", choices=("legacy", "extended"))
    args = parser.parse_args()
    names = candidate_files(ROOT)
    data = manifest(ROOT, names)
    sha = hashlib.sha256(data).hexdigest()
    print(f"Candidate SHA-256 {sha}", file=sys.stderr)
    if args.check is None:
        if args.test:
            parser.error("--test requires --check")
        sys.stdout.buffer.write(data)
    elif args.check != sha:
        parser.error("candidate manifest mismatch")
    elif args.test:
        return run_tests(args.test, names)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
