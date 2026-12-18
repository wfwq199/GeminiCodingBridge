"""PID 1 starts this fixed entry inside the private project unit with Python -ISB."""
import importlib.util
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest


def main():
    with open("/input.json", encoding="utf8") as stream:
        request = json.load(stream)
    root = Path("/work/project")
    root.mkdir()
    for name, content in request["files"].items():
        parts = name.split("/")
        if any(p in ("", ".", "..") for p in parts):
            raise ValueError("Invalid snapshot path")
        path = root.joinpath(*parts)
        path.parent.mkdir(exist_ok=True, parents=True)
        if content is None:
            path.mkdir(exist_ok=True)
        else:
            path.write_bytes(content.encode("utf8"))
    relative = request.get("relative_attachments", [])
    for name in relative:
        path = root.joinpath(*name.split("/"))
        path.symlink_to(Path("/attachments") / name)
    with tempfile.TemporaryFile(dir="/work") as stream:
        stream.write(request["stdin"].encode("utf8"))
        stream.seek(0)
        os.dup2(stream.fileno(), 0)
    if request["action"] == "run_command":
        # Installed and mounted by the development profile only. Load the operator
        # module before adding any project directory to the Python search path.
        spec = importlib.util.spec_from_file_location("gcb_terminal_worker", "/terminal_worker.py")
        worker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(worker)
        if "limits" in request:
            entries, single, total, artifacts, expanded = request["limits"]
            worker.SOURCE_LIMITS = entries, single, total
            worker.ARTIFACT_LIMITS = artifacts, expanded, expanded
        code = worker.run_command(root, request["target"], relative=relative)
        if code is None:
            # A stopped unit with a normal exit means the supervisor completed
            # capture, even when a project command itself legitimately exits 125.
            import signal
            signal.signal(signal.SIGUSR2, signal.SIG_DFL)
            os.kill(os.getpid(), signal.SIGUSR2)
        return code
    os.chdir(root)
    sys.path.insert(0, str(root))
    target = request.get("target")
    if target is not None:
        if target != "." and (target not in request["files"] or any(p in ("", ".", "..") for p in target.split("/"))):
            raise ValueError("Invalid project target")
    if request["action"] == "run_program":
        entry = target or "main.py"
        if not entry.endswith(".py") or not Path(entry).is_file():
            raise ValueError("Expected a project Python entry")
        sys.argv = [entry]
        sys.path.insert(0, str(Path(entry).resolve().parent))
        runpy.run_path(entry, run_name="__main__")
        return 0
    if request["action"] == "test_project":
        if target is None:
            suite = unittest.defaultTestLoader.loadTestsFromName("test_public")
        else:
            path = Path(target)
            if path.is_dir():
                top = path.resolve()
                while top != root and (top / "__init__.py").is_file():
                    top = top.parent
                suite = unittest.defaultTestLoader.discover(str(path.resolve()), top_level_dir=str(top))
            elif path.suffix == ".py":
                # Import exactly this file. Discovery would interpret its name as a glob
                # and could recurse into neighboring packages containing the same filename.
                parent = path.resolve().parent
                names = [path.stem]
                while parent != root and (parent / "__init__.py").is_file():
                    names.insert(0, parent.name)
                    parent = parent.parent
                sys.path.insert(0, str(parent))
                name = ".".join(names)
                spec = importlib.util.spec_from_file_location(name, path)
                module = importlib.util.module_from_spec(spec)
                sys.modules[name] = module
                spec.loader.exec_module(module)
                suite = unittest.defaultTestLoader.loadTestsFromModule(module)
            else:
                raise ValueError("Expected a project unittest file or directory")
            if not suite.countTestCases():
                print("No unittest cases discovered in " + target, file=sys.stderr)
                return 1
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    raise ValueError("Unknown project target")


if __name__ == "__main__":
    raise SystemExit(main())
