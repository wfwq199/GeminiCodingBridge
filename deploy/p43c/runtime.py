"""Prepare registry dependencies as an ordinary Noble user; provision the verified bundle offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from urllib.request import urlopen
import zipfile

ROOT = Path("/opt/gcb-p43c-runtime")
NODE = "node-v22.23.5-linux-x64"
NODE_SHA = "cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8"
PIP = "pip-25.1.1-py3-none-any.whl"
PIP_SHA = "2913a38a2abf4ea6b64ab507bd9e967f3b53dc1ede74b01b0931e1ce548751af"
PIP_URL = "https://files.pythonhosted.org/packages/29/a2/d40fb2460e883eca5199c62cfc2463fd261f760556ae6290f88488c362c0/" + PIP
TOOLS = """sh bash dash cat head tail cut awk grep sed wc sort uniq ls pwd dirname basename cp mv rm
mkdir rmdir touch printf true false test sleep tee tr find xargs env chmod readlink realpath
diff cmp tar gzip du df uname id stat sha256sum ln seq mktemp yes date timeout echo python3""".split()


def check(test, message):
    if not test:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def noble():
    check(platform.freedesktop_os_release().get("VERSION_CODENAME") == "noble"
          and platform.machine() == "x86_64" and sys.version_info[:2] == (3, 12),
          "Use /usr/bin/python3 on Ubuntu Noble amd64")


def fetch(path, url, digest, source=None):
    if source:
        shutil.copyfile(source, path)
    else:
        with urlopen(url, timeout=90) as response, path.open("xb") as out:
            shutil.copyfileobj(response, out)
    check(sha(path) == digest, f"Digest mismatch for {path.name}")


def unpack_node(path, directory):
    check(sha(path) == NODE_SHA, "Unexpected Node distribution")
    with tarfile.open(path) as archive:
        archive.extractall(directory, filter="data")
    return directory / NODE


def prepare(args):
    noble()
    check(os.getuid() != 0, "Prepare downloads as an ordinary operator")
    packages = {"vite": "6.4.1", "typescript": "5.9.3"}
    for item in args.npm:
        match = re.fullmatch(r"((?:@[a-z0-9._-]+/)?[a-z0-9][a-z0-9._-]*)@([0-9]+\.[0-9]+\.[0-9]+)", item)
        check(match, "--npm requires a registry package and exact version")
        packages[match[1]] = match[2]
    wheels = {"pytest": "8.4.2"}
    for item in args.wheel:
        match = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==([0-9]+(?:\.[0-9]+)+)", item)
        check(match, "--wheel requires an exact distribution version")
        wheels[match[1]] = match[2]
    with tempfile.TemporaryDirectory(prefix="gcb-supply-") as tmp:
        stage = Path(tmp)
        payload = stage / "payload"
        payload.mkdir()
        node_archive = payload / (NODE + ".tar.xz")
        fetch(node_archive, "https://nodejs.org/dist/v22.23.5/" + node_archive.name, NODE_SHA, args.node_archive)
        node = unpack_node(node_archive, stage)
        fetch(payload / PIP, PIP_URL, PIP_SHA)
        registry = "https://registry.npmjs.org/"
        env = {"HOME": tmp, "PATH": f"{node}/bin:/usr/bin:/bin", "LANG": "C.UTF-8",
               "NPM_CONFIG_REGISTRY": registry, "NPM_CONFIG_USERCONFIG": str(stage / "empty.npmrc"),
               "NPM_CONFIG_GLOBALCONFIG": str(stage / "empty.global.npmrc"), "NPM_CONFIG_GIT": "/bin/false",
               "NPM_CONFIG_IGNORE_SCRIPTS": "true", "NPM_CONFIG_UPDATE_NOTIFIER": "false",
               "PIP_CONFIG_FILE": "/dev/null"}
        workspace = stage / "project"
        workspace.mkdir()
        manifest = {"name": "gcb-offline-project", "version": "1.0.0", "private": True, "devDependencies": packages}
        (workspace / "package.json").write_text(json.dumps(manifest, indent=2) + "\n")
        # Resolve a registry-only lock before retrieving archives. Never load project npmrcs or scripts.
        npm = [str(node / "bin/npm"), "install", "--ignore-scripts", "--no-audit", "--no-fund",
               "--cache", str(stage / "npm-cache")]
        subprocess.run(npm + ["--package-lock-only"], env=env, cwd=workspace, check=True)
        lock = json.loads((workspace / "package-lock.json").read_bytes())
        for name, package in lock["packages"].items():
            if name:
                check(package.get("resolved", "").startswith(registry)
                      and package.get("integrity", "").startswith("sha512-"), "Expected registry sha512 lock")
        # ci downloads platform-specific optional packages for Noble amd64 (including esbuild and Rollup).
        subprocess.run([npm[0], "ci", *npm[2:]], cwd=workspace, env=env, check=True)
        supply = payload / "supply"
        (supply / "npm-cache").mkdir(parents=True)
        shutil.move(stage / "npm-cache/_cacache", supply / "npm-cache/_cacache")
        (supply / "wheels").mkdir()
        subprocess.run([sys.executable, "-sB", "-m", "pip", "download", "--disable-pip-version-check",
                        "--no-cache-dir", "--only-binary=:all:", "--index-url", "https://pypi.org/simple",
                        "--dest", str(supply / "wheels"), *[f"{k}=={v}" for k, v in wheels.items()]],
                       cwd=stage, env=env | {"PYTHONPATH": str(payload / PIP)}, check=True)
        fixtures = payload / "fixtures"
        fixtures.mkdir()
        for name in ("package.json", "package-lock.json"):
            shutil.copyfile(workspace / name, fixtures / name)
        with tempfile.NamedTemporaryFile(dir=args.output.parent, delete=False) as output:
            name = Path(output.name)
        try:
            with tarfile.open(name, "w:gz", compresslevel=3) as archive:
                for p in sorted(payload.rglob("*")):
                    if p.is_file():
                        archive.add(p, p.relative_to(payload), recursive=False)
            os.link(name, args.output)
        finally:
            name.unlink(missing_ok=True)
    print(sha(args.output), args.output, flush=True)


def provision(args):
    noble()
    check(os.getuid() == 0, "Run provision as root")
    check(re.fullmatch("[a-f0-9]{64}", args.sha256), "Expected lowercase SHA-256")
    check(not os.path.lexists(ROOT), f"Review existing runtime first: {ROOT}")
    with tempfile.TemporaryDirectory(prefix=".gcb-runtime-", dir=ROOT.parent) as tmp:
        stage = Path(tmp)
        packed = stage / "supply.tar.gz"
        shutil.copyfile(args.bundle, packed)
        check(sha(packed) == args.sha256, "Supply bundle does not match operator digest")
        root = stage / "release"
        root.mkdir(mode=0o755)
        with tarfile.open(packed) as archive:
            seen = set()
            for member in archive:
                parts = member.name.split("/")
                check(member.isfile() and all(p not in ("", ".", "..") for p in parts)
                      and (member.name in (NODE + ".tar.xz", PIP, "fixtures/package.json", "fixtures/package-lock.json")
                           or parts[:2] in (["supply", "wheels"], ["supply", "npm-cache"]))
                      and member.name not in seen, "Unexpected supply entry")
                seen.add(member.name)
                dest = root.joinpath(*parts)
                dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                with archive.extractfile(member) as stream, dest.open("xb") as out:
                    shutil.copyfileobj(stream, out)
        node_archive = root / (NODE + ".tar.xz")
        unpack_node(node_archive, root).rename(root / "node")
        node_archive.unlink()
        check(sha(root / PIP) == PIP_SHA, "Unexpected pip wheel")
        with zipfile.ZipFile(root / PIP) as wheel:
            wheel.extractall(root / "dist-packages")
        (root / PIP).unlink()
        tools = root / "tools"
        tools.mkdir()
        for command in TOOLS:
            shutil.copyfile(Path("/usr/bin") / command, tools / command)
            (tools / command).chmod(0o755)
        (tools / "python").symlink_to("python3")
        (tools / "python3.12").symlink_to("python3")
        (tools / "pip").write_text('#!/bin/sh\nexec /usr/bin/python3 -m pip "$@"\n')
        (tools / "pip").chmod(0o755)
        (tools / "pip3").symlink_to("pip")
        check((root / "supply/npm-cache/_cacache").is_dir() and any((root / "supply/wheels").glob("pytest-*.whl"))
              and (root / "fixtures/package-lock.json").is_file(), "Incomplete supply")
        fixtures = root / "supply/fixtures"
        (root / "fixtures").rename(fixtures)
        (root / "fixtures").symlink_to("supply/fixtures")
        pins = []
        for wheel in sorted((root / "supply/wheels").glob("*.whl")):
            distribution, version, *_ = wheel.name.split("-")
            pins.append(f"{distribution}=={version} --hash=sha256:{sha(wheel)}\n")
        (fixtures / "requirements.lock").write_text("".join(pins))
        # Include local OS tool/package versions in the immutable build identity.
        packages = subprocess.check_output(["/usr/bin/dpkg-query", "-W", "-f=${Package}=${Version}\n"])
        identity = hashlib.sha256(args.sha256.encode() + b"\n" + packages)
        for command in TOOLS:
            identity.update(sha(tools / command).encode())
        (root / "SUPPLY_ID").write_text(identity.hexdigest() + "\n")
        (root / "BUNDLE_SHA256").write_text(args.sha256 + "\n")
        # Normalize the node archive's upstream ownership/modes as well as umask-sensitive outputs.
        for p in [root, *root.rglob("*")]:
            os.chown(p, 0, 0, follow_symlinks=False)
            if not p.is_symlink():
                p.chmod(0o755 if p.is_dir() or p.stat().st_mode & 0o111 else 0o644)
        root.rename(ROOT)
    print("Installed", ROOT, (ROOT / "SUPPLY_ID").read_text().strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    build = modes.add_parser("prepare")
    build.add_argument("output", type=Path)
    build.add_argument("--node-archive", type=Path)
    build.add_argument("--npm", action="append", default=[])
    build.add_argument("--wheel", action="append", default=[])
    install = modes.add_parser("provision")
    install.add_argument("bundle", type=Path)
    install.add_argument("--sha256", required=True)
    args = parser.parse_args()
    os.umask(0o022 if args.mode == "provision" else 0o077)
    (prepare if args.mode == "prepare" else provision)(args)
