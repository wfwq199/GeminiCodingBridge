"""Read a publication manifest and stage an independently reviewed file snapshot."""

import argparse
import re
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from .workspace import Workspace, WorkspaceError, component_valid, parse_path, safe_text

SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_MANIFEST_BYTES = 512 * 1024
MAX_APPROVED_PATHS = 1000
MAX_HISTORY_VERSIONS_PER_PATH = 32
PathParts = tuple[str, ...]


def checked_entries(table):
    if not isinstance(table, dict) or len(table) > MAX_APPROVED_PATHS:
        raise ValueError("Invalid publication table")
    exact_prefixes = {}
    file_paths = set()
    for path, value in table.items():
        try:
            parts = parse_path(path, file=True)
        except WorkspaceError:
            raise ValueError("Invalid publication path") from None
        if "/".join(parts) != path:
            raise ValueError("Use canonical slash-separated publication paths")
        for depth in range(1, len(parts) + 1):
            prefix = parts[:depth]
            folded = tuple(part.casefold() for part in prefix)
            if exact_prefixes.setdefault(folded, prefix) != prefix:
                raise ValueError("Publication paths must use consistent case")
        file_paths.add(parts)
        yield parts, value
    if any(parts[:depth] in file_paths for parts in file_paths for depth in range(1, len(parts))):
        raise ValueError("A publication path cannot be both a file and a directory")


@dataclass(frozen=True)
class Publication:
    files: Mapping[PathParts, str]
    git_blobs: Mapping[PathParts, frozenset[str]]

    @classmethod
    def load(cls, path):
        if not component_valid(path.name):
            raise ValueError("Invalid publication manifest filename")
        try:
            with Workspace(path.parent) as holder:
                raw = holder.raw((path.name,), limit=MAX_MANIFEST_BYTES)
        except WorkspaceError:
            raise ValueError("Publication manifest could not be read as a bounded regular file") from None
        manifest = tomllib.loads(raw.decode("utf-8"))
        if type(manifest.get("version")) is not int or manifest["version"] != 1:
            raise ValueError("Unsupported publication manifest version")
        if manifest.keys() - {"version", "files", "git"} or "files" not in manifest:
            raise ValueError("Invalid publication manifest fields")
        files = {}
        for parts, digest in checked_entries(manifest["files"]):
            if not isinstance(digest, str) or not SHA256.fullmatch(digest):
                raise ValueError("Expected a SHA-256 digest for each published file")
            files[parts] = digest
        git = {}
        for parts, digests in checked_entries(manifest.get("git", {})):
            if (not isinstance(digests, list) or len(digests) > MAX_HISTORY_VERSIONS_PER_PATH
                    or any(not isinstance(item, str) or not SHA256.fullmatch(item) for item in digests)):
                raise ValueError("Expected a bounded list of SHA-256 digests for Git content")
            git[parts] = frozenset(digests)
        return cls(MappingProxyType(dict(sorted(files.items()))), MappingProxyType(git))


def export_snapshot(root, manifest_path, destination):
    """Copy only verified file bytes to a fresh directory. Git objects are never exported here."""
    if not all(re.fullmatch(r"[A-Za-z]:\\", path.anchor) for path in (root, manifest_path, destination)):
        raise ValueError("Use absolute local drive paths for source, manifest and destination")
    resolved_root, resolved_destination = root.resolve(), destination.resolve()
    if (resolved_root.is_relative_to(resolved_destination) or resolved_destination.is_relative_to(resolved_root)
            or manifest_path.resolve().is_relative_to(resolved_root)
            or manifest_path.resolve().is_relative_to(resolved_destination)):
        raise ValueError("Keep the manifest and new release directory separate from the source")
    if destination.exists():
        raise FileExistsError("The release directory must be new")
    if destination != resolved_destination:
        raise ValueError("Use a canonical destination below the trusted release parent")
    publication = Publication.load(manifest_path)
    # Pin the trusted existing parent for the copy so a path replacement cannot redirect the export.
    with Workspace(root, publication) as source, Workspace(destination.parent):
        with tempfile.TemporaryDirectory(prefix=".gcb-release-", dir=destination.parent) as staging:
            bundle = Path(staging) / "bundle"
            bundle.mkdir()
            for parts in publication.files:
                raw = source.published_raw(parts)
                safe_text(raw)
                output = bundle.joinpath(*parts)
                output.parent.mkdir(parents=True, exist_ok=True)
                with output.open("xb") as stream:
                    stream.write(raw)
            bundle.rename(destination)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--destination", required=True, type=Path)
    args = parser.parse_args()
    try:
        export_snapshot(args.source, args.manifest, args.destination)
    except (OSError, ValueError, WorkspaceError):
        parser.exit(2, "Publication failed. Check the approved paths, hashes and release parent.\n")
    print("Approved files exported. Apply the release ACL before starting GCB.")


if __name__ == "__main__":
    main()
