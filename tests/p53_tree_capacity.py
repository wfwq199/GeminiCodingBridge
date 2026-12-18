"""Measure the enabled project limits on a private ext4 catalog; no service or live catalog access."""

import json
import os
import resource
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from gcb import capacity as cap
from gcb.errors import WorkspaceError
from gcb.project_tree import project_zip
from gcb.projects import Projects


def main(output):
    assert cap.ENABLED and os.geteuid() == 0 and cap.ENTRIES == 4096
    with tempfile.TemporaryDirectory(dir="/var/lib", prefix="p53-tree-") as temp:
        root = Path(temp)
        os.environ["GCB_CAPACITY_ROOT"] = temp
        catalog = Projects(root, lambda *args: None)
        started = time.monotonic()
        for i in range(63):
            catalog.create(f"sample{i}")
        tree = {f"dir{i}": None for i in range(4088)}
        for i in range(8):
            tree[f"dir{i}/series.csv"] = b"1,2,3,4\n" * (cap.FILE // 8)
        assert len(tree) == 4096 and sum(len(v) for v in tree.values() if v) == 32 * cap.MIB
        archive = project_zip(tree)
        catalog.create("full", archive)
        catalog.select("full")
        with catalog.store("full") as store:
            assert store.current()[1] == tree
        with tempfile.TemporaryFile(dir=root) as out:
            result = catalog.write_export("full", 0, out)
            with zipfile.ZipFile(out) as z:
                assert len(z.infolist()) == 4096 and z.read("dir7/series.csv") == tree["dir7/series.csv"]
        try:
            catalog.create("overflow")
        except WorkspaceError as exc:
            assert exc.code == "edit_limit"
        else:
            raise AssertionError("project count limit")
        delta = sum(p.stat().st_blocks * 512 for p in (root / "full").rglob("*"))
        output.write_text(
            json.dumps(
                dict(
                    projects=len(catalog.names()),
                    entries=len(tree),
                    text_bytes=cap.TEXT,
                    file_bytes=cap.FILE,
                    source_zip_bytes=result["bytes"],
                    disk_delta=delta,
                    process_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    elapsed_seconds=round(time.monotonic() - started, 2),
                ),
                indent=2,
            )
        )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
