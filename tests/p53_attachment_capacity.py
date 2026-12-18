"""Fill the actual five-GiB attachment budget with verified files on a private ext4 filesystem."""

import hashlib
import io
import json
import os
import resource
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

from gcb import capacity as cap
from gcb.errors import WorkspaceError
from gcb.projects import Projects
from gcb.uploads import Uploads


def must_reject(callback, code):
    try:
        callback()
    except WorkspaceError as exc:
        assert exc.code == code
        return
    raise AssertionError("Expected " + code)


def main(output):
    assert cap.ENABLED and cap.ATTACHMENTS == 5 * 1024**3
    with tempfile.TemporaryDirectory(dir="/var/lib", prefix="p53-budget-") as temp:
        root = Path(temp)
        os.environ["GCB_CAPACITY_ROOT"] = temp
        catalog = Projects(root, lambda *unused: None)
        store = Uploads(
            SimpleNamespace(
                projects=catalog,
                origin="https://gcb.test",
                runs=SimpleNamespace(owner="owner"),
                secret=os.urandom(32),
            )
        )
        start = time.monotonic()
        for project in range(5):
            name = f"research-{project}"
            catalog.create(name)
            for batch in range(2):
                task = store.create(name, batch, 1)["upload_id"]
                manifest, blocks = [], []
                for i, size in enumerate([100] * 5 + [12]):
                    marker = f"project={project},batch={batch},file={i}\n".encode()
                    block = (marker * (cap.MIB // len(marker) + 1))[: cap.MIB]
                    blocks.append(block)
                    digest = hashlib.sha256()
                    for _ in range(size):
                        digest.update(block)
                    manifest.append(
                        dict(name=f"{batch}-{i}.dat", size=size * cap.MIB, sha=digest.hexdigest())
                    )
                store.declare(task, manifest)
                for i, file in enumerate(manifest):
                    for offset in range(0, file["size"], cap.CHUNK):
                        length = min(cap.CHUNK, file["size"] - offset)
                        data = blocks[i] * (length // cap.MIB)
                        stream = io.BytesIO(data)
                        stream.seek(length)
                        store.chunk(task, i, offset, length, hashlib.sha256(data).hexdigest(), stream)
                assert store.apply(task, "raw", {})["revision"] == batch + 1
            with catalog.store(name) as history:
                assert (
                    sum(v["bytes"] for v in history.revisions[-1]["attachments"].values())
                    == cap.PROJECT_ATTACHMENTS
                )
            if project == 0:
                task = store.create(name, 2, 1)["upload_id"]
                store.declare(task, [dict(name="extra", size=1, sha=hashlib.sha256(b"x").hexdigest())])
                data = io.BytesIO(b"x")
                data.seek(1)
                store.chunk(task, 0, 0, 1, hashlib.sha256(b"x").hexdigest(), data)
                must_reject(lambda: store.apply(task, "raw", {}), "edit_limit")
                with store.db() as db:
                    db.execute("UPDATE tasks SET expires=0 WHERE id=?", (task,))
                store.clean()
        with store.db() as db:
            assert store.usage(db) == cap.ATTACHMENTS
        task = store.create(name, 2, 1)["upload_id"]
        must_reject(lambda: store.declare(task, [dict(name="extra", size=1, sha="0" * 64)]), "edit_limit")
        assert not (store.root / task).exists()
        objects = list(store.objects.iterdir())
        out = dict(
            project_bytes=cap.PROJECT_ATTACHMENTS,
            unique_objects=len(objects),
            object_bytes=sum(p.stat().st_size for p in objects),
            allocated_object_bytes=sum(p.stat().st_blocks * 512 for p in objects),
            elapsed_seconds=round(time.monotonic() - start, 2),
            process_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        )
        output.write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
