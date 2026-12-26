import asyncio
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

import httpx

from gcb.config import DeliveryPolicy
from gcb.errors import WorkspaceError


class PrivateDownloadTests(unittest.IsolatedAsyncioTestCase):
    async def test_provider_unavailable_is_not_a_new_login_challenge(self):
        import time
        from gcb.auth import IntrospectionVerifier
        from gcb.delivery_tools import download

        settings = SimpleNamespace(introspection_url="https://auth.example.test/token",
                                   introspection_client_id="test", allowed_subject="fixture",
                                   allowed_client_ids=("test",), issuer_url="https://auth.example.test",
                                   resource_url="https://bridge.example.test/mcp")
        active = dict(active=True, iss=settings.issuer_url, sub=settings.allowed_subject, client_id="test",
                      token_type="Bearer", scope="workspace:read", aud=settings.resource_url, exp=int(time.time())+300)
        store = Mock(policy=SimpleNamespace(access_mode="owner_oauth"))
        store.open_download.return_value = None

        def respond(request):
            if status == 0:
                raise httpx.ReadTimeout("fixture")
            return httpx.Response(status, stream=httpx.ByteStream(json.dumps(body).encode()))

        verifier = IntrospectionVerifier(settings, "fixture", transport=httpx.MockTransport(respond))
        self.addAsyncCleanup(verifier.http.aclose)

        async def app(scope, receive, send):
            await download(store, verifier, scope, receive, send)

        headers = {"authorization": "Bearer fixture-value"}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://bridge.example.test") as client:
            for status, body, expected in (
                (200, {"active": False}, 401), (200, active | {"sub": "other"}, 401),
                (200, active | {"scope": "unrelated"}, 401), (200, active | {"exp": 1}, 401),
                (503, {}, 503), (0, {}, 503), (200, {}, 503),
            ):
                with self.subTest(status=status, expected=expected):
                    result = await client.get("/files/example", headers=headers)
                    self.assertEqual(result.status_code, expected)
                    self.assertEqual("www-authenticate" in result.headers, expected == 401)
                    self.assertEqual(result.content, b"")
                    if expected == 503:
                        self.assertIsNone(await verifier.verify_token("fixture-value"))
            status, body = 200, active
            verifier.slots.total_tokens = 1
            verifier.slots.acquire_on_behalf_of_nowait("in-flight request")
            try:
                self.assertEqual((await client.head("/files/example", headers=headers)).status_code, 503)
            finally:
                verifier.slots.release_on_behalf_of("in-flight request")
            self.assertEqual((await client.get("/files/example")).status_code, 401)
            store.open_download.assert_not_called()
            self.assertEqual((await client.get("/files/example", headers=headers)).status_code, 404)
            store.open_download.assert_called_once_with("example")


class DeliveryPreflightTests(unittest.TestCase):
    def test_preview_validation_follows_idempotency_but_precedes_storage(self):
        from contextlib import nullcontext
        from gcb.deliveries import Deliveries
        from gcb.task_storage import digest, encode_record

        # No Linux filesystem, build or signing key needed for these branches.
        store = Deliveries.__new__(Deliveries)
        store.lock = nullcontext()
        store.runs = SimpleNamespace(owner="owner")
        store.clock = lambda: 100
        store.policy = SimpleNamespace(preview_domain=None, link_days=1)
        store.connect = Mock()
        store.clean = Mock(side_effect=AssertionError("unexpected storage access"))
        args = ("sample", 0, ["build_zip"], "a" * 32)
        with self.assertRaises(WorkspaceError) as err:
            store.publish(*args, preview_entry="index.html")
        self.assertEqual(err.exception.code, "preview_disabled")
        store.policy.preview_domain = "preview.test"
        for path in ("../index.html", "script.js", ".gcb-open/index.html", "/index.html"):
            with self.subTest(path=path), self.assertRaises(WorkspaceError) as err:
                store.publish(*args, preview_entry=path)
            self.assertEqual(err.exception.code, "preview_invalid")

        store.policy.preview_domain = None
        request = [*args[1:], None, None, "index.html", False]
        prior = dict(request_hash=digest(encode_record(request)), manifest='{"delivery_id":"saved","objects":[]}',
                     retain_until=None, removed=None, revoked=False)
        store.connect.return_value.execute.return_value.fetchone.return_value = prior
        replay = store.publish(*args, preview_entry="index.html", request_key="a"*16)
        self.assertEqual(replay["delivery_id"], "saved")
        with self.assertRaises(WorkspaceError) as err:
            store.publish(*args, preview_entry="other.html", request_key="a"*16)
        self.assertEqual(err.exception.code, "idempotency_conflict")
        store.clean.assert_not_called()


class DeliveryProxyConfigTests(unittest.TestCase):
    def test_preview_proxy_uses_http_11(self):
        from deploy.p51.prepare import BASE, nginx as download_config
        from deploy.p52.prepare import nginx as preview_config

        config = preview_config(download_config(BASE.read_text()))
        preview = config.split('server_name "~^p-', 1)[1].split("map $request_uri", 1)[0]
        self.assertIn("proxy_http_version 1.1;", preview)

    def test_production_buffer_scope_is_preserved(self):
        from deploy.p51.prepare import BASE, nginx

        base = BASE.read_text()
        buffers = [line for line in base.splitlines(keepends=True) if line.lstrip().startswith(
            ("proxy_buffer_size ", "proxy_buffers ", "proxy_busy_buffers_size "))]
        field = base.replace("".join(buffers), "").replace("http {\n", "http {\n" + "".join(line[4:] for line in buffers))
        generated = nginx(field)
        self.assertIn("http {\n" + "".join(line[4:] for line in buffers), generated)
        self.assertIn("location ^~ /files/", generated)
        self.assertIn("        proxy_buffer_size 64k;", nginx(base))
        with self.assertRaises(ValueError):
            nginx(field.replace("proxy_buffer_size 64k;", "proxy_buffer_size 16k;"))


@unittest.skipUnless(sys.platform == "linux" and os.access("/var/lib", os.W_OK), "disposable Linux ext4 fixture")
class DeliveryTests(unittest.TestCase):
    def test_populated_unmarked_history_cannot_become_shared(self):
        from dataclasses import replace
        self.store.publish("sample", 0, ["source_zip"])
        with sqlite3.connect(self.policy.root / "releases.sqlite3") as db:
            db.execute("DROP TABLE delivery_policy")
        with self.assertRaisesRegex(ValueError, "Unmarked delivery history"):
            self.start()
        self.policy = replace(self.policy, access_mode="owner_oauth")
        self.start()

    def test_access_mode_is_bound_to_delivery_store(self):
        from dataclasses import replace
        self.start()
        self.policy = replace(self.policy, access_mode="owner_oauth")
        with self.assertRaisesRegex(ValueError, "access mode changed"):
            self.start()
        private = self.policy.root.parent / "private"
        private.mkdir(mode=0o700)
        self.policy = replace(self.policy, root=private)
        self.start()
        self.policy = replace(self.policy, access_mode="shared")
        with self.assertRaisesRegex(ValueError, "access mode changed"):
            self.start()

    def setUp(self):
        from gcb import command_results
        from gcb.deliveries import Deliveries
        from gcb.projects import Projects

        base = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/var/lib", prefix="gcb-delivery-test-")))
        self.enterContext(patch.dict(os.environ, GCB_CAPACITY_ROOT=str(base)))
        for name in ("projects", "runs", "delivery"):
            (base/name).mkdir(mode=0o700)
        supply = base/"supply-id"
        supply.write_text("a"*64)
        self.projects = Projects(base/"projects", lambda *_: None)
        self.projects.create("sample")
        lock = base / "processing.lock"
        lock.write_bytes(b"offline fixture")
        with patch.multiple(command_results, SUPPLY_ID=supply, PROCESSING_LOCK=lock):
            self.results = command_results.CommandResults(self.projects, base/"runs")
        self.runs = SimpleNamespace(owner="owner", results=self.results,
                                    receipt=lambda rid, project: self.results.manifest(project, rid, self.runs.owner)["receipt"])
        self.policy = DeliveryPolicy(base/"delivery", link_days=1, retention_days=3)
        self.now = 1000
        self.start = lambda: Deliveries(self.policy, "https://example.test/mcp", self.projects, self.runs,
                                        clock=lambda: self.now)
        self.store = self.start()
        self.run_id = "a"*32
        output = self.results.location("sample", self.run_id)
        output.mkdir(parents=True)
        self.artifact = output/"artifact.zip"
        self.member = "dist/bytes.bin"
        with zipfile.ZipFile(self.artifact, "w") as z:
            z.writestr(self.member, bytes(range(256)))
        self.meta = output/"manifest.json"
        receipt = dict(action="run_command", state="succeeded", source_changes=0, revision=0,
                       snapshot_sha256=self.projects.export("sample", 0)[1]["snapshot_sha256"])
        self.meta.write_text(json.dumps(dict(project="sample", run_id=self.run_id, owner="owner",
            supply_id=self.results.supply, artifact_sha256=hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
            artifact_bytes=self.artifact.stat().st_size, receipt=receipt, **receipt)))

    def token(self, record, index=0):
        return record["objects"][index]["url"].rsplit("/", 1)[1]

    def preview_build(self):
        from dataclasses import replace
        with zipfile.ZipFile(self.artifact, "w") as z:
            z.writestr("pages/start.html", "<html>Ready</html>")
            z.writestr("code.mjs", "export const value = 3")
        self.meta.write_text(json.dumps(json.loads(self.meta.read_text()) | {
            "artifact_sha256": hashlib.sha256(self.artifact.read_bytes()).hexdigest(),
            "artifact_bytes": self.artifact.stat().st_size}))
        self.policy = replace(self.policy, preview_domain="preview.test")
        self.store = self.start()
        return self.store.publish("sample", 0, ["build_zip"], self.run_id)

    def test_run_receipt_previews_only_the_first_changes_and_leaves_sources_staged(self):
        from gcb.projects import revision_digest

        with self.projects.store("sample") as store:
            snapshot = revision_digest(store.revisions[0])
        target = dict(reuse_cache=False)
        row = dict(project="sample", run_id="b"*32, revision=0, owner="owner", snapshot_sha256=snapshot,
                   target=target, action="run_command")

        def capture(*args, exchange, **kwargs):
            with zipfile.ZipFile(exchange / "sources.zip", "w") as z:
                for index in range(7):
                    z.writestr(f"f{index}.py", b"pass")
            return dict(state="succeeded", capture_state="captured", artifact_state="not_requested")

        job = Mock()
        job.run.side_effect = capture
        receipt = self.results.execute(job, row, {}, "", None, target)
        job.run.assert_called_once()
        self.assertEqual(self.projects.revision("sample"), 0)
        self.assertEqual(receipt["source_changes"], 7)
        changes = self.results.review("sample", row["run_id"], None, 0, owner="owner")["changes"]
        self.assertEqual(receipt["source_change_preview"], changes[:4])
        self.assertEqual(len(changes), 7)

    def test_review_is_bound_to_run_and_project_without_switching(self):
        from gcb.project_tree import project_zip
        from gcb.project_tools import register

        raw = project_zip({"main.py": b"pass"})
        (self.meta.parent / "sources.zip").write_bytes(raw)
        meta = json.loads(self.meta.read_bytes())
        meta.update(source_zip_sha256=hashlib.sha256(raw).hexdigest(), source_changes=1)
        self.meta.write_text(json.dumps(meta))
        self.projects.create("second")
        tools = {}
        def tool(fn, **kwargs):
            tools[fn.__name__] = fn
            return fn
        register(tool, self.projects, self.runs)
        review = tools["review_run_changes"]
        apply = tools["apply_run_changes"]
        with (patch.object(self.projects, "_open_store", wraps=self.projects._open_store) as opened,
              patch("gcb.project_tree.TreeStore.read_revision", side_effect=AssertionError("duplicate read"))):
            result = review("sample", self.run_id)
            self.assertEqual(result["changes"], [{"path": "main.py", "change": "added"}])
            opened.assert_called_once_with("sample")
        self.assertEqual(self.projects.selected(), "second")
        with self.assertRaises(WorkspaceError) as denied:
            self.store.publish("sample", 0, ["source_zip"])
        self.assertEqual(denied.exception.code, "project_selection")
        with self.assertRaises(WorkspaceError):
            review("second", self.run_id)
        self.runs.owner = "other"
        for fn, args in ((review, ()), (apply, (0,))):
            with self.assertRaises(WorkspaceError) as err:
                fn("sample", self.run_id, *args)
            self.assertEqual(err.exception.code, "run_missing")
        self.runs.owner = "owner"
        self.meta.write_text(json.dumps(meta | dict(snapshot_sha256="f"*64)))
        for fn, args in ((review, ()), (apply, (0,))):
            with self.assertRaises(WorkspaceError):
                fn("sample", self.run_id, *args)
        self.meta.write_text(json.dumps(meta))
        with patch.object(self.projects, "_open_store", wraps=self.projects._open_store) as opened:
            self.assertEqual(apply("sample", self.run_id, 0)["revision"], 1)
            opened.assert_called_once_with("sample")
        self.assertEqual(self.projects.selected(), "second")
        self.assertEqual(self.projects.revision("second"), 0)
        self.assertEqual(review("sample", self.run_id), result)
        with self.assertRaises(WorkspaceError) as stale:
            apply("sample", self.run_id, 0)
        self.assertEqual(stale.exception.code, "edit_conflict")

    def test_preview_expiry_session_host_and_reissue(self):
        from gcb.previews import serve
        from urllib.parse import urlsplit
        record = self.preview_build()
        rid = record["delivery_id"]
        issued = self.store.enable_preview("sample", rid, "pages/start.html", True)
        origin = issued["preview"]["origin"]
        oldpath = urlsplit(issued["preview"]["url"]).path
        async def app(scope, receive, send):
            await serve(self.store, rid, scope, receive, send)
        async def exercise():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=origin) as c:
                self.assertEqual((await c.get("/code.mjs")).status_code, 404)
                entered = await c.get(oldpath + "?a=1&a=2&u=%2F")
                self.assertEqual(entered.headers["location"], "/pages/start.html?a=1&a=2&u=%2F")
                cookie = entered.headers["set-cookie"].split(";")[0]
                self.assertEqual((await c.get("/code.mjs")).status_code, 200)
                rejected = await c.post("/code.mjs")
                self.assertEqual((rejected.status_code, rejected.headers.get("allow")), (405, "GET, HEAD"))
                self.assertEqual((await c.get("/code.mjs", headers={"Service-Worker":"script"})).status_code, 403)
                self.assertEqual((await c.get("/lost.js", headers={"Accept":"text/html"})).status_code, 404)
                self.assertEqual((await c.get("/screen", headers={"Accept":"*/*"})).status_code, 404)
                self.assertEqual((await c.get("/screen", headers={"Accept":"text/html"})).text, "<html>Ready</html>")
                self.assertEqual((await c.get("/%2e%2e/0")).status_code, 404)
                self.now += 86400
                self.assertEqual((await c.get(oldpath)).status_code, 404)
                self.assertEqual((await c.get("/code.mjs", headers={"cookie":cookie})).status_code, 404)
                new = self.store.get("sample", rid, True)["preview"]
                self.assertEqual(new["origin"], origin)
                self.assertEqual((await c.get(new["url"])).status_code, 303)
                self.assertEqual((await c.get("/code.mjs")).status_code, 200)
                self.store.manage("sample",rid,"revoke")
                self.assertEqual((await c.get(new["url"])).status_code, 404)
                self.assertEqual((await c.get("/code.mjs")).status_code, 404)
        asyncio.run(exercise())
        self.store.manage("sample",rid,"delete")
        self.assertFalse((self.policy.root/rid).exists())

    def test_preview_preflight_before_freeze_but_after_replay(self):
        from dataclasses import replace

        args = ("sample", 0, ["build_zip"], self.run_id)
        with patch.object(self.store, "_freeze") as freeze:
            with self.assertRaises(WorkspaceError) as err:
                self.store.publish(*args, preview_entry="index.html")
            self.assertEqual(err.exception.code, "preview_disabled")
            freeze.assert_not_called()
        self.preview_build()
        with patch.object(self.store, "_freeze") as freeze:
            for path in ("../index.html", "script.js", ".gcb-open/index.html", "/index.html"):
                with self.assertRaises(WorkspaceError) as err:
                    self.store.publish(*args, preview_entry=path)
                self.assertEqual(err.exception.code, "preview_invalid")
            freeze.assert_not_called()
        key = "test-preview-key"
        release = self.store.publish(*args, preview_entry="pages/start.html", request_key=key)
        with patch.object(self.store, "policy", replace(self.policy, preview_domain=None)):
            replay = self.store.publish(*args, preview_entry="pages/start.html", request_key=key)
            self.assertEqual(replay["delivery_id"], release["delivery_id"])
            self.assertNotIn("preview", replay)

    def test_preview_quota_integrity_and_atomicity(self):
        from dataclasses import replace
        record = self.preview_build()
        rid = record["delivery_id"]
        with self.assertRaises(WorkspaceError):
            self.store.publish("sample",0,["build_zip"],self.run_id,preview_entry="missing.html")
        self.assertEqual(len(self.store.listing("sample")["deliveries"]), 1)
        with patch.object(self.store,"policy",replace(self.policy,max_bytes=self.artifact.stat().st_size)):
            with self.assertRaises(WorkspaceError):
                self.store.enable_preview("sample",rid,"pages/start.html",False)
        self.assertNotIn("preview", self.store.get("sample",rid))
        with self.assertRaises(WorkspaceError):
            self.store.enable_preview("other",rid,"pages/start.html",False)
        self.artifact.unlink()
        self.meta.unlink()
        with self.store.connect() as db:
            db.execute("""CREATE TRIGGER fail_preview BEFORE UPDATE OF preview ON releases
                          BEGIN SELECT RAISE(ABORT, 'fixture'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.enable_preview("sample",rid,"pages/start.html",False)
        self.assertFalse((self.policy.root/rid/"site").exists())
        self.assertIsNotNone(self.read(self.token(record)))
        with self.store.connect() as db:
            db.execute("DROP TRIGGER fail_preview")
        def attach():
            return self.store.enable_preview("sample",rid,"pages/start.html",False)
        with concurrent.futures.ThreadPoolExecutor(3) as pool:
            attached = list(pool.map(lambda _: attach(), range(3)))
        self.assertEqual(len({r["preview"]["url"] for r in attached}), 1)
        with self.assertRaises(WorkspaceError):
            self.store.enable_preview("sample",rid,"pages/start.html",True)
        self.now = record["retain_until"]
        self.assertEqual(self.store.get("sample",rid)["storage_state"],"expired")
        self.store = self.start()
        self.assertFalse((self.policy.root/rid).exists())

    def read(self, token):
        opened = self.store.open_download(token)
        if opened is None:
            return None
        with os.fdopen(opened[0], "rb") as stream:
            return stream.read()

    def test_prepared_source_zip_is_published_without_copy(self):
        write_export = self.projects.write_export
        initial_inode = None

        def record_inode(project, revision, out, **options):
            nonlocal initial_inode
            initial_inode = os.fstat(out.fileno()).st_ino
            return write_export(project, revision, out, **options)

        with patch.object(self.projects, "write_export", record_inode):
            release = self.store.publish("sample", 0, ["source_zip"])
        path = self.policy.root / release["delivery_id"] / "0"
        self.assertEqual(path.stat().st_ino, initial_inode)
        self.assertEqual(path.stat().st_mode & 0o777, 0o400)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), release["source_zip_sha256"])

    def test_legacy_sensitive_relative_asset_cannot_be_shared(self):
        raw = b"password='fixture-only'"
        sha = hashlib.sha256(raw).hexdigest()
        blobs = self.projects.root / "sample" / "blobs"
        blobs.mkdir(mode=0o700)
        (blobs / sha).write_bytes(raw)
        with self.projects.store("sample") as store:
            store.commit({}, "edit_tree", attachments={
                "config.py": dict(sha256=sha, bytes=len(raw), relative=True)})
        with self.assertRaises(WorkspaceError) as error:
            self.store.publish("sample", 1, ["source_zip"])
        self.assertEqual(error.exception.code, "upload_sensitive")
        self.assertFalse(list(self.policy.root.glob(".staging-*")))

    def test_freeze_history_and_restart(self):
        source = self.projects.export("sample", 0)[0]
        build = self.artifact.read_bytes()
        record = self.store.publish("sample", 0, ["source_zip", "build_zip", "build_file"], self.run_id, self.member)
        self.projects.edit("sample", 0, [dict(op="write", path="app.py", content="print(1)\n")])
        self.store.publish("sample", 1, ["source_zip"])
        self.projects.rollback("sample", 1, 0)
        self.projects.create("second")
        self.store.publish("second", 0, ["source_zip"])
        self.artifact.unlink()
        self.meta.unlink()
        self.store = self.start()
        self.assertEqual(len(self.store.listing("sample")["deliveries"]), 2)
        for i, original in enumerate((source, build, bytes(range(256)))):
            self.assertEqual(self.read(self.token(record, i)), original)
            self.assertEqual(record["objects"][i]["sha256"], hashlib.sha256(original).hexdigest())
        with self.assertRaises(WorkspaceError):
            self.store.get("second", record["delivery_id"], True)
        self.runs.owner = "other"
        self.assertEqual(self.store.listing("sample")["deliveries"], [])
        self.assertIsNone(self.read(self.token(record)))

    def test_current_access_deadline_does_not_shorten_a_signed_link(self):
        record = self.store.publish("sample", 0, ["source_zip"])
        args = ("sample", record["delivery_id"])
        self.now = record["retain_until"] - 10
        late = self.store.get(*args, issue=True)
        self.assertEqual(late["access_until"], record["retain_until"])
        self.assertGreater(late["objects"][0]["link_expires_at"], late["access_until"])
        self.assertNotIn("access_until", self.store.get(*args))
        self.store.manage(*args, "keep")
        self.now += 20
        self.assertIsNotNone(self.read(self.token(late)))
        kept = self.store.get(*args, issue=True)
        self.assertEqual(kept["access_until"], kept["objects"][0]["link_expires_at"])

    def test_link_expiry_retention_and_revocation_are_independent(self):
        record = self.store.publish("sample", 0, ["build_file"], self.run_id, self.member)
        args = ("sample", record["delivery_id"])
        self.assertEqual(len(record["objects"]), 1)
        token = self.token(record)
        self.assertIsNone(self.read(token[:-2]))
        self.now += 86400
        self.assertIsNone(self.read(token))
        renewed = self.token(self.store.get(*args, issue=True))
        self.assertEqual(self.read(renewed), bytes(range(256)))
        extended = self.store.manage(*args, "extend", 10)
        self.assertEqual(extended["retain_until"], self.now + 864000)
        self.assertIsNone(self.store.manage(*args, "keep")["retain_until"])
        self.store.manage(*args, "revoke")
        self.assertIsNone(self.read(renewed))
        with self.assertRaises(WorkspaceError):
            self.store.get(*args, issue=True)
        self.now += 100 * 86400
        self.store.clean()
        self.assertTrue((self.policy.root / args[1]).exists())
        self.store.manage(*args, "delete")
        self.assertFalse((self.policy.root / args[1]).exists())
        self.assertEqual(self.store.get(*args)["storage_state"], "deleted")

    def test_expired_storage_and_crash_residue(self):
        record = self.store.publish("sample", 0, ["source_zip"])
        args = ("sample", record["delivery_id"])
        self.now = record["retain_until"]
        for action in ("keep", "extend"):
            with self.assertRaises(WorkspaceError):
                self.store.manage(*args, action, 12 if action == "extend" else None)
        for name in (".staging-test", "f"*32):
            (self.policy.root/name).mkdir()
        self.store = self.start()
        self.assertFalse(any(p.is_dir() for p in self.policy.root.iterdir()))
        self.assertEqual(self.store.get(*args)["storage_state"], "expired")

    def test_failed_admission_is_atomic(self):
        cases = [
            (["build_file"], self.run_id, "../bytes.bin"),
            (["build_file"], None, self.member),
            (["source_zip"], self.run_id, None),
            (["build_zip"], "0"*32, None),
        ]
        for kinds, run, member in cases:
            with self.assertRaises(WorkspaceError):
                self.store.publish("sample", 0, kinds, run, member)
        with patch.object(self.store, "policy", DeliveryPolicy(self.policy.root, max_bytes=1)):
            with self.assertRaisesRegex(WorkspaceError, "Free project disk"):
                self.store.publish("sample", 0, ["source_zip"])
        original = json.loads(self.meta.read_text())
        for change in ({"owner":"other"}, {"revision":1}, {"snapshot_sha256":"e"*64}, {"state":"failed"},
                       {"source_changes":1}, {"artifact_sha256":"0"*64}):
            self.meta.write_text(json.dumps(original | change))
            with self.assertRaises(WorkspaceError):
                self.store.publish("sample", 0, ["source_zip", "build_zip"], self.run_id)
        self.meta.write_text(json.dumps(original))
        self.artifact.write_bytes(b"damaged")
        with self.assertRaises(WorkspaceError):
            self.store.publish("sample", 0, ["build_zip"], self.run_id)
        self.assertEqual(self.store.listing("sample")["deliveries"], [])
        self.assertFalse(any(p.is_dir() for p in self.policy.root.iterdir()))

    def test_limits_pagination_and_unrelated_directory(self):
        from dataclasses import replace
        with patch.object(self.store, "policy", replace(self.policy, max_releases=21)):
            for _ in range(21):
                self.store.publish("sample", 0, ["source_zip"])
            with self.assertRaises(WorkspaceError):
                self.store.publish("sample", 0, ["source_zip"])
        page = self.store.listing("sample")
        tail = self.store.listing("sample", page["next_before"])
        ids = [r["delivery_id"] for r in page["deliveries"] + tail["deliveries"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(len(ids), 21)
        self.assertIsNone(tail["next_before"])
        foreign = self.policy.root.parent/"unrelated"
        foreign.mkdir(mode=0o700)
        other = foreign/("f"*32)
        other.mkdir()
        self.policy = replace(self.policy, root=foreign)
        with self.assertRaises(ValueError):
            self.start()
        self.assertTrue(other.exists())

    def test_retry_and_pinned_download(self):
        def publish():
            return self.store.publish("sample", 0, ["source_zip"], request_key="repeated-publish-key")
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            records = list(pool.map(lambda _: publish(), range(8)))
        self.assertEqual(len({r["delivery_id"] for r in records}), 1)
        self.store = self.start()
        self.assertEqual(publish(), records[0])
        with self.assertRaises(WorkspaceError):
            self.store.publish("sample", 0, ["build_zip"], self.run_id, request_key="repeated-publish-key")
        token = self.token(records[0])
        fd, _ = self.store.open_download(token)
        with os.fdopen(fd, "rb") as stream:
            self.store.manage("sample", records[0]["delivery_id"], "delete")
            self.assertTrue(stream.read())
        self.assertIsNone(self.read(token))

    def command_fault(self, fault):
        from contextlib import closing
        from gcb.project_runs import ProjectRuns

        state = self.policy.root.parent / "state"
        state.mkdir(mode=0o700)
        settings = SimpleNamespace(issuer_url="fixture", allowed_subject="demo", allowed_client_ids=["client"])

        def capture(*_, exchange, **kwargs):
            with zipfile.ZipFile(exchange / "sources.zip", "w"):
                pass
            with zipfile.ZipFile(exchange / "artifact.zip", "w") as z:
                z.writestr("answer.bin", b"data")
            return dict(state="succeeded", exit_code=0, capture_state="captured", artifact_state="captured")

        job = Mock(development=False)
        job.run.side_effect = capture
        def controller():
            self.runs = ProjectRuns(None, Mock(), settings, state=state, projects=self.projects,
                                    job=job, results=self.results)
            self.store = self.start()
            return closing(self.runs)

        def start(key="build"):
            target = dict(argv=["dummy"], cwd=".", artifact_dir="out", reuse_cache=True, timeout_s=10)
            return self.runs.start("run_command", 0, "", key, project="sample", target=target)

        def publish(proof):
            return self.store.publish("sample", 0, ["build_zip"], run_id, test_run_id=proof)

        with controller() as runs:
            replace = Path.replace
            def fail_save(path, dest):
                if dest == state / "history.json" and job.run.called and fault == "history":
                    raise OSError("final history failed")
                return replace(path, dest)

            with (patch.object(Path, "replace", fail_save),
                  patch.object(job, "clear", side_effect=OSError("slots") if fault == "clear" else None)):
                run_id = start()["run_id"]
                self.assertTrue(runs.finished.wait(6))
            receipt = runs.get_run(run_id, "sample")
            self.assertEqual(start(), receipt)
            self.assertEqual(receipt["exit_code"], 0)
            self.assertTrue(runs.closed)
            with self.assertRaises(WorkspaceError) as rejected:
                start("other")
            self.assertEqual(rejected.exception.code, "run_unavailable")
            disk = json.loads((state / "history.json").read_bytes())[-1]
            if fault == "history":
                self.assertEqual(disk["state"], "starting")
                self.assertEqual(receipt["state"], "error")
                self.assertEqual(receipt["execution_state"], "succeeded")
                self.assertEqual(receipt["error"], "run_history_unavailable")
                self.assertIn("run_id", receipt["next"])
                for proof in (None, run_id):
                    with self.assertRaises(WorkspaceError) as err:
                        publish(proof)
                    self.assertEqual(err.exception.code, "run_history_unavailable")
                self.assertFalse(self.store.listing("sample")["deliveries"])
            else:
                self.assertEqual(disk["state"], "succeeded")
                self.assertEqual(receipt["state"], "succeeded")
                self.assertIn("disabled", receipt["cleanup_warning"])
                for proof in (None, run_id):
                    self.assertIn("delivery_id", publish(proof))
        with controller():
            recovered = start()
            self.assertEqual((recovered["run_id"], recovered["state"]), (run_id, "succeeded"))
            self.assertNotIn("cleanup_warning", recovered)
            for proof in (None, run_id):
                self.assertIn("delivery_id", publish(proof))
            job.run.assert_called_once()

    def test_slot_cleanup_failure_keeps_the_verified_build(self):
        self.command_fault("clear")

    def test_final_history_failure_holds_both_build_proofs_until_recovery(self):
        self.command_fault("history")

    def test_command_test_receipt_requires_unchanged_sources(self):
        run_id = "b" * 32
        receipt = dict(action="run_command", state="succeeded", revision=0,
                       snapshot_sha256=self.projects.export("sample", 0)[1]["snapshot_sha256"])
        for changes in ({"source_changes": 1}, {}, {"source_changes": None}):
            with self.subTest(changes=changes):
                self.runs.receipt = lambda *_: receipt | changes
                with self.assertRaises(WorkspaceError) as raised:
                    self.store.publish("sample", 0, ["source_zip"], test_run_id=run_id)
                self.assertEqual(raised.exception.code, "task_drift")
        self.runs.receipt = lambda *_: receipt | {"source_changes": 0}
        self.assertEqual(self.store.publish("sample", 0, ["source_zip"], test_run_id=run_id)["test_run_id"], run_id)
        self.runs.receipt = lambda *_: receipt | {"action": "test_project"}
        self.assertEqual(self.store.publish("sample", 0, ["source_zip"], test_run_id=run_id)["test_run_id"], run_id)

    def test_sqlite_failure_cleans_only_unregistered_publication(self):
        prior = self.store.publish("sample", 0, ["source_zip"])
        original = self.read(self.token(prior))
        store = self.store

        class FaultyConnection(sqlite3.Connection):
            def execute(self, sql, parameters=()):
                if sql.startswith("INSERT INTO releases"):
                    if phase == "insert":
                        raise sqlite3.OperationalError("insert failed")
                    self.writing_release = True
                return super().execute(sql, parameters)

            def __exit__(self, exc_type, exc, traceback):
                if getattr(self, "writing_release", False) and exc_type is None:
                    if phase == "rollback":
                        self.rollback()
                        raise sqlite3.OperationalError("commit rolled back")
                    super().__exit__(exc_type, exc, traceback)
                    raise sqlite3.OperationalError("error after commit")
                return super().__exit__(exc_type, exc, traceback)

        def connect():
            db = sqlite3.connect(store.root / "releases.sqlite3", factory=FaultyConnection)
            db.row_factory = sqlite3.Row
            return db

        for phase in ("insert", "rollback", "committed"):
            with self.subTest(phase=phase):
                key = "injected-failure-" + phase
                with patch.object(store, "connect", connect), self.assertRaises(sqlite3.OperationalError):
                    store.publish("sample", 0, ["source_zip"], request_key=key)
                registered = {row["delivery_id"] for row in store.listing("sample")["deliveries"]}
                self.assertEqual({p.name for p in store.root.iterdir() if p.is_dir()}, registered)
                self.assertEqual(len(registered), 2 if phase == "committed" else 1)
                self.assertEqual(self.read(self.token(prior)), original)
                if phase == "committed":
                    replay = store.publish("sample", 0, ["source_zip"], request_key=key)
                    self.assertIn(replay["delivery_id"], registered - {prior["delivery_id"]})
                    self.assertEqual(self.read(self.token(replay)), original)

    def test_download_failed_ranges_keep_headers_and_valid_resume(self):
        from gcb.delivery_tools import download

        record = self.store.publish("sample", 0, ["build_file"], self.run_id, self.member)
        path = "/files/" + self.token(record)

        async def app(scope, receive, send):
            await download(self.store, None, scope, receive, send)

        async def exercise():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                for values, expected in ((["bytes=bogus"], 400), (["bytes=+0-3"], 400), (["bytes=8-4"], 400),
                                         (["bytes=256-"], 416), (["bytes=-0"], 416),
                                         (["bytes=0-1,4-8"], 416), (["bytes=0-1", "bytes=4-8"], 416),
                                         (["bytes=" + "1" * 81 + "-"], 416)):
                    with self.subTest(range=values):
                        result = await client.get(path, headers=[("range", value) for value in values])
                        self.assertEqual(result.status_code, expected)
                        self.assertEqual(result.headers["cache-control"], "private, no-store")
                        self.assertEqual(result.headers["x-content-type-options"], "nosniff")
                        if expected == 416:
                            self.assertEqual(result.headers["content-range"], "bytes */256")
                result = await client.get(path, headers={"Range": "bytes=-3"})
                self.assertEqual((result.status_code, result.content), (206, bytes(range(253, 256))))
                result = await client.get(path, headers={"Range": "bytes=0-999", "If-Range": result.headers["etag"]})
                self.assertEqual((result.status_code, result.content), (206, bytes(range(256))))
                result = await client.get(path, headers={"Range": "bytes=0-1,2-3", "If-Range": '"changed"'})
                self.assertEqual((result.status_code, result.content), (200, bytes(range(256))))
                result = await client.get(path, headers={"Range": "unknown=0-1"})
                self.assertEqual((result.status_code, result.content), (200, bytes(range(256))))
                result = await client.head(path, headers={"Range": "bytes=256-"})
                self.assertEqual((result.status_code, result.headers["content-length"], result.content), (200, "256", b""))

        asyncio.run(exercise())
