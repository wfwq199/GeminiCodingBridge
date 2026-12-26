"""Offline profile and MCP contracts. No Linux storage, worker or IdP is opened."""
import asyncio
from contextlib import nullcontext
from dataclasses import replace
import json
import os
from pathlib import Path, PurePosixPath
import runpy
import sys
import tempfile
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import anyio

from deploy import render_nginx
from deploy.public import realm
from gcb import capacity, config, server
from gcb.errors import WorkspaceError
from gcb.projects import Projects
from gcb.config import EXECUTE_SCOPE, SCOPE, WRITE_SCOPE, Settings


class CapacityTests(unittest.TestCase):
    def load(self, **env):
        with patch.object(os, "environ", env):
            values = runpy.run_path(capacity.__file__, run_name="gcb.capacity_fixture")
            return {k: v for k, v in values.items() if k.isupper()}

    def test_legacy_defaults_and_alias(self):
        base = self.load()
        self.assertEqual(base, self.load(GCB_EXTENDED_CAPACITY="0", GCB_PROJECTS="42"))
        self.assertEqual((base["PROJECTS"], base["ENTRIES"], base["RESERVE"]), (16, 512, 1024**3))
        extended = self.load(GCB_EXTENDED_CAPACITY="1")
        self.assertEqual(extended, self.load(GCB_P53="1"))
        self.assertEqual(extended, self.load(GCB_EXTENDED_CAPACITY="1", GCB_P53="1"))
        self.assertEqual((extended["PROJECTS"], extended["ENTRIES"], extended["RESERVE"]), (64, 4096, 5*1024**3))
        self.assertEqual(self.load(GCB_EXTENDED_CAPACITY="1", GCB_CHUNK_BYTES="8192")["CHUNK"], 8192)

    def test_ambiguous_or_invalid_capacity(self):
        for env in (dict(GCB_EXTENDED_CAPACITY="1", GCB_P53="0"), dict(GCB_EXTENDED_CAPACITY="yes"),
                    dict(GCB_P53="1", GCB_PROJECTS="0"), dict(GCB_EXTENDED_CAPACITY="1", GCB_TREE_BYTES="-1")):
            with self.subTest(env=env), self.assertRaises(ValueError):
                self.load(**env)


class FixturePath(PurePosixPath):
    def resolve(self):
        return self


class LinuxConfigTests(unittest.TestCase):
    def test_offline_access_is_optional_and_bound_to_owner(self):
        config = realm.representation(realm.new_identity())
        clients = {item["clientId"]: item for item in config["clients"]}
        login = clients[realm.CLIENT]
        self.assertFalse(login["fullScopeAllowed"])
        self.assertEqual(login["optionalClientScopes"], ["offline_access"])
        self.assertEqual(login["defaultClientScopes"], [realm.SCOPE])
        self.assertEqual(login["redirectUris"], [])
        self.assertEqual(login["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertIn({"name": "offline_access"}, config["roles"]["realm"])
        self.assertEqual([s["name"] for s in config["clientScopes"]].count("offline_access"), 1)
        self.assertEqual(config["scopeMappings"], [{"clientScope": "offline_access", "roles": ["offline_access"]}])
        owners = [u["username"] for u in config["users"] if "offline_access" in u.get("realmRoles", [])]
        self.assertEqual(owners, [realm.OWNER])

    def setUp(self):
        # Exercise Settings on a synthetic POSIX layout, including on Windows.
        self.enterContext(patch.multiple(config, sys=SimpleNamespace(platform="linux"), Path=FixturePath,
                                         PROJECT=FixturePath("/opt/app"),
                                         WORKER_IO=FixturePath(config.WORKER_IO.as_posix()),
                                         EXECUTION_RUN_ROOT=FixturePath(config.EXECUTION_RUN_ROOT.as_posix()),
                                         RESULT_ROOT=FixturePath(config.RESULT_ROOT.as_posix())))
        self.enterContext(patch.object(config.platform, "machine", return_value="x86_64"))
        self.settings = Settings(
            tool_profile="linux_development", edit_enabled=True, allowed_client_ids=("client",),
            resource_url="https://bridge.example/mcp", issuer_url="https://bridge.example/realms/demo",
            introspection_url="http://127.0.0.1:9180/realms/demo/protocol/openid-connect/token/introspect",
            introspection_client_id="resource", allowed_subject="fixture",
            audit_dir=FixturePath("/srv/audit"), edit_task_root=FixturePath("/srv/projects"),
        )

    def test_self_host_example_and_routes(self):
        example = Path(__file__).resolve().parents[1] / "deploy/cloud.example.toml"
        settings = Settings.load(example)
        self.assertEqual(settings.edit_task_root, FixturePath("/var/lib/gcb-p43c-projects"))
        with patch.multiple(capacity, ENABLED=True, CHUNK=1048576):
            proxy = render_nginx.render(settings)
        self.assertIn("server_name bridge.example.org;", proxy)
        self.assertIn("proxy_set_header X-Forwarded-Host bridge.example.org;", proxy)
        self.assertIn("~^/(?:realms/personal/", proxy)
        self.assertIn(")/realms/personal|resources", proxy)
        self.assertIn("/.well-known/oauth-authorization-server/realms/personal;", proxy)
        self.assertNotIn(realm.HOST, proxy)
        self.assertNotIn(realm.NAME, proxy)
        self.assertEqual(settings.delivery.access_mode, "owner_oauth")
        self.assertNotIn("preview_cookie", proxy)
        shared = replace(settings.delivery, access_mode="shared", preview_domain="preview.example.net")
        self.assertIn(r"preview\.example\.net", render_nginx.render(replace(settings, delivery=shared)))
        self.assertIn("client_max_body_size 1048576;", proxy)
        self.assertIn("location ^~ /upload/", proxy)
        self.assertIn("location ^~ /files/", proxy)
        self.assertIn("return 421;", proxy)
        self.assertIn("if ($gcb_route = 0) { return 404; }", proxy)
        with patch.object(capacity, "ENABLED", False):
            self.assertNotIn("/upload/", render_nginx.render(settings))
        bare = render_nginx.render(replace(settings, delivery=None))
        for route in ("/upload/", "/files/", "preview_cookie"):
            self.assertNotIn(route, bare)
        with self.assertRaises(ValueError):
            render_nginx.render(replace(settings, bind_port=8888))
        with self.assertRaises(ValueError):
            render_nginx.render(replace(settings, resource_url="https://different.example/mcp"))

    def test_new_realm_fills_an_isolated_config_once_without_echoing_secrets(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from deploy import new_realm

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        template = Path(__file__).resolve().parents[1] / "deploy/cloud.example.toml"
        before = template.read_bytes()
        private, out = root / "private", root / "cloud.toml"
        host = "isolated.example.test"
        callback = "https://oauth-redirect.googleusercontent.com/r/fixture"
        keys = dict(password="private-key-one", client_secret="private-key-two", introspection="private-key-three",
                    subject="bfb4eea2-658e-40e8-92b6-dfbdd690ddcc", realm_id="54104b30-13aa-40cd-ace4-cd2fc5c4fbc5")
        self.enterContext(patch.object(realm, "new_identity", return_value=keys))
        args = ["new_realm", str(template), str(private), "--output-config", str(out), "--host", host,
                "--enable-development", "--callback", callback]
        console = io.StringIO()
        with patch.object(sys, "argv", args), redirect_stdout(console):
            new_realm.main()
        settings = Settings.load(out)
        self.assertEqual(settings.resource_url, "https://" + host + "/mcp")
        self.assertEqual(settings.allowed_subject, keys["subject"])
        self.assertIn(f"server_name {host};", render_nginx.render(settings))
        data = json.loads((private / "personal-realm.json").read_text())
        self.assertEqual(data["users"][0]["id"], settings.allowed_subject)
        login = next(c for c in data["clients"] if c["clientId"] == settings.allowed_client_ids[0])
        self.assertEqual(login["redirectUris"], [callback])
        self.assertIn("workspace:execute", login["defaultClientScopes"])
        self.assertNotIn("bridge.example.org", out.read_text())
        for key in ("password", "introspection", "client_secret"):
            self.assertNotIn(keys[key], out.read_text() + console.getvalue())
            self.assertEqual((private / key).read_text(), keys[key])
        self.assertEqual(template.read_bytes(), before)
        if os.name == "posix":
            self.assertEqual(private.stat().st_mode & 0o777, 0o700)
            for path in (out, *private.iterdir()):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        original = out.read_bytes()
        args[2] = str(root / "other")
        with patch.object(sys, "argv", args), redirect_stderr(console), self.assertRaises(SystemExit):
            new_realm.main()
        self.assertEqual(original, out.read_bytes())
        self.assertFalse((root / "other").exists())
        args[4] = str(root / "new.toml")
        for value in (callback + "?state=hidden", callback + "*", "https://different.test/r/fixture"):
            args[-1] = value
            with patch.object(sys, "argv", args), redirect_stderr(console), self.assertRaises(SystemExit):
                new_realm.main()
            self.assertFalse((root / "other").exists())
            self.assertFalse((root / "new.toml").exists())
        self.assertNotIn("state=hidden", console.getvalue())
        # The original command with a prepared config still works and grants read only.
        with patch.object(sys, "argv", args[:3]), redirect_stdout(console):
            new_realm.main()
        read_only = json.loads((root / "other/personal-realm.json").read_text())
        client = next(c for c in read_only["clients"] if c["clientId"] == realm.CLIENT)
        self.assertEqual(client["redirectUris"], [])
        self.assertEqual(client["defaultClientScopes"], [realm.SCOPE])

    def test_config_reports_active_capacity_and_ignored_single_task_fields(self):
        import io
        from contextlib import redirect_stdout
        from gcb import __main__ as cli
        from gcb.project_tree import LIMITS

        example = Path(__file__).resolve().parents[1] / "deploy/cloud.example.toml"
        content = example.read_text(encoding="utf-8") + "\n[task_limits]\nmax_files=3\nmax_revisions=7\n"
        with self.assertLogs("gcb.config", level="WARNING") as messages:
            settings = Settings.from_toml(example, content)
        self.assertIn("max_files, max_revisions", messages.output[0])
        self.assertNotIn(settings.allowed_subject, messages.output[0])
        self.assertEqual(settings.task_limits.max_files, 3)
        for enabled, delivery in ((False, settings.delivery), (True, None), (True, settings.delivery)):
            text = io.StringIO()
            with (patch.object(cli.Settings, "load", return_value=replace(settings, delivery=delivery)),
                  patch.object(capacity, "ENABLED", enabled), patch.object(sys, "argv", ["gcb", "--check-config"]),
                  patch.object(cli, "create_app", side_effect=AssertionError("started service")), redirect_stdout(text)):
                cli.main()
            self.assertIn(f"entries={LIMITS.max_files}", text.getvalue())
            self.assertIn(f"revisions={LIMITS.max_revisions}", text.getvalue())
            self.assertIn("uploads=on" if delivery and enabled else "uploads=off", text.getvalue())
            self.assertNotIn(settings.allowed_subject, text.getvalue())

    def test_storage_recheck_detects_a_retargeted_path_without_revalidating_options(self):
        with patch.object(FixturePath, "resolve", return_value=FixturePath("/other/location")):
            with self.assertRaises(config.LinuxMinimalConfigError):
                self.settings.validate_linux_storage()

    def test_project_profiles_can_omit_the_single_task_publication(self):
        for profile in config.LINUX_PROJECTS:
            current = replace(self.settings, tool_profile=profile)
            self.assertIn(current.project_run_dir, current.linux_storage)
            old = replace(current, workspace_root=FixturePath("/srv/source"),
                          publication_manifest=FixturePath("/srv/publication.toml"))
            with self.assertRaises(ValueError):
                replace(old, publication_manifest=old.edit_task_root / "manifest.toml")
        with self.assertRaises(ValueError):
            replace(old, tool_profile="linux_execution", audit_dir=config.EXECUTION_RUN_ROOT)
        for profile in ("linux_execution", "linux_coding"):
            with self.assertRaises(ValueError):
                replace(self.settings, tool_profile=profile)

    def test_run_storage_and_authority_are_isolated(self):
        for change in (dict(edit_task_root=None), dict(edit_task_root=self.settings.project_run_dir),
                       dict(audit_dir=config.RESULT_ROOT), dict(audit_dir=config.WORKER_IO),
                       dict(allowed_client_ids=("one", "two")),
                       dict(edit_enabled=False), dict(git_enabled=True),
                       dict(delivery=config.DeliveryPolicy(self.settings.project_run_dir / "delivery"))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(self.settings, **change)


class ProjectToolTests(unittest.IsolatedAsyncioTestCase):
    def make_server(self, profile="linux_development", *, delivery=False, preview=False, uploads=False,
                    access="shared", projects=None):
        settings = SimpleNamespace(tool_profile=profile, edit_enabled=True, test_enabled=False,
                                   task_limits=config.TaskLimits(), edit_task_root="/srv/projects",
                                   allowed_hosts=["bridge.example"], allowed_origins=(),
                                   resource_url="https://bridge.example/mcp", issuer_url="https://auth.example")
        self.audit = Mock(coding=True)
        self.projects = projects if projects is not None else Mock()
        self.runs = Mock(results=Mock() if profile == "linux_development" else None)
        policy = SimpleNamespace(access_mode=access, preview_domain="preview.test" if preview else None)
        store = Mock(policy=policy, uploads=Mock() if uploads is True else uploads or None) if delivery else None
        self.deliveries = store
        with patch.object(server.AuditedMCP, "streamable_http_app", autospec=True) as capture:
            server.build_mcp_app(settings, Mock(), self.audit, self.projects, None, None, self.runs, store)
            self.mcp = capture.call_args.args[0]
        self.token = SimpleNamespace(scopes=[SCOPE, WRITE_SCOPE, EXECUTE_SCOPE])
        self.enterContext(patch.object(server, "get_access_token", return_value=self.token))

    @unittest.skipUnless(sys.platform == "linux" and os.access("/var/lib", os.W_OK), "private ext4 fixture")
    async def test_read_only_named_project_never_changes_shared_selection(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/var/lib")))
        self.enterContext(patch.dict(os.environ, GCB_CAPACITY_ROOT=str(root)))
        projects = Projects(root, lambda *_: None)
        for name in ("alpha", "beta"):
            projects.create(name)
            projects.edit(name, 0, [dict(op="write", path="main.py", content=name)])
        self.make_server(projects=projects, delivery=True, uploads=True)
        self.deliveries.uploads.projects = projects
        self.token.scopes = [SCOPE]
        for name, params in (
            ("get_workspace_info", {}), ("list_files", {}), ("read_file", dict(path="main.py")),
            ("search_code", dict(query="alpha")), ("project_history", {}), ("get_changes", dict(revision=1)),
            ("list_attachments", {}), ("export_project", dict(revision=1)),
        ):
            with self.subTest(tool=name):
                reply = await self.mcp.call_tool(name, dict(project="alpha", **params))
                self.assertFalse(reply.isError, reply.structuredContent)
                result = reply.structuredContent
                self.assertEqual(result["project"], "alpha")
                if name == "read_file":
                    self.assertEqual(result["content"], "alpha")
                if name == "search_code":
                    self.assertEqual(result["matches"][0]["snippet"], "alpha")
                self.assertEqual(projects.selected(), "beta")
        for name, params, code in (
            ("get_workspace_info", dict(project="missing"), "project_missing"),
            ("read_file", dict(project="alpha", path="../beta/main.py"), "path_denied"),
            ("select_project", dict(project="alpha"), "write_scope_required"),
            ("run_command", {}, "execute_scope_required"),
            ("edit_tree", {}, "write_scope_required"),
        ):
            reply = await self.mcp.call_tool(name, params)
            self.assertEqual(reply.structuredContent["code"], code)
        self.assertEqual(projects.selected(), "beta")
        self.assertEqual(projects.revision("alpha"), 1)
        self.assertEqual(projects.revision("beta"), 1)

    @unittest.skipUnless(sys.platform == "linux" and os.access("/var/lib", os.W_OK), "private ext4 fixture")
    async def test_ready_upload_to_worker_path_is_one_authorized_call_after_switch(self):
        import hashlib
        import httpx
        from gcb.upload_http import serve
        from gcb.uploads import Uploads

        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/var/lib")))
        self.enterContext(patch.dict(os.environ, GCB_CAPACITY_ROOT=str(root)))
        projects = Projects(root, lambda *_: None)
        store = Uploads(SimpleNamespace(projects=projects, origin="https://bridge.example",
                                        runs=SimpleNamespace(owner="owner"), secret=b"fixture"))
        self.make_server(projects=projects, delivery=True, uploads=store)
        created = await self.mcp.call_tool("create_project", dict(project="alpha"))
        task = await self.mcp.call_tool("create_upload", dict(project="alpha",
                                                             expected_revision=created.structuredContent["revision"]))
        url = task.structuredContent["url"]
        body = b"hello"
        sha = hashlib.sha256(body).hexdigest()

        async def app(scope, receive, send):
            await serve(store, scope, receive, send)

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
            manifest = [dict(name="data.bin", size=len(body), sha=sha)]
            self.assertEqual((await client.post(url + "manifest", json=manifest)).status_code, 200)
            sent = await client.put(url + "chunk/0/0", content=body, headers={"X-Chunk-SHA256": sha})
            self.assertEqual(sent.status_code, 200)

        projects.edit("alpha", 0, [dict(op="write", path="src/main.py", content="pass")])
        projects.create("beta")
        args = dict(upload_id=task.structuredContent["upload_id"], paths={"data.bin": "inputs/data.bin"})
        self.token.scopes = [SCOPE]
        fresh = dict(project="alpha", expected_revision=1)
        forbidden = await self.mcp.call_tool("create_upload", fresh)
        self.assertEqual(forbidden.structuredContent["code"], "write_scope_required")
        denied = await self.mcp.call_tool("import_upload", args)
        self.assertEqual(denied.structuredContent["code"], "write_scope_required")
        self.assertEqual(projects.revision("alpha"), 1)
        self.token.scopes.append(WRITE_SCOPE)
        stale = await self.mcp.call_tool("create_upload", dict(project="alpha", expected_revision=0))
        self.assertEqual(stale.structuredContent["code"], "edit_conflict")
        with store.db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM tasks").fetchone()[0], 1)
        created = await self.mcp.call_tool("create_upload", fresh)
        self.assertFalse(created.isError)
        self.assertEqual(created.structuredContent["project"], "alpha")
        self.assertEqual(projects.selected(), "beta")
        with patch.object(store, "status", wraps=store.status) as status:
            response = await self.mcp.call_tool("import_upload", args)
            status.assert_not_called()
        receipt = response.structuredContent
        self.assertFalse(response.isError, receipt)
        self.assertEqual(json.loads(response.content[0].text), receipt)
        self.assertEqual((receipt["project"], receipt["base_revision"], receipt["revision"]), ("alpha", 1, 2))
        self.assertEqual(receipt["files"], [dict(path="inputs/data.bin",
                                                worker_path="/attachments/inputs/data.bin", relative=False)])
        conflict = await self.mcp.call_tool("import_upload", dict(args, paths={}))
        self.assertTrue(conflict.isError)
        self.assertEqual(conflict.structuredContent["code"], "upload_conflict")
        self.assertEqual(conflict.structuredContent["revision"], 2)
        self.assertEqual(conflict.structuredContent["paths"], ["inputs/data.bin"])
        for field in ("project", "base_revision", "files", "attachments", "managed_files", "omitted"):
            self.assertEqual(conflict.structuredContent[field], receipt[field])
        self.assertIn("inputs/data.bin", conflict.content[0].text)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
            web = await client.get(url + "status")
            self.assertEqual(web.status_code, 200)
            self.assertNotIn("inputs/data.bin", web.text)
            self.assertNotIn("receipt", web.json())
        self.assertEqual((projects.selected(), projects.revision("beta")), ("beta", 0))

    async def test_project_search_pages_the_verified_snapshot_and_supports_one_file(self):
        projects = Projects.__new__(Projects)
        self.make_server(projects=projects)
        tree = {f"file{i:03}.txt": b"absent" for i in range(200)}
        tree.update({"src": None, "src/main.py": b"here\nhit\nhit again\nhit last", "empty": None})
        store = Mock()
        store.opened.return_value = ({"revision": 4}, tree)
        projects.store = Mock(return_value=nullcontext(store))
        args = dict(project="demo", query="hit", limit=2)
        page = (await self.mcp.call_tool("search_code", args)).structuredContent
        self.assertEqual([(m["path"], m["line"]) for m in page["matches"]], [("src/main.py", 2), ("src/main.py", 3)])
        self.assertTrue(page["truncated"])
        result = await self.mcp.call_tool("search_code", args | dict(cursor=page["next_cursor"]))
        self.assertFalse(result.structuredContent["truncated"])
        self.assertEqual([m["line"] for m in result.structuredContent["matches"]], [4])
        store.opened.assert_called_with(4)
        for path, count in (("empty", 0), ("src/main.py", 3), ("src", 3)):
            response = await self.mcp.call_tool("search_code", dict(project="demo", query="hit", path=path))
            self.assertEqual(len(response.structuredContent["matches"]), count)
        with patch("gcb.projects.MAX_SCAN_SECONDS", 0):
            page = (await self.mcp.call_tool("search_code", args)).structuredContent
        self.assertEqual(page["matches"], [])
        self.assertTrue(page["truncated"])
        self.assertTrue((await self.mcp.call_tool("search_code", args | dict(cursor=page["next_cursor"])))
                        .structuredContent["matches"])
        self.assertTrue((await self.mcp.call_tool("search_code", args | dict(cursor="bad"))).isError)
        store.view.assert_not_called()
        store.opened.side_effect = WorkspaceError("task_drift")
        error = await self.mcp.call_tool("search_code", args)
        self.assertEqual(error.structuredContent["code"], "task_drift")

    async def test_long_line_can_be_reassembled_without_losing_unicode_or_newlines(self):
        projects = Projects.__new__(Projects)
        self.make_server(projects=projects)
        body = "x" * 16383 + "字🌙abc" * 5400 + "ENDING\r\nlast"
        store = Mock()
        store.opened.return_value = ({"revision": 3}, {"words.txt": body.encode()})
        projects.store = Mock(return_value=nullcontext(store))
        args = dict(project="demo", path="words.txt", max_lines=1)
        chunks = []
        for _ in range(10):
            response = await self.mcp.call_tool("read_file", args)
            page = response.structuredContent
            self.assertFalse(response.isError, page)
            chunks.append(page["content"])
            self.assertLessEqual(len(chunks[-1].encode()), 16384)
            if not page["truncated"]:
                break
            args.update(start_line=page["start_line"] if "next_char" in page else page["next_line"],
                        start_char=page.get("next_char", 0), expected_revision=page["revision"])
        self.assertEqual("".join(chunks), body)
        self.assertEqual(chunks[0], "x" * 16383)
        store.opened.assert_called_with(3)
        self.assertTrue((await self.mcp.call_tool("read_file", args | dict(start_char=200))).isError)

    @unittest.skipUnless(sys.platform == "linux" and os.access("/var/lib", os.W_OK), "private ext4 fixture")
    async def test_change_paging_keeps_endpoint_and_stale_edits_report_both_revisions(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/var/lib")))
        self.enterContext(patch.dict(os.environ, GCB_CAPACITY_ROOT=str(root)))
        projects = Projects(root, lambda *_: None)
        projects.create("demo")
        projects.edit("demo", 0, [dict(op="write", path=f"f{i:02}.py", content="line\nline") for i in range(25)])
        self.make_server(projects=projects)
        query = dict(project="demo", path="f00.py", query="line", limit=1)
        search = (await self.mcp.call_tool("search_code", query)).structuredContent
        first = (await self.mcp.call_tool("get_changes", dict(project="demo"))).structuredContent
        self.assertEqual((first["revision"], first["next_cursor"]), (1, 24))
        ops = [dict(op="write", path="added.py", content="new")]
        projects.edit("demo", 1, ops)
        args = dict(project="demo", cursor=first["next_cursor"])
        self.assertTrue((await self.mcp.call_tool("get_changes", args)).isError)
        page = (await self.mcp.call_tool("get_changes", args | dict(revision=first["revision"]))).structuredContent
        self.assertEqual(page["changes"], [{"path": "f24.py", "change": "added"}])
        for name, params in (
            ("edit_tree", dict(project="demo", operations=ops, expected_revision=1)),
            ("read_file", dict(project="demo", path="f00.py", expected_revision=1)),
            ("search_code", query | dict(cursor=search["next_cursor"])),
        ):
            result = await self.mcp.call_tool(name, params)
            self.assertTrue(result.isError)
            self.assertEqual(result.structuredContent["code"], "edit_conflict")
            self.assertEqual(result.structuredContent["expected_revision"], 1)
            self.assertEqual(result.structuredContent["current_revision"], 2)
            self.assertIn("Expected 1, current 2", result.content[0].text)
        self.assertEqual(projects.revision("demo"), 2)
        with patch("gcb.workspace.Workspace.published_raw", side_effect=WorkspaceError("unpublished_content")):
            result = await self.mcp.call_tool("search_code", query)
            self.assertEqual(result.structuredContent["code"], "task_drift")

    async def test_profile_tools_and_ping_compatibility(self):
        for profile, delivery, preview, uploads, count in (
            ("linux_projects", False, False, False, 17),
            ("linux_development", False, False, False, 20),
            ("linux_development", True, False, False, 25),
            ("linux_development", True, True, False, 26),
            ("linux_development", True, False, True, 30),
            ("linux_development", True, True, True, 31),
        ):
            phase = "P4.3b" if profile == "linux_projects" else "P4.3c"
            self.make_server(profile, delivery=delivery, preview=preview, uploads=uploads)
            names = {tool.name for tool in await self.mcp.list_tools()}
            self.assertEqual(len(names), count)
            self.assertEqual(names, set(self.mcp.tool_scopes))
            self.assertEqual("run_command" in names, profile == "linux_development")
            self.assertEqual("publish_artifact" in names, delivery)
            self.assertEqual("enable_static_preview" in names, preview)
            self.assertEqual("create_upload" in names, uploads)
            reply = await self.mcp.call_tool("ping", {})
            self.assertEqual(reply.structuredContent["phase"], phase)
            self.assertEqual(reply.structuredContent["profile"], profile)
            self.assertEqual(json.loads(reply.content[0].text), reply.structuredContent)

    async def test_publication_help_matches_access_and_preview_configuration(self):
        for access, preview in (("shared", True), ("shared", False), ("owner_oauth", False)):
            self.make_server(delivery=True, preview=preview, access=access)
            tools = {entry.name: entry for entry in await self.mcp.list_tools()}
            publish = tools["publish_artifact"]
            self.assertEqual("preview_entry" in publish.description, preview)
            self.assertEqual("preview.url" in publish.description, preview)
            self.assertEqual("Anyone" in publish.description, access == "shared")
            self.assertEqual("OAuth bearer" in publish.description, access == "owner_oauth")
            self.assertEqual("OAuth bearer" in self.mcp.instructions, access == "owner_oauth")
            self.assertIn("preview_entry", publish.inputSchema["properties"])

    async def test_edit_feedback_has_stable_codes_without_echoing_values(self):
        from gcb.project_tree import apply_edits

        self.make_server()
        self.projects.edit.side_effect = lambda project, expected, ops: apply_edits({"a.py": b"aaa"}, ops)
        for operation, code, hint in (
            (dict(op="write"), "invalid_arguments", "content"),
            (dict(op="move"), "invalid_arguments", "to for move"),
            (dict(op="replace", old="fictional-secret-value", content=""), "edit_conflict", "present"),
            (dict(op="replace", old="aa", content=""), "edit_conflict", "overlaps"),
        ):
            args = dict(project="demo", expected_revision=0, operations=[operation | dict(path="a.py")])
            result = await self.mcp.call_tool("edit_tree", args)
            self.assertTrue(result.isError)
            self.assertEqual(result.structuredContent["code"], code)
            self.assertIn(hint, result.structuredContent["message"])
            self.assertEqual(result.content[0].text, result.structuredContent["message"])
            self.assertNotIn("fictional-secret-value", result.content[0].text)
            self.assertEqual(self.audit.record.call_args.args[:2], ("edit_tree", code))

    async def test_scope_before_schema_and_nested_edit_validation(self):
        self.make_server()
        operation = dict(op="mkdir", path="src")
        args = dict(project="demo", expected_revision=0, operations=[operation])
        self.token.scopes = [SCOPE]
        for name, expected in (("edit_tree", "write_scope_required"), ("run_command", "execute_scope_required"),
                               ("untrusted-name", "unknown_tool")):
            result = await self.mcp.call_tool(name, {})
            self.assertEqual(result.structuredContent["code"], expected)
        self.assertEqual(self.audit.record.call_args.args[:2], ("unknown", "unknown_tool"))
        self.token.scopes.append(WRITE_SCOPE)
        for change in (dict(extra=True), dict(expected_revision=False), dict(expected_revision="0"),
                       dict(operations=[operation | {"extra": 1}]), dict(operations=json.dumps([operation]))):
            result = await self.mcp.call_tool("edit_tree", args | change)
            self.assertEqual(result.structuredContent["code"], "invalid_arguments")
            self.assertEqual(self.audit.record.call_args.args[:2], ("edit_tree", "invalid_arguments"))
        self.projects.edit.assert_not_called()
        self.projects.edit.return_value = dict(project="demo", revision=1)
        self.assertFalse((await self.mcp.call_tool("edit_tree", args)).isError)
        self.projects.edit.assert_called_once_with("demo", 0, [operation])

    async def test_get_run_optional_wait_and_terminal_receipt(self):
        self.make_server()
        args = dict(project="demo", run_id="a"*32)
        running = args | dict(state="running")
        done = args | dict(state="succeeded", stdout="ok")
        self.runs.get_run.return_value = running
        old = await self.mcp.call_tool("get_run", args)
        self.assertEqual(old.structuredContent, running)
        self.runs.completion.assert_not_called()
        self.runs.get_run.reset_mock()
        self.runs.get_run.side_effect = [running, done]
        event = Event()
        event.set()
        self.runs.completion.return_value = event
        reply = await self.mcp.call_tool("get_run", args | dict(wait_ms=1500))
        self.assertEqual(reply.structuredContent, done | dict(wait_state="completed"))
        self.assertEqual(self.runs.get_run.call_args_list, [call(args["run_id"], "demo")]*2)
        self.runs.get_run.side_effect = None
        self.runs.get_run.return_value = done
        self.runs.completion.reset_mock()
        archived = await self.mcp.call_tool("get_run", args | dict(wait_ms=100))
        self.assertEqual(archived.structuredContent, reply.structuredContent)
        self.runs.completion.assert_not_called()

    async def test_short_command_returns_one_bound_receipt(self):
        self.make_server()
        request = dict(project="demo", expected_revision=2, argv=["python3", "main.py"],
                       idempotency_key="example-00000001", wait_ms=1500)
        ticket = dict(project="demo", revision=2, run_id="d"*32, state="starting")
        self.runs.start.return_value = ticket
        self.runs.completion.return_value = Event()
        self.runs.completion.return_value.set()
        self.runs.get_run.return_value = ticket | dict(state="succeeded", stdout="ok")
        result = await self.mcp.call_tool("run_command", request)
        self.assertEqual(result.structuredContent["stdout"], "ok")
        self.assertEqual(result.structuredContent["wait_state"], "completed")
        self.runs.start.assert_called_once()
        self.runs.get_run.assert_called_once_with(ticket["run_id"], "demo")

    async def test_failed_binding_and_bad_wait_do_not_poll(self):
        self.make_server()
        args = dict(project="other", run_id="a"*32)
        for wait in (-1, 1501, "50", True):
            result = await self.mcp.call_tool("get_run", args | dict(wait_ms=wait))
            self.assertEqual(result.structuredContent["code"], "invalid_arguments")
        self.runs.get_run.assert_not_called()
        self.runs.get_run.side_effect = WorkspaceError("run_missing")
        result = await self.mcp.call_tool("get_run", args | dict(wait_ms=100))
        self.assertEqual(result.structuredContent["code"], "run_missing")
        self.runs.completion.assert_not_called()

    async def assert_wait_slots_free(self):
        slots = self.mcp.wait_slots
        acquired = 0
        try:
            for _ in range(2):
                self.assertTrue(await asyncio.to_thread(slots.acquire, True, 0.5))
                acquired += 1
            self.assertFalse(slots.acquire(blocking=False))
        finally:
            for _ in range(acquired):
                slots.release()
        self.assertEqual(self.mcp.call_slots.borrowed_tokens, 0)

    async def test_cancelled_wait_never_reads_again(self):
        for kind in ("asyncio", "anyio"):
            self.make_server()
            args = dict(project="demo", run_id="a"*32)
            self.runs.get_run.return_value = args | dict(state="running")
            entered, release = Event(), Event()

            def wait(timeout):
                entered.set()
                return release.wait(timeout)

            self.runs.completion.return_value.wait.side_effect = wait
            scope = anyio.CancelScope()

            async def request():
                with scope:
                    await self.mcp.call_tool("get_run", args | dict(wait_ms=1500))

            task = asyncio.create_task(request())
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 1))
                if kind == "asyncio":
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await asyncio.wait_for(task, 0.5)
                else:
                    scope.cancel()
                    await asyncio.wait_for(task, 0.5)
                    self.assertTrue(scope.cancelled_caught)
                # Leave the run unfinished until both the request and its waiter have exited.
                await self.assert_wait_slots_free()
                self.runs.get_run.assert_called_once_with(args["run_id"], "demo")
                self.assertEqual(self.audit.record.call_args.args[:2], ("get_run", "request_cancelled"))
            finally:
                release.set()

    async def test_upload_waits_release_call_slots_and_share_bounded_wait_capacity(self):
        self.make_server(delivery=True, uploads=True)
        ready = Event()
        status = self.deliveries.uploads.status
        task = "b" * 32

        def state(upload_id, cursor, *, ready_only=False):
            self.assertEqual((upload_id, cursor), (task, 32))
            if ready_only and not ready.is_set():
                return None
            return dict(upload_id=task, state="ready" if ready.is_set() else "receiving")

        status.side_effect = state
        args = dict(upload_id=task, cursor=32)
        first = await self.mcp.call_tool("get_upload_status", args)
        self.assertNotIn("wait_state", first.structuredContent)
        status.assert_called_once_with(task, 32)
        waiting = [asyncio.create_task(self.mcp.call_tool("get_upload_status", args | dict(wait_ms=1500)))
                   for _ in range(4)]
        try:
            with anyio.fail_after(1):
                while sum(t.done() for t in waiting) < 2:
                    await asyncio.sleep(0.005)
            self.assertEqual(self.mcp.call_slots.borrowed_tokens, 0)
            ping = await self.mcp.call_tool("ping", {})
            self.assertEqual(ping.structuredContent["status"], "ok")
        finally:
            ready.set()
            replies = await asyncio.gather(*waiting)
        self.assertCountEqual([r.structuredContent["wait_state"] for r in replies],
                              ["wait_capacity"] * 2 + ["completed"] * 2)
        await self.assert_wait_slots_free()
        status.reset_mock()
        done = await self.mcp.call_tool("get_upload_status", args | dict(wait_ms=1500))
        self.assertEqual(done.structuredContent["state"], "ready")
        status.assert_called_once_with(task, 32)
        ready.clear()
        elapsed = await self.mcp.call_tool("get_upload_status", args | dict(wait_ms=40))
        self.assertEqual(elapsed.structuredContent["wait_state"], "wait_budget_elapsed")
        await self.assert_wait_slots_free()

    async def test_wait_budget_and_saturation_do_not_restart(self):
        self.make_server()
        args = dict(project="demo", run_id="b"*32)
        event = Event()
        self.runs.get_run.side_effect = lambda *a: args | dict(state="succeeded" if event.is_set() else "starting")
        self.runs.completion.return_value = event
        elapsed = await self.mcp.call_tool("get_run", args | dict(wait_ms=10))
        self.assertEqual(elapsed.structuredContent["wait_state"], "wait_budget_elapsed")
        await self.assert_wait_slots_free()
        self.runs.completion.reset_mock()
        waiting = [asyncio.create_task(self.mcp.call_tool("get_run", args | dict(wait_ms=1500))) for _ in range(2)]
        try:
            with anyio.fail_after(1):
                while self.runs.completion.call_count < 2:
                    await asyncio.sleep(0.005)
            self.assertEqual(self.mcp.call_slots.borrowed_tokens, 0)
            saturated = await self.mcp.call_tool("get_run", args | dict(wait_ms=1500))
            self.assertEqual(saturated.structuredContent["wait_state"], "wait_capacity")
            self.runs.start.assert_not_called()
        finally:
            event.set()
            replies = await asyncio.gather(*waiting)
        for result in replies:
            self.assertEqual(result.structuredContent["wait_state"], "completed")
        await self.assert_wait_slots_free()

    async def test_slow_final_reads_stay_bounded_after_timeout(self):
        self.make_server()
        active = dict(project="demo", run_id="c"*32, state="running")
        event, release = Event(), Event()
        event.set()
        self.runs.completion.return_value = event

        def slow(*args):
            release.wait(2)
            return active | dict(state="succeeded")

        self.runs.get_run.side_effect = slow
        try:
            replies = await asyncio.gather(*(self.mcp._wait_for_run(active, 120) for _ in range(2)))
            self.assertEqual(replies, [active | dict(wait_state="wait_budget_elapsed")]*2)
            self.assertEqual((await self.mcp._wait_for_run(active, 200))["wait_state"], "wait_capacity")
            self.assertEqual(self.runs.get_run.call_count, 2)
        finally:
            release.set()
        await self.assert_wait_slots_free()

    async def test_initial_read_is_outside_optional_wait_budget(self):
        self.make_server()
        args = dict(project="demo", run_id="c"*32)
        event, started, release = Event(), Event(), Event()
        self.runs.completion.return_value = event

        def first_read(*a):
            started.set()
            release.wait(2)
            event.set()
            return args | dict(state="running")

        self.runs.get_run.side_effect = first_read
        task = asyncio.create_task(self.mcp.call_tool("get_run", args | dict(wait_ms=80)))
        try:
            self.assertTrue(await asyncio.to_thread(started.wait, 1))
            await asyncio.sleep(0.1)
            self.assertFalse(task.done())
            self.runs.get_run.side_effect = None
            self.runs.get_run.return_value = args | dict(state="succeeded")
        finally:
            release.set()
        reply = await task
        self.assertEqual(reply.structuredContent["wait_state"], "completed")
        self.assertEqual(self.runs.get_run.call_count, 2)

    async def test_cancellation_cannot_drop_a_queued_audit(self):
        for kind in ("asyncio", "anyio"):
            self.make_server()
            self.projects.listing.return_value = {"projects": [], "selected": None}
            entered, release = Event(), Event()

            def record(*args, **kwargs):
                entered.set()
                if not release.wait(2):
                    raise AssertionError("blocked audit did not resume")

            self.audit.record.side_effect = record
            scope = anyio.CancelScope()

            async def queued():
                with scope:
                    await self.mcp.call_tool("list_projects", {})

            first = asyncio.create_task(self.mcp.call_tool("ping", {}))
            self.assertTrue(await asyncio.to_thread(entered.wait, 1))
            second = asyncio.create_task(queued())
            try:
                with anyio.fail_after(1):
                    while not self.mcp.audit_slot.statistics().tasks_waiting:
                        await asyncio.sleep(0.005)
                (second if kind == "asyncio" else scope).cancel()
                await asyncio.sleep(0)
                self.assertFalse(second.done())
            finally:
                release.set()
                results = await asyncio.gather(first, second, return_exceptions=True)
            self.assertFalse(results[0].isError)
            if kind == "asyncio":
                self.assertIsInstance(results[1], asyncio.CancelledError)
            else:
                self.assertTrue(scope.cancelled_caught)
            self.assertEqual([call.args[:2] for call in self.audit.record.call_args_list],
                             [("ping", "ok"), ("list_projects", "ok")])
            self.assertEqual(self.mcp.audit_slot.borrowed_tokens, 0)

    async def test_failed_audit_prevents_persistent_mutations_and_retry_is_audited(self):
        self.make_server(delivery=True, uploads=True, preview=True)
        deliveries = self.deliveries
        project = dict(project="demo")
        release = dict(**project, delivery_id="a" * 32)
        calls = [
            ("select_project", project, self.projects.select),
            ("create_project", project, self.projects.create),
            ("create_upload", project, deliveries.uploads.create),
            ("import_upload", dict(upload_id="b" * 32), deliveries.uploads.apply),
            ("publish_artifact", dict(**project, revision=1, objects=["source_zip"]), deliveries.publish),
            ("enable_static_preview", release, deliveries.enable_preview),
            ("revoke_delivery", release, deliveries.manage),
            ("manage_delivery_retention", dict(**release, action="delete"), deliveries.manage),
        ]
        self.audit.record.side_effect = OSError("failed audit")
        with self.assertRaises(WorkspaceError):
            await self.mcp.call_tool("ping", {})
        for name, args, handler in calls:
            with self.subTest(tool=name):
                self.audit.record.reset_mock()
                with self.assertRaises(WorkspaceError) as err:
                    await self.mcp.call_tool(name, args)
                self.assertEqual(err.exception.code, "audit_unavailable")
                self.assertEqual(self.audit.record.call_args_list[0].args[:2], (name, "mutation_intent"))
                handler.assert_not_called()

        self.audit.record.side_effect = None
        for name, args, handler in calls:
            with self.subTest(tool=name):
                self.audit.record.reset_mock()
                handler.reset_mock()
                handler.return_value = dict(done=True)
                self.assertEqual((await self.mcp.call_tool(name, args)).structuredContent, dict(done=True))
                handler.assert_called_once()
                self.assertEqual([call.args[:2] for call in self.audit.record.call_args_list],
                                 [(name, "mutation_intent"), (name, "ok")])

    async def test_intent_is_after_scope_and_schema_and_before_first_side_effect(self):
        self.make_server(delivery=True)
        args = dict(project="demo", delivery_id="a" * 32)
        self.token.scopes = [SCOPE]
        await self.mcp.call_tool("revoke_delivery", args)
        self.token.scopes.append(WRITE_SCOPE)
        await self.mcp.call_tool("revoke_delivery", args | dict(extra=True))
        self.assertEqual([call.args[1] for call in self.audit.record.call_args_list],
                         ["write_scope_required", "invalid_arguments"])
        self.audit.record.side_effect = [OSError("intent only"), None]
        result = await self.mcp.call_tool("revoke_delivery", args)
        self.assertEqual(result.structuredContent["code"], "audit_unavailable")
        self.deliveries.manage.assert_not_called()
        self.assertEqual(self.audit.record.call_args.args[:2], ("revoke_delivery", "audit_unavailable"))

    async def test_final_audit_failure_does_not_allow_a_second_mutation(self):
        self.make_server(delivery=True)
        args = dict(project="demo", delivery_id="a" * 32)
        self.deliveries.manage.return_value = dict(revoked=True)
        self.audit.record.side_effect = [None, OSError("result"), OSError("latched"), OSError("latched")]
        for _ in range(2):
            with self.assertRaises(WorkspaceError) as err:
                await self.mcp.call_tool("revoke_delivery", args)
            self.assertEqual(err.exception.code, "audit_unavailable")
        self.deliveries.manage.assert_called_once_with("demo", "a" * 32, "revoke")
        self.assertEqual([call.args[1] for call in self.audit.record.call_args_list],
                         ["mutation_intent", "ok", "mutation_intent", "audit_unavailable"])

    async def test_audit_does_not_block_loop_or_release_an_unaudited_result(self):
        self.make_server()
        entered, release = Event(), Event()

        def audit(*args, **kwargs):
            entered.set()
            if not release.wait(2):
                raise AssertionError("event loop blocked by audit")
            raise OSError("simulated unavailable audit")

        self.audit.record.side_effect = audit
        task = asyncio.create_task(self.mcp.call_tool("ping", {}))
        try:
            self.assertTrue(await asyncio.to_thread(entered.wait, 1))
            self.assertFalse(task.done())
        finally:
            release.set()
        with self.assertRaises(WorkspaceError) as err:
            await task
        self.assertEqual(err.exception.code, "audit_unavailable")
        self.audit.record.assert_called_once()


class SelectionTests(unittest.TestCase):
    def test_missing_journal_cannot_reinitialize_a_project_on_selection(self):
        catalog = Projects.__new__(Projects)
        catalog.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        catalog.locked = lambda: nullcontext(7)
        (catalog.root / "demo").mkdir()
        with self.assertRaises(WorkspaceError) as error:
            catalog.select("demo")
        self.assertEqual(error.exception.code, "task_drift")
        self.assertFalse((catalog.root / "demo/history").exists())
        self.assertIsNone(catalog.selected())

    def test_named_read_does_not_need_selection_but_edits_still_do(self):
        # Exercise the catalog decisions independently of Linux flock and ext4.
        catalog = Projects.__new__(Projects)
        catalog.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        catalog.locked = Mock(side_effect=lambda: nullcontext(7))
        catalog._open_store = Mock(return_value=Mock(revisions=[{"revision": 2, "operation": "edit_tree"}]))
        self.assertEqual(catalog.info("first")["revision"], 2)
        self.assertIsNone(catalog.selected())
        catalog._open_store.assert_called_once_with("first")
        catalog._open_store.reset_mock()
        catalog.locked.reset_mock()
        with self.assertRaisesRegex(WorkspaceError, "No project selected") as empty:
            catalog.edit("first", 2, [])
        self.assertEqual(empty.exception.code, "project_selection")
        catalog._open_store.assert_not_called()
        catalog.locked.assert_called_once_with()
        catalog.locked.reset_mock()
        (catalog.root / ".selected").write_text("first", encoding="ascii")
        with patch.object(catalog, "_select") as write:
            self.assertEqual(catalog.select("first"), {"selected": "first", "revision": 2})
            write.assert_not_called()
            self.assertEqual(catalog.select("second"), {"selected": "second", "revision": 2})
            write.assert_called_once_with("second", 7)
        self.assertEqual(catalog.locked.call_count, 2)
        catalog._open_store.reset_mock()
        with self.assertRaises(WorkspaceError) as rejected:
            catalog.edit("second", 2, [])
        self.assertEqual(rejected.exception.code, "project_selection")
        self.assertIn("Selection changed", rejected.exception.message)
        catalog._open_store.assert_not_called()
        catalog._open_store.side_effect = WorkspaceError("project_missing")
        with self.assertRaises(WorkspaceError):
            catalog.select("missing")
        self.assertEqual(catalog.selected(), "first")
