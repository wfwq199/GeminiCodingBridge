# Gemini Coding Bridge · GCB

[简体中文](README.md)

**Cloud edition v1.3.0** · Single-user self-hosting · Ubuntu 24.04 x86-64 · [MIT](LICENSE)

Gemini Coding Bridge lets Gemini work on projects on your Linux host through a remote MCP server. In one conversation you can edit files, run tests, inspect the results and deliver a source archive. Files and revisions stay on your server between conversations.

You manage the host, domain, HTTPS endpoint, identity provider and execution environment. To explore the configuration without a cloud account, start with the local check below. Some shared modules retain Windows and legacy compatibility code. This release supports Linux hosting only. It does not include a Windows service or require the old `demo_workspace` directory.

**Upgrading from v1.2.0?** Finish pending uploads and imports on the current version, verify their receipts and [take a cold backup](docs/OPERATIONS.md#停机与回退). Follow the same steps before rolling back to avoid duplicate imports. See the [release notes](CHANGELOG.md).

## Try a project

Once you have connected a trusted instance with development permissions, try this prompt in Gemini.

```text
Use only my selected GCB app. Create hello-gcb directly. If it already exists, stop and tell me.
Use the returned revision with edit_tree to write main.py containing print("Hello GCB").
Run main.py at the returned revision with a fresh idempotency key and wait_ms=1500.
Only while the state is starting or running, check the same run_id up to three times.
If the job is still in progress, keep the run_id for a later check. Do not start a second run.
Report the project, revision, exit code and standard output.
Do not publish or share any files.
```

Read a known project directly by ID. For an existing project, call `create_upload` with the project and its current `expected_revision`. Once the upload is ready and the targets are known, call `import_upload` directly. Neither step changes the shared selection. Imports and authorized run changes stay bound to the original project. If the import response is lost, retry with the same upload ID, mode and paths. No second upload is needed.

Direct edits, rollbacks, new runs and first publication still check the shared selection. When switching, use the revision returned by `select_project`. Check the intended project and inspect changes before retrying a conflicting write.

`get_changes` defaults to the latest revision. Reuse the returned `revision` on later pages. `search_code` searches a file or directory and can resume with `next_cursor`. For a long line, pass `next_char` as the zero-based `start_char` on the same line before following `next_line`. Pin `expected_revision` to the returned revision.

## What you can do

| Task | How it works |
|---|---|
| Edit a project | Read and search files, group edits in one revision, compare changes and roll back by creating a new revision. Writes require the expected revision. |
| Run code | Run Python, unit tests or restricted commands against a snapshot. Set a timeout, cancel a run or retrieve its results. Review any source changes before applying them. |
| Import files | Check the target project, then select or drop files to upload. Pause and resume transfers. Import source ZIPs, project assets and data attachments. Requires extended capacity and delivery configuration. |
| Deliver results | Publish a source ZIP, build archive or individual build artifact for a specific revision. Verify SHA-256 or revoke access while preserving the record. The example uses owner OAuth, so a link alone cannot authorize a download. |
| Preview a static site | Disabled by default. Requires a shared delivery store and a separate site domain with HTTPS routing. |

## Architecture

```text
Gemini ── HTTPS ── Your endpoint ── nginx allowlist (127.0.0.1:9181)
                                     ├── Keycloak (9180) ── PostgreSQL
                                     └── GCB (8765) ── projects, revisions, audit, deliveries
                                          └── systemd worker
                                              isolated UID, private network,
                                              read-only inputs, offline dependencies
```

The controller validates tokens, user identity, client identity and permissions. It passes the job inputs to a worker that shares the host kernel. Keep the service private to its owner. Tool results can send server data to Gemini, so only use material you are allowed to share with the model.

## Check the configuration locally

Use a standard ABI build of CPython 3.14 on Ubuntu 24.04 amd64. The controller and worker use separate Python environments. From the extracted repository root, set `py314` to your interpreter's absolute path. The first install needs PyPI access or a configured local wheel directory.

```sh
py314=/opt/gcb/python-3.14.10/bin/python3.14
"$py314" -m venv .venv
.venv/bin/python -m pip install -r deploy/requirements-linux-amd64-cp314.lock
.venv/bin/python -m pip check
export GCB_EXTENDED_CAPACITY=1
.venv/bin/python -B -m gcb --config deploy/cloud.example.toml --check-config
.venv/bin/python -B -m deploy.render_nginx deploy/cloud.example.toml
```

The check prints the active capacity, delivery mode, upload and preview settings. Expect `capacity=extended` and `uploads=on` for this example. The last command prints the nginx configuration. These steps start no services and expose no public endpoint.

## Deployment and operation

The detailed guides are in Chinese.

- [Self-hosting](docs/DEPLOY.md) covers service accounts, offline dependencies, Keycloak, nginx and systemd.
- [Deploying with an AI agent](docs/AGENT.md) includes a starter prompt, approval boundaries and checks for each step.
- [Operations](docs/OPERATIONS.md) covers tool examples, delivery policy, recovery and shutdown.
- [Security](SECURITY.md) · [Release notes](CHANGELOG.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

This independent project is unaffiliated with Google. Your Gemini client must support custom MCP connections.
