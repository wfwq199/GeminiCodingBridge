# Gemini Coding Bridge · GCB

[English](README.en.md)

**云端版 v1.3.0**　|　单人自托管　|　Ubuntu 24.04 x86-64　|　[MIT](LICENSE)

让 Gemini 通过远程 MCP 在你自己的 Linux 主机上维护项目。一次对话可以从创建文件走到执行、查看结果和交付源码。换一个对话后，项目和修订仍保存在服务器上。

适合有独立 Linux 环境、希望保留文件和执行记录的个人开发者。需要自行管理域名、HTTPS、身份服务和执行环境。本仓库只发布云端版。如果只是想了解接口，可以先做下面的离线检查，无需云账号。

部分共享模块保留 Windows 和旧配置的兼容代码。本版只支持 Linux 云端部署，不提供 Windows 本地服务，也无需准备旧版 `demo_workspace` 目录。

**从 v1.2.0 升级**　先[排空在途上传并完成冷备份](docs/OPERATIONS.md#停机与回退)。升级和回退都要用原版本处理完未决导入，避免同一批文件被重复提交。参见[版本记录](CHANGELOG.md)。

## 一个项目怎样走完一轮

1. 在 Gemini 选择自己配置的 GCB 关联应用，创建项目 `hello-gcb`。
2. 在同一个修订中写入源文件和测试。编辑必须带上预期版本，避免旧请求覆盖新内容。
3. 在独立 Worker 中执行程序或测试，读取退出码和日志。检查命令产生的源码差异，再决定是否应用。
4. 按指定修订冻结源码或构建产物，核对 SHA-256。可撤销访问，保留交付记录。

试用提示词（只向你信任的自托管实例发送）：

```text
只使用我选择的 GCB。直接创建 hello-gcb，若已存在，停止并告诉我。
用创建时返回的 revision 调用 edit_tree 写入 main.py，内容为 print("Hello GCB")。
用返回的 revision 运行 main.py，使用新的幂等键和 wait_ms=1500。
仅在 starting 或 running 时按原 run_id 查询，最多三次。若仍在运行，保留 run_id，稍后继续查询，不要重新执行。
告诉我项目名、revision、退出码和标准输出。不要发布或分享文件。
```

多个对话可以按 `project` 同时读取不同项目。为已有项目创建上传时，直接传项目和当前修订 `expected_revision`。用户上传完且目标明确时直接导入，无需先切换或查询进度。导入和应用运行变更均绑定原项目。若未收到导入回执，沿用原任务、模式和路径重试即可，无需重新上传。

普通编辑、回滚、新建运行和首次发布仍检查共享选择。需要切换时 `select_project` 会返回修订号。遇到冲突先复核目标和变更，避免自动重试旧写入。

`get_changes` 首次可省略终点修订，翻页沿用返回的 `revision`。`search_code` 可搜单文件或目录，使用 `next_cursor` 续查。`read_file` 遇到超长行时，优先用 `next_char` 作为同一行的 `start_char`（从零开始的字符位置），用 `expected_revision` 固定版本。

## 能力和边界

| 能力 | 使用方式 |
|---|---|
| 项目与修订 | 创建、选择、读取、搜索、批量编辑、历史差异和回滚。回滚会生成新修订。 |
| 代码执行 | Python、单元测试和受限命令。按快照执行，支持超时、取消、幂等请求和结果查询。 |
| 导入 | 确认目标项目后选择文件或拖放即上传，支持暂停和续传。可导入源码 ZIP、相对素材及独立数据附件。需要扩展容量和交付配置。 |
| 交付 | 源码包、构建包、单个构建产物。示例默认要求所有者 OAuth，普通浏览器只拿链接无法下载。 |
| 可选静态预览 | 仅共享交付库可启用，需要另一个站点的域名和 HTTPS 路由。默认关闭。 |

## 架构

```text
Gemini ── HTTPS ── 你的入口 ── nginx 白名单（127.0.0.1:9181）
                               ├── Keycloak（9180）── PostgreSQL
                               └── GCB（8765）── 项目、修订、审计、交付
                                      │
                                      └── systemd Worker
                                          独立 UID / 私有网络 / 只读输入 / 离线依赖
```

控制器校验令牌、用户、客户端和权限，并向 Worker 提供本次执行所需的文件。Worker 使用 Linux 主机内核。不要把它作为面向陌生人的公共执行服务。服务器上的数据可能经工具返回给 Gemini，请勿上传不允许共享给模型的内容。

## 本地配置检查

在已有标准 ABI CPython 3.14 的 Ubuntu 24.04 amd64 上，从解压后的仓库根目录运行。首次安装依赖需要 PyPI 或本地 wheel 目录。控制器与 Worker 使用不同的 Python 环境。请将 `py314` 改为实际安装的解释器绝对路径。

```sh
py314=/opt/gcb/python-3.14.10/bin/python3.14
"$py314" -m venv .venv
.venv/bin/python -m pip install -r deploy/requirements-linux-amd64-cp314.lock
.venv/bin/python -m pip check
export GCB_EXTENDED_CAPACITY=1
.venv/bin/python -B -m gcb --config deploy/cloud.example.toml --check-config
.venv/bin/python -B -m deploy.render_nginx deploy/cloud.example.toml
```

检查会显示当前进程的有效容量、交付模式和上传、预览开关。示例应显示 `capacity=extended` 和 `uploads=on`。最后一步将代理配置打印到终端。以上命令不会启动服务器或创建公网入口。

## 安装和使用

- [自托管手册](docs/DEPLOY.md) — 建立专用账号、离线运行环境、身份认证、代理和服务。
- [让 AI Agent 协助部署](docs/AGENT.md) — 可复制的首条指令、阶段证据和权限边界。
- [使用与运维](docs/OPERATIONS.md) — 调用示例、交付策略切换、恢复和停机。
- [安全说明](SECURITY.md) · [版本记录](CHANGELOG.md) · [第三方许可](THIRD_PARTY_NOTICES.md)

项目独立维护，与 Google 无隶属关系。Gemini 是外部客户端，需有可用的自定义 MCP 关联功能。
