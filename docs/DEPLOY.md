# 云端自托管手册

适用于全新的独立 Ubuntu 24.04 amd64 主机，有 systemd、cgroup v2、ext4 和受信任的管理员。已有服务先做副本与恢复验证。不要将本文当成原地升级脚本。让 Agent 协助时先给它[任务边界](AGENT.md)。

## 1　准备主机与软件

参考组合为控制器 CPython 3.14.10 常规 ABI、Worker 系统 Python 3.12、nginx 1.24、systemd 255、Keycloak 26.8.2、Java 21、PostgreSQL 16。自备已核验的 CPython 3.14 和 Keycloak 安装，保留系统 Python。不要用控制器 venv 替换系统 Python。预留 Worker 的 1 GiB 内存预算以及控制器、数据库、身份服务和系统所需资源。

以下命令在同一个 Bash 会话中按顺序执行。将 `py314` 设为实际安装的控制器解释器绝对路径。解释器和上级目录应由 root 管理，允许服务账号读取和执行，不能位于个人主目录。

```bash
py314=/opt/gcb/python-3.14.10/bin/python3.14
uname -m
findmnt -T /var/lib -o TARGET,FSTYPE,OPTIONS
stat -fc %T /sys/fs/cgroup
"$py314" --version
/usr/bin/python3 --version
systemctl --version
ss -ltn
```

需看到 x86_64、ext4 与 cgroup2fs。确认 8765、9180、9181 等端口无冲突。依赖包括 nginx 二进制、polkitd、dbus、util-linux、ca-certificates、tar、gzip、xz-utils、bash、dash、mawk、coreutils、diffutils、findutils、grep、sed、Python 的 venv 与 pip。运行环境构建需要发行版完整的 Python 标准库。数据库和 Keycloak 由管理员单独管理。本手册不接管已有 nginx、证书或防火墙。

先核对发布包与随附 SHA-256，再在普通用户目录解压。以下命令在源码根目录执行，假定 Bash 和普通用户可通过 sudo 完成审核过的安装。先检查同名服务、用户和目录。如已存在，停下检查，不要覆盖。

```bash
set -euo pipefail
umask 077
for p in /opt/gcb-p53 /opt/gcb-p43c-runtime /etc/gcb-public /etc/polkit-1/rules.d/49-gcb-worker.rules; do
    if [[ -e "$p" || -L "$p" ]]; then echo "Existing path: $p"; exit 1; fi
done
for u in gcb gcb-proxy; do
    if getent passwd "$u" || getent group "$u"; then exit 1; fi
done
for u in deploy/systemd/*.service; do
    if systemctl cat "$(basename "$u")" >/dev/null 2>&1; then exit 1; fi
done
```

## 2　构建和安装

先在普通账号下准备依赖。控制器采用锁定 wheel。Worker 的 prepare 命令会访问 Node.js、npm 和 PyPI，下载工具并建立离线缓存，实时解析的间接依赖需另行审核。可在另一台同版 Ubuntu 上准备，移动后重新核对哈希。

```bash
work=$(mktemp -d)
"$py314" -m venv "$work/build"
"$work/build/bin/python" -m pip download -r deploy/requirements-linux-amd64-cp314.lock -d "$work/controller"
/usr/bin/python3 -m pip download --only-binary=:all: --no-deps --require-hashes -r deploy/p53/processing.lock -d "$work/processing"
/usr/bin/python3 -IB deploy/p43c/runtime.py prepare "$work/supply.tar.gz"
sha256sum "$work/supply.tar.gz"
```

记录并审核 prepare 输出的摘要与依赖清单。下面的 supply_sha 应来自已核对的构建记录。不要使用不可信来源随包提供的哈希作为唯一信任依据。

```bash
read -r -p 'Approved supply SHA-256: ' supply_sha
[[ "$supply_sha" =~ ^[0-9a-f]{64}$ ]]
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin gcb
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin gcb-proxy
sudo install -d -m 0755 /opt/gcb-p53 /opt/gcb-p53/app /opt/gcb-p53/wheels /etc/gcb-public
sudo cp -R gcb deploy /opt/gcb-p53/app/
sudo chown -R root:root /opt/gcb-p53/app
sudo chmod -R u=rwX,go=rX /opt/gcb-p53/app
sudo install -m 0644 "$work"/processing/*.whl /opt/gcb-p53/wheels/
py=/opt/gcb-p53/venv/bin/python
sudo /bin/sh -eu -c '
    umask 022
    "$1" -IB -m venv /opt/gcb-p53/venv
    "$2" -IB -m pip install --no-index --find-links="$3" -r /opt/gcb-p53/app/deploy/requirements-linux-amd64-cp314.lock
    "$2" -IB -m pip check
' install-controller "$py314" "$py" "$work/controller"
sudo -u gcb -- "$py" -IB -m pip check
sudo /usr/bin/python3 -IB /opt/gcb-p53/app/deploy/p43c/runtime.py provision "$work/supply.tar.gz" --sha256 "$supply_sha"
sudo bash /opt/gcb-p53/app/deploy/systemd/prepare-state.sh
```

仅安装控制器 venv 的 root 子进程使用 `umask 022`，使服务账号可以读取依赖并执行解释器。当前会话保持 `077`，保护后续生成的配置和密钥。若 `gcb` 身份检查失败，先检查路径权限，停止后续步骤。prepare-state 只初始化专用空目录，已有状态时会拒绝。不要递归放宽权限。交换文件由 root 持有，外围目录限制到专用组，Worker 只绑定明确列出的文件。路径中 p43a、p43c 和 p53 是兼容的磁盘布局名称。

## 3　创建专用身份和配置

1. 将 [cloud.example.toml](../deploy/cloud.example.toml) 复制到仓库外。替换所有示例域名，令 resource、issuer、introspection_client_id、allowed_origins 相互匹配。Realm 名应与内省路径一致。保留示例的存储路径和回环端口。控制域名必须只用于这个实例，示例的 UUID 稍后会换成新用户的 sub。
2. 保持 `owner_oauth` 和关闭预览。若需直接浏览器下载，先阅读[交付策略](OPERATIONS.md)。示例使用扩展档。控制器与代理渲染应采用相同容量变量。
3. 只为新 Realm 使用下面的生成器。它只在本地创建私有文件，绝不向 Keycloak 提交请求。省略 `--enable-development` 只给读权限。包含此参数会允许登录客户端为所有者申请写入和执行权限，需要明确同意。

```bash
cp deploy/cloud.example.toml "$work/cloud.toml"
# 用自己的编辑器替换 bridge.example.org，确认 Realm 名及所有 URL
"${EDITOR:-vi}" "$work/cloud.toml"
export GCB_EXTENDED_CAPACITY=1
"$py" -B -m gcb --config "$work/cloud.toml" --check-config
"$py" -B -m deploy.new_realm "$work/cloud.toml" "$work/private" --enable-development
"$py" -IB - "$work" <<'PY'
from pathlib import Path
from uuid import UUID
import sys
base = Path(sys.argv[1])
p = base / 'cloud.toml'
s = p.read_text()
dummy = '00000000-0000-4000-8000-000000000001'
assert s.count(dummy) == 1
p.write_text(s.replace(dummy, str(UUID((base/'private/subject').read_text()))))
PY
"$py" -B -m gcb --config "$work/cloud.toml" --check-config
"$py" -B -m deploy.render_nginx "$work/cloud.toml" > "$work/nginx.conf"
sudo install -o root -g gcb -m 0640 "$work/cloud.toml" /etc/gcb-public/cloud.toml
sudo install -o root -g gcb-proxy -m 0640 "$work/nginx.conf" /etc/gcb-public/nginx.conf
sudo install -o root -g root -m 0600 "$work/private/introspection" /etc/gcb-public/introspection
sudo -u gcb -- /bin/sh -ec '
    cd /opt/gcb-p53/app
    export GCB_EXTENDED_CAPACITY=1
    exec /opt/gcb-p53/venv/bin/python -E -s -B -m gcb --config /etc/gcb-public/cloud.toml --check-config
'
```

私有目录为 0700，文件为 0600。登录账号为 `gcb-owner`。保存 `password` 和 `client_secret` 到合适的密钥管理器。不要把目录复制到 Git 或传给聊天助手。Keycloak 导入 JSON 同样含明文密钥。

## 4　接入 Keycloak

准备独立 PostgreSQL 数据库和仅限该库的普通账号。用独立系统用户运行 Keycloak。参考布局是 Keycloak 使用 PostgreSQL 构建，代理与 Keycloak 同机。给 Keycloak 服务设置下列值，数据库密码用该服务的私有凭据机制传入。替换示例主机名和数据库信息。

```ini
KC_DB=postgres
KC_DB_URL=jdbc:postgresql://127.0.0.1:5432/gcbidp
KC_DB_USERNAME=gcbidp
KC_HOSTNAME=https://bridge.example.org
KC_HTTP_ENABLED=true
KC_HTTP_HOST=127.0.0.1
KC_HTTP_PORT=9180
KC_PROXY_HEADERS=xforwarded
KC_HTTP_ACCESS_LOG_ENABLED=false
KC_CACHE=local
```

- 如果自行部署，先以 Keycloak 服务身份在其安装目录执行 `bin/kc.sh build --db=postgres`，再使用 `bin/kc.sh start --optimized`，由操作系统服务管理进程。数据库密码、管理员初始化和备份仍由操作人管理。
- 通过本机受保护的管理界面创建 Realm，选择生成的 `<realm>-realm.json` 导入。也可让专用 Keycloak 账户在首次启动时只读访问该导入文件，放入其 data/import 并使用 `start --optimized --import-realm`。确认成功后移出导入目录，保留受保护的恢复副本。不要覆盖现有 Realm。
- 登录客户端须为 confidential、授权码流、PKCE S256。内省客户端 ID 等于资源 URL。检查用户实际 sub 与配置一致，令牌受众包含该资源。开发档需要 workspace:read、workspace:write、workspace:execute。offline_access 为可选作用域，需同时核对角色映射和用户角色。
- 初次模板不包含回调。应用注册时只登记实际观察到、核对过的那条 Google HTTPS 回调，保留路径，禁止通配、查询和片段。若遇到 Invalid parameter: redirect_uri，只从自己的测试应用确认该参数，勿分享完整授权 URL。更新后重新发起授权。管理端和内省端点不能通过公网访问。

### 清理临时凭据

确认 Realm 已成功导入、服务账号配置检查通过、登录密码和客户端密钥已存入密钥管理器，且恢复所需文件已加密备份。核对 `$work` 的实际绝对路径及内容，确认仅包含本次安装的临时文件，再删除该临时目录，包括 `private/` 中的密码、客户端密钥、内省密钥和 Realm JSON。检查 Keycloak 的 `data/import` 和任何中转目录，清除本次导入的明文副本。保留运行所需的 `/etc/gcb-public/introspection`。若中断安装，也要妥善保管或清理这些临时文件。

## 5　安装单元和代理

审阅 [systemd 模板](../deploy/systemd) 和 polkit 规则。规则仅让专用 gcb 账号对指定 Worker 执行 start、stop，不能让其他人共用该账号。Worker 由控制器按任务启动，不得单独常驻。保留 PrivateNetwork、DynamicUser、能力清空、资源限制和只读挂载。

```bash
sudo install -m 0644 deploy/systemd/*.service /etc/systemd/system/
sudo install -m 0644 deploy/systemd/49-gcb-worker.rules /etc/polkit-1/rules.d/
sudo systemd-analyze verify gcb-p43a-worker.service gcb-public.service gcb-public-proxy.service
sudo systemctl daemon-reload
sudo systemctl start gcb-public.service
sudo systemctl start gcb-public-proxy.service
systemctl is-active gcb-public.service gcb-public-proxy.service
```

代理单元的 ExecStartPre 在其专用运行目录执行 nginx -t。确认没有端口冲突，控制器启动自检通过。失败先查看本机日志并脱敏，禁止跳过 Worker 自检。默认手动启动，若要持久化，先根据现有数据库和 Keycloak 服务建立启动顺序，再决定是否配置开机启动。

## 6　HTTPS 入口与客户端

在可信前端终止 TLS，只接收你的精确控制域名。将请求转发到本机 127.0.0.1:9181，保留 Host、Authorization、Origin 和响应流，覆盖客户端伪造的转发头。前端必须将 X-Forwarded-Proto 覆盖为 https，否则回环代理会返回 403。设置适合分块上传的请求上限。关闭含凭据路径和查询参数的访问日志、缓存与重定向。不要直通 8765、9180、数据库或管理端。

| 检查 | 预期 |
|---|---|
| GET /.well-known/oauth-protected-resource/mcp | 资源地址是本机配置的 HTTPS /mcp |
| GET /.well-known/oauth-authorization-server | issuer 与授权、令牌端点属于专用 Realm |
| 未携带令牌的 POST /mcp | 401，绝不能返回工具结果 |
| 公网管理、内省和指标路径 | 不可访问 |
| Gemini 自定义 MCP | 填写 HTTPS /mcp、登录客户端 ID、client_secret，随后在 Keycloak 用 gcb-owner 和 password 登录 |

确认关联后仅执行 ping 和 list_projects。若认证失败，分别查看回调、客户端密钥、离线角色映射、受众和 sub。不要反复重置所有密钥。确认只读访问和隔离边界后再使用开发权限。
