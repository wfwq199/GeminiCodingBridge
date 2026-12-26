# 使用与运维

## 调用约定

- 已知项目可直接按 `project` 读取、搜索、查看运行差异或获取导出摘要，选择保持不变。直接编辑、回滚、删除附件、新建运行和首次发布仍检查选择。需要切换时 `select_project` 返回项目和修订号。`ping.profile` 标识运行模式，`phase` 是兼容字段。
- 用 edit_tree 在同一修订提交多个操作。`write` 会在同一修订补齐缺少的父目录，已有目录直接复用。`mkdir` 仍要求目标不存在。`replace` 的原文只能出现一次。遇到选择或修订冲突先重新检查目标与内容，不自动切回并重复写入。
- 运行前绑定项目、修订、目标和幂等键。重试同一请求时保持参数和键不变。只有 starting 或 running 时才用 get_run 轮询。wait_ms 最大 1500，超时不表示作业失败。检查 revision_status，陈旧快照上的结果不能替代当前结果。
- 命令回执的 `source_changes` 为零时无需查询差异。有变动时，`source_change_preview` 最多列出四个路径。需要核对时，可按路径调用 `review_run_changes` 查看内容。仅当整批内容已核对且获准写回时，直接用 `apply_run_changes` 应用。幂等键只覆盖近期启动记录。
- 默认将旧依赖缓存移入本次工作目录。若返回 `cache_input_unavailable` 且 `command_started=false`，命令尚未启动。修复缓存路径和权限，或用新幂等键及 `reuse_cache=false` 发起一次无缓存运行。此参数只跳过本次缓存读写，不清除原缓存。正常复用时仅在运行成功、依赖清单未变且有新缓存时放回缓存。Worker 在 stderr 说明格式或容量拒绝，控制器保存缓存失败时返回 `cache_warning`。
- 命令已结束且历史已保存时，临时文件清理失败只记告警。Worker 停止后若清槽失败，`cleanup_warning` 会说明新运行已暂停。保留原回执，已验证的成功构建可照常交付。修复槽位或输入目录后重启服务。若 Worker 无法停止，先确认执行单元及其进程已退出，勿直接清槽。
- `run_history_unavailable` 表示最终历史写入失败。回执的 `execution_state` 是观察到的执行结果，`run_id` 不变。暂停新执行，普通构建和引用该运行的测试证明均暂缓交付。修复存储后重启服务，用原 `run_id` 查询。启动时可从归属匹配的已发布命令清单恢复结果。
- `run_result_publish_failed` 表示命令结果未能写入清单或发布目录。构建缺失、字节校验失败、历史未决、审计异常或 Worker 停止失败时，不要换键重跑。先按原运行核实执行结果和可能产生的副作用。

示例参数，按实际返回的修订替换数字。每个新任务都应换用新的幂等键。

```json
{
  "project": "hello-gcb",
  "expected_revision": 1,
  "target": "main.py",
  "stdin": "",
  "idempotency_key": "hello-gcb-example-0001",
  "wait_ms": 1500
}
```

## 交付和访问策略

配置文件中出现 [delivery] 时必须显式指定 access_mode。首次初始化会将策略绑定到该 SQLite 库。下次启动策略不一致会拒绝打开。不要修改标记绕过保护。

| 模式 | 能访问的人 | 适用场景 |
|---|---|---|
| owner_oauth | 需要有效下载 URL 和所有者 OAuth Bearer | 默认示例。普通浏览器直接点击常会返回 401。不要把令牌拼接到 URL。 |
| shared | 持有有效签名 URL 的人 | 有意分享非敏感产物。链接可转发，撤销不影响此前下载的副本。 |

**已有实例先迁移副本。** 旧库若有交付记录且缺少模式标记，首次升级不允许以 shared 打开。若只允许本人访问，在备份副本上用 owner_oauth 确认归属。这会写入持久标记。已标记的库禁止双向切换。回退到旧版可能失去这层保护。

**需要改模式时换空目录。** 先逐项目核对 list_deliveries，记录交付 ID、摘要和撤销状态。切换前撤销不再需要的交付，完成或终止在途上传，停控制器并备份原目录。新建独立的 0700 ext4 目录，由 gcb 持有，更新 delivery.root 和控制器 StateDirectory、写权限及代理配置。不要复制原索引、签名密钥或旧 URL。只重新发布经过审核的对象。原库离线保留，重新上线原库可能使尚未过期的旧链接恢复可用。

静态预览只适用于 shared，需要独立于控制域名的站点、通配证书、DNS 和保留原 Host 的代理。请勿将控制域的登录 Cookie 发给预览站点。默认安装不要求配置预览或额外域名。

私有下载收到 401 时先核对 Bearer 令牌、用户、受众、客户端及读取权限。收到 503 时先检查身份服务、网络与内省容量，恢复后再试，无需因此重置账号。两种情况均不会返回交付字节。MCP 认证仍按 SDK 的无授权结果处理。

签发时 `access_until` 是当前链接和交付存储两个期限中较早的时间。未设置存储期限时只看链接期限。延长保留期不会重新签名，撤销或删除可使访问提前结束。切换交付库也会更换上传签名材料，旧上传地址随之失效。

## 上传、恢复与清理

- 已有项目直接调用 `create_upload(project, expected_revision)`，需要写权限和当前修订，无需切换。只在打算新建项目时省略修订。用户上传完且导入方式和目标明确时直接调用 `import_upload`。仅在需要确认文件名、进度或历史回执时查 `get_upload_status`。网页只展示本批次传输信息，重试按服务端偏移继续，整文件校验失败时只重传该文件。
- 新回执列出最多 6 个路径，附件带有 `worker_path` 和 `relative`。重放返回原导入修订，项目可能已经前进。旧回执保留原值，可能没有 `files`、`omitted` 或 `base_revision`。
- `omitted` 非零且需要更多路径时，可按导入修订分页查 `list_attachments`，源码路径以原清单、映射或 ZIP 条目为准。已有项目可用 `get_changes` 对照导入前后的差异，同内容重写不会列出。`list_files` 只读当前树，`expected_revision` 用于检查版本。
- 导入和应用运行变更始终绑定原项目。新建导入会尝试选中新项目，目录发布并同步后即使选择写入失败，也会返回导入回执。恢复回执不会抢回共享选择。已被占用的 ID 不能改投其他项目。已归档的 ID 不能选择或复用，只允许核实原任务已提交的修订并恢复回执。
- 若上传期间项目前进，新增独立 raw 文件只有在原修订与当前修订都没有占用目标、目录结构兼容时才自动继续。回执的 `base_revision` 是实际提交基准。需改名时用同一个 `upload_id` 和新的 `paths`。覆盖、文本或解包冲突须复核后明确传 `expected_revision`。新建任务不能改投已有项目。
- 目录移动会带走相对素材，独立输入留在原处。若删除会让素材失去父目录，整批编辑不提交。错误中的 `blocked_assets` 最多列出四个拟议路径，`omitted` 是其余数量。同批的移动也未生效。确需删除素材时，按原路径调用 `remove_attachment`。
- 未收到导入回执时，用原 `upload_id`、模式和路径重试。若已按其他方式提交，`upload_conflict` 会直接带回原项目、修订及回执中已有的文件分类、路径和省略数。可直接使用 `files` 中的附件路径，无需再查状态。旧版若只留下无法辨认的提交摘要，须核对原请求与项目历史。
- 独立输入使用 raw 导入到未占用路径。相对素材会随源码导出，即使后续用 raw 覆盖仍然如此。上传前检查数据授权，分享前检查 ZIP 内容。
- Linux 在 ext4 上用 `O_TMPFILE` 写完待发布记录，先将记录持久化，再创建对应目录。中断后再次写入时回收可核实且未被历史引用的残留。无法辨认的旧文件保留给运维核查。保留完整冷备份，勿按前缀批量删除。
- 启动时在项目锁或运行租约下处理临时目录。新建项目的修订目录只允许记录中声明的条目，部分写入或清理中断可继续回收。上传暂存只清理符合文件布局的整组残留。发现陌生文件、断链或无法核实的硬链接时保留该组并记录告警。无法删除的暂存仍占配额，同一文件的硬链接只计一次。
- 启动及每小时维护时，以活动或归档项目的完整修订历史为准，清理从未被引用且能核对对象池身份的附件链接。局部清理失败留待下次维护，历史仍引用的内容不变。若历史不可读，先修复该项目，勿手动删除链接来腾出配额。
- 容量预约以文件锁为准。一个已释放的预约文件被拒绝删除时记录告警，下一次准入再清理。活跃预约继续计入空间检查。读取账本、加锁或存储 I/O 失败时应先检查文件系统。
- 交付撤销使用明确的项目和 delivery_id，即使当前所选项目已变化也能生效。撤销永久禁用下载和预览，保留数据。删除数据需另行决定。
- 审计错误发生时操作可能已提交。先查看项目历史、任务或交付清单，确认最终状态后再决定是否重试。

## 可选 IAP 运维客户端

[项目传输工具](../tools/gcb_project.py) 不参与常规 MCP 调用。仅适用于已有 Google Cloud IAP、OS Login 和受控运维权限的环境。没有此环境时跳过。工具不会自动创建云资源。

从源码根目录运行 `python -B -m tools.gcb_project --help` 查看子命令。使用本手册的布局时，在操作端设置 GCB_EXTENDED_CAPACITY=1，并显式指定 GCB_GCLOUD_PROJECT、GCB_GCLOUD_ZONE 和 GCB_GCLOUD_INSTANCE。服务器端的扩展档助手仅接受本文档的标准服务路径与容量环境。旧档助手供已部署旧布局的人自行核对。没有随包附带 sudo 授权；不要授予通用 env、解释器或 shell 权限。发布前未在真实 IAP 环境验证。

## 停机与回退

切换版本前停止接收新任务，完成在途上传和导入，核实已有提交的回执。禁止让旧版接手未完成的新版上传。旧版无法记录新版的提交意图，在导入和保存回执之间降级再升级可能导致重复导入。

启用上传时，在停止新任务后和最终停机后各检查一次。对一致的数据库副本运行下列只读统计。使用 SQLite 备份接口取得在线快照，或在完全停机后复制数据库及配套日志。示例参数需替换为副本路径，原库位于 `edit_task_root/.uploads/uploads.sqlite3`。

```sh
python3 -IB - /path/to/snapshot/uploads.sqlite3 <<'PY'
import sqlite3, sys
from pathlib import Path
from contextlib import closing

uri = Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
with closing(sqlite3.connect(uri, uri=True)) as db:
    counts = dict(db.execute("""
        SELECT CASE
          WHEN expires <= unixepoch() THEN 'expired_review_separately'
          WHEN manifest IS NULL THEN 'waiting'
          WHEN EXISTS (SELECT 1 FROM files WHERE task = tasks.id AND done = 0)
            THEN 'receiving'
          WHEN applied_as IS NULL THEN 'legacy_uncertain'
          WHEN applied_as = '' THEN 'ready'
          ELSE 'intent_unconfirmed'
        END AS bucket, COUNT(*) FROM tasks WHERE receipt IS NULL GROUP BY bucket
    """))
print(counts)
sys.exit(int(any(k != "expired_review_separately" for k in counts)))
PY
```

成功输出 `{}` 表示快照中没有未确认记录。出现 waiting、receiving、ready、legacy_uncertain 或 intent_unconfirmed 时退出码为 1，继续由原版本处理，暂缓切换。expired_review_separately 代表已到期，需结合历史和审计核对未决结果。仅有到期记录时退出码为 0，仅表示没有仍有效的未确认任务。到期不能证明从未提交，已清除记录也无法用这条查询还原。查询报错时不能判定已排空。不要删行或猜测导入模式。

停止外部路由，确认运行完成或按 run_id 取消。停止 gcb-public-proxy.service 和 gcb-public.service，再检查 gcb-p43a-worker.service 和残留进程。冷备份包含所有状态目录、审计、数据库、密钥和配置，保留权限及硬链接关系。无法排空时保留当前一致冷备份，继续用原版本恢复，或在独立副本验证后连同版本一起恢复其匹配的完整备份。不要单独回退上传库或删除项目目录。

项目模式使用 `GCB_TREE_ENTRIES`、`GCB_TREE_BYTES` 和 `GCB_TEXT_FILE_BYTES` 等容量环境变量。单任务配置 `[task_limits]` 在项目模式中无效，加载时会提示具体字段。以相同环境运行 `--check-config` 和代理渲染，核对条目数、文本总量、单文件字节上限、修订上限、交付及上传能力。MCP 单次请求上限为 64 KiB，包含 JSON 和所有操作。修改局部优先用 `replace`，较大文件可以用上传导入。

部署模板保留旧布局名。GCB_EXTENDED_CAPACITY=1 为扩展容量，兼容旧变量 GCB_P53。混用时值必须一致。默认旧档与扩展档的源码包限制不同；变更分块长度前处理在途上传。降级前验证历史项目、附件、归档大小及交付权限。不要将旧库的内容带入更宽松的新策略。
