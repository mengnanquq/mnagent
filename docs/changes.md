# 行为变更

## v0.5.2（未发布）

- **自身更新下载重试**：单次请求超时、连接重置、中途断开或 HTTP 5xx/429 时最多重试 3 次（短退避）；服务端支持 Range 时续传，否则从头重下。续传后 SHA-256 不一致会从头完整重下一次再校验，校验仍强制；4xx 与体积越界不重试，仍失败则报错。
- **远程升级下载未完成转后台续传**：远程升级任务自身下载预算耗尽时回执「下载未完成，已转入后台继续下载，成功后自动重启」（exit_code 仍为 -1），后台按 1 分钟/5 分钟/15 分钟最多再试 3 次（整体 30 分钟、单次 10 分钟上限），成功后平滑重启，最终失败记 WARN 日志；进程退出即停止。
- **二进制自检加时限**：下载后的 `-version` 自检独立上限 30 秒。详见[更新校验](update.md)的时间预算表。

## 历史变更

与升级相关、会影响已有部署的实际行为调整：

- **依赖不再做 SHA-256 校验（v0.4.3）**：`nexttrace` / `miaospeed` 的下载与安装不再获取或比对任何 SHA-256——服务端代取、`<资产>.sha256`、`api.github.com` 的 asset digest 三条路径全部移除。依赖只经 HTTPS（可经 `-gh-proxy`）下载，并通过下载后的 `-V` / `-version` 自检（可执行、版本匹配）后才原子替换；自检失败即中止，不覆盖已有二进制。**mnagent 自身更新（含服务端代取、直连 `.sha256`、API digest 与交叉校验）以及 `install.sh` / `install.ps1` 对 mnagent 二进制的 `.sha256` 校验完全不变**。运行时自动安装与 CLI 探针/诊断不再向依赖管理器注入服务端代取客户端，`/agent/release-digest` 只服务 Agent 自身更新；服务端接口白名单保持现状（仍包含这两个仓库，不影响功能）。
- **服务端代取 SHA-256（v0.4.2）**：Agent 自身更新的校验值改为优先由 `-bot` 服务端代取（`GET /agent/release-digest`），服务端不可用或返回非 200 时静默回退到直连来源。Agent 自身更新在代取成功后会额外用一次直连 `.sha256` 交叉校验，不一致立即中止（fail-closed）且不再走 API 兜底。旧服务端（不认识该接口，返回 404）不会影响新探针，只会回退到直连。`-apply-update` 等 CLI 路径带 `-bot` 与令牌时同样启用代取；缺少令牌时静默忽略，不会导致 CLI 报错退出。
- **新增 `-no-bot-checksum`（v0.4.2）**：显式禁用服务端代取校验值。`-bot` 为公网明文 HTTP 地址时默认就禁用（启动日志输出 WARN），即使同时加了 `-allow-insecure-http`；回环/内网 HTTP 与 HTTPS 端点默认启用。
- **旧节点升级说明（v0.4.2）**：v0.4.0 运行的旧探针没有代取逻辑，无法使用服务端提供的哈希；升级途径与以前一致：设置 `HTTPS_PROXY` 让直连 `github.com`/`api.github.com` 走可达代理、在 `-check-update`/`-apply-update` 失败时多次重试，或执行 `install.sh --binary <gh-proxy 地址> --sha256 <核对过的哈希>` 直接安装（Windows 为 `install.ps1 -Binary ... -Sha256 ...`）。升级到 v0.4.2 后即可享受服务端代取。

- **依赖缺失时一律自动下载（v0.4.1）**：不再需要任何开关。`miaospeed` 或 `nexttrace` 缺失时，启动检查、定期检查、测速任务与路由追踪都会自动下载安装；同一依赖并发触发时只下载一次，安装失败后有 5 分钟冷却并返回明确错误。**`-allow-auto-install-deps` 已删除**：服务命令里仍带着它的节点启动时会报“未知参数”，请重新执行一次安装命令（`install.sh` / `install.ps1`）以生成新的服务参数。
- **内联代理配置上限按内存收紧（v0.4.1）**：默认上限 12MB（与服务端 ≤12MB 内联下发契约一致），Linux 上按 `min(12MB, MemTotal/8)` 收紧、最低 2MB；解析时按候选节点上限截断，超出部分不保留 payload，避免低内存设备被超大配置撑爆。
- **订阅下载上限按内存收紧（v0.4.1）**：默认上限 16MB，Linux 上按 `min(16MB, MemTotal/6)` 收紧、最低 2MB；响应带 Content-Length 时会在读取正文前拒绝，超过上限会明确报错并拒绝解析，不再静默截断成半截 YAML/JSON。
- **轻任务队列容量 128（v0.4.1）**：轻任务并发仍为 8，排队上限由“无上限”改为 128；队列已满时立即回报失败但**不写去重缓存**，服务端重发同一任务时会真正重跑。
- **超过 256KB 的结果改走 HTTP（v0.4.1）**：WS 写超时只有 15s，大结果继续走长连接容易拖断连接；超过 `256KB` 的结果直接走 HTTP `/results`（带独立超时与重试）。
- **节点安全检查 DNS 总预算 30s（v0.4.1）**：域名解析阶段有独立 30s 总预算，到点后未完成解析的候选按 fail-closed 剔除；父任务被取消时单独记录“任务已取消”，不误报为 DNS 预算超时。
- **armv7 发布别名已删除（v0.4.1）**：线上 ARM 节点均已升级到支持标准资产名的版本，`mnagent_linux_armv7` 别名不再发布；安装脚本仍统一把 `armv7l/armv6l` 等映射到 `mnagent_linux_arm`。
- **`-bot` 不再接受 userinfo / query / fragment**：`https://user:pass@host/agent`、`...?token=x`、`...#frag` 会在启动时被拒绝（安装脚本同样提前拦截），因为客户端会直接在地址后拼接 `/jobs`、`/results`，既会拼错路径也可能泄露凭据。凭据请用 `-token` / `-token-file`。
- **明文 HTTP 默认只允许本地目标**：只有 `localhost`、`*.localhost` 以及字面回环/私网/链路本地 IP 可直接使用 `http://`；`*.lan`、`*.local`、单标签主机名和普通域名（包括 `10.example.com`、`fdic.example.com` 这类仅字符串前缀相似的域名）都视为非本地，必须显式加 `-allow-insecure-http`（安装脚本为 `--allow-insecure-http` / `-AllowInsecureHttp`），否则 agent 会拒绝启动。安装脚本与 agent 使用同一套严格判定，并把该开关传给 agent。

- **超过 2MB 的任务结果不再缓存重发**：为避免低内存设备（16MB/32MB Flash 的 OpenWrt）被常驻缓存吃满，单条结果缓存上限为 **2MB**、所有缓存合计 **4MB**。超出上限的任务仍会标记为已完成，但服务端重复下发同一 `jobID` 时只会跳过重复执行并记录 `oversized` 告警，不会再重发缓存结果。
- **miaospeed 单次响应上限 8MB**：单条 WebSocket JSON 响应超过 8MB 会直接报错并放弃，避免异常/恶意服务端把节点内存耗尽（正常 500 节点结果约 3MB）。同时累积缓冲的复用阈值降到 256KB，大缓冲交给 GC 回收。
- **WebSocket 任务缓冲由 64 改为 16**：WS 降级模式下待执行任务队列变短，队列满时立即回报明确的失败结果，而不是阻塞长连接读循环（否则连 ping/ack 都会被拖住），常驻内存更可控。
- **状态目录属主校验**：`/var/lib/mnagent`（Windows 为 `%ProgramData%\mnagent`）必须属于 root/SYSTEM/Administrators 或当前用户，且不允许组/其他用户写入；否则会拒绝使用并输出 `WARN` 告警，Linux 上可执行 `sudo chown root:root /var/lib/mnagent` 修复，详见下文「常见问题排查」。
- **服务停止超时放宽**：systemd 单元新增 `TimeoutStopSec=80`、OpenWrt procd 新增 `term_timeout 70`，确保退出时能在 60s 预算内回传在途结果，不被守护进程提前强杀（重新执行安装脚本即可更新已有单元）。
- **缓存结果重发同样受 `-result-timeout` 约束**：重复下发任务的缓存结果上传不再使用固定的 6 分钟预算，而是跟随配置的单次回传超时。

---
