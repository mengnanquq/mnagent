# mnagent

运行在拨测探针主机上的轻量 Agent，通过 HTTPS 主动长轮询接收服务端下发的探测与测速任务，本地执行后结构化回传结果。配合 [mengnanbot](https://github.com/mengnanquq/mengnanbot) 使用，探针无需公网 IP、端口映射或 SSH；单令牌鉴权，支持在线轮换与自动升级，默认拦截私网/回环/云元数据地址以防 SSRF。

## 功能一览

| 类型（`kind`） | 执行方式 | 核心输出 |
| :--- | :--- | :--- |
| `trace` | `nexttrace` | 逐跳 AS、机构、位置与延迟 |
| `ping` | 原生 ICMP | 丢包、延迟、抖动、逐包明细（非特权/Raw Socket 双模） |
| `tcping` | 原生 TCP | 握手延迟、丢包、抖动，支持 IPv6 |
| `http` | 原生 HTTP(S) | 状态码、TLS、分段耗时；v2 支持自定义方法/头/Cookie/DNS 服务器等 |
| `dns` | 原生解析 | A/AAAA/CNAME/MX/NS/TXT/PTR，可指定 DNS 服务器 |
| `mtr` | 原生 ICMP | 逐跳多轮丢包与延迟统计（v1 仅 ICMP，需原始套接字） |
| `miaospeed` | `miaospeed` | 代理节点测速、流媒体/AI 解锁判定与流式进度 |

新探针通过 WebSocket `meta` 的 `capabilities`（HTTP 轮询为 `X-Agent-Features`）上报 `probe.dns.v2`、`probe.ping.v2`、`probe.http.v2`、`probe.mtr.v1`，服务端据此决定是否下发新参数；`mnagent -diag` 可查看当前能力。详见 [探针能力与 v2 参数](docs/capabilities-v2.md)。

## 快速开始

在 Telegram 中向服务端发送 `/host add <节点名>` 获取已预填令牌的一键安装命令（令牌只显示一次，遗失用 `/host rotate <名称>` 轮换）：

```sh
# Linux / OpenWrt / macOS
(curl -fsSL https://github.com/mengnanquq/mnagent/releases/latest/download/install.sh \
  || wget -qO- https://github.com/mengnanquq/mnagent/releases/latest/download/install.sh) \
  | MNAGENT_TOKEN='<令牌>' sh -s -- --bot https://<服务端地址>/agent
```

```powershell
# Windows（以管理员身份打开 PowerShell）
$env:MNAGENT_TOKEN = '<令牌>'
& ([scriptblock]::Create((irm https://github.com/mengnanquq/mnagent/releases/latest/download/install.ps1))) -Bot "https://<服务端地址>/agent"
Remove-Item Env:MNAGENT_TOKEN
```

安装脚本从 v0.3.102 起随 Release 发布；更早版本可用 main 分支 raw 脚本。非 root 用户请用 `sudo env MNAGENT_TOKEN='<令牌>' sh -s -- ...` 保留环境变量。安装脚本会注册系统服务（开机自启、崩溃拉起），参数配置与加速/校验选项详见 [安装探针](docs/install.md)。

## 常用命令

```bash
mnagent -diag                                  # 健康体检：依赖、ICMP 权限、DNS、IPv6、服务端连通性
mnagent -probe-target 1.1.1.1 -probe-kind ping # 本地执行单次探针
mnagent -probe-target 8.8.8.8 -probe-kind mtr  # MTR 逐跳统计（需原始套接字）
mnagent -check-update                          # 检查 Agent 与依赖版本
mnagent -apply-update latest                   # 升级并平滑重启

systemctl status mnagent && systemctl restart mnagent        # Linux (systemd)
/etc/init.d/mnagent status && /etc/init.d/mnagent restart    # OpenWrt (procd)
Get-Service mnagent; Restart-Service mnagent                  # Windows (SCM)
```

常用参数：`-bot`（必填）、`-token` / `-token-file`（`MNAGENT_TOKEN`）、`-auto-update`、`-gh-proxy`、`-result-timeout`、`-allow-private-probes`、`-allow-insecure-http`、`-log-level`。完整列表见 [命令行参数](docs/flags.md)。

## 文档

- [探针类型](docs/capabilities.md)与[探针能力与 v2 参数、MTR](docs/capabilities-v2.md) — 能力协商、DNS/Ping/HTTP v2、MTR 参数与结果字段
- [安装探针](docs/install.md)、[更新校验](docs/update.md) — 安装选项、代理、SHA-256 校验链与时间预算
- [服务管理](docs/service.md)、[本地自检与 CLI 探针调试](docs/cli.md)、[命令行参数](docs/flags.md)
- [行为变更](docs/changes.md) — v0.4.x 升级相关的实际行为调整
- [常见问题排查](docs/troubleshooting.md)
