# 常见问题排查

- **服务端显示 ⚪️ 离线**：先运行 `mnagent -diag` 检查主机到服务端的 HTTPS 连通性，再确认系统服务运行状态（如 `systemctl status mnagent`）。
- **日志提示 `鉴权失败`**：令牌与服务端不一致；可通过 Telegram `/host rotate` 重新生成，或直接修改令牌文件（Linux: `/etc/mnagent/token`）。
- **报错 `无法启动 nexttrace/miaospeed`**：运行 `mnagent -apply-update latest` 触发依赖自动补全下载；网络受限环境请配置 `-gh-proxy`。
- **报错 `服务端代取校验值与直连 .sha256 不一致`**：更新已按 fail-closed 中止，二进制未被替换，也不会改用 API 兜底。先确认上游是否重新上传了同一版本的资产（重新执行一次通常即可）；若确认直连来源的值才正确（例如与上游 Release 页面一致），可临时加 `-no-bot-checksum` 只用直连来源重试，或用 `install.sh --binary <gh-proxy 地址> --sha256 <核对过的哈希>` 直接安装。**不要**在未确认来源可信时盲目重试或跳过校验。
- **旧版本（v0.4.0 及更早）无法使用服务端代取的哈希**：这些版本没有 `/agent/release-digest` 客户端逻辑，只能按原来的直连方式升级（设置 `HTTPS_PROXY`、多次重试，或 `install.sh --binary <gh-proxy 地址> --sha256 <核对过的哈希>`）；升级到 v0.4.2 后自动启用。
- **Ping 探针报套接字权限不足**：systemd 需配置 `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`（重新执行安装脚本会自动修复）；OpenWrt 需以 root 运行。
- **提示 `目标地址属于受限私有/元数据地址`**：默认防御 SSRF 拦截了局域网或云元数据地址；自建内网探测需添加 `-allow-private-probes`。
- **日志提示 `状态目录属主校验失败`**：状态目录（Linux 默认为 `/var/lib/mnagent`）被改成其他用户所有，Agent 会拒绝使用它并退回当前用户的缓存目录（此时跳过版本记录等状态会丢失）。执行 `sudo chown root:root /var/lib/mnagent` 后重启服务即可修复；该目录还要求权限不含组/其他用户的写位（`chmod 755` 或 `700` 均可）。
- **更新后无法启动**：Linux / OpenWrt 上每次替换都会把上一版本保留为 `<二进制路径>.prev`（Windows 为 `.old`，启动时自动清理），可手工 `mv` 回去并重启服务；服务端远程升级只接受更高版本，如需回滚请使用本地 `-apply-update <tag>`。
