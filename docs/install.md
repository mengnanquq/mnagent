# 安装探针

在 Telegram 中发送 `/host add <节点名>` 即可自动生成已预填参数的一键安装命令；令牌只显示一次，遗失时用 `/host rotate <名称>` 轮换（在线轮换无需重启服务）：

## Linux / OpenWrt / macOS
```sh
(curl -fsSL https://github.com/mengnanquq/mnagent/releases/latest/download/install.sh \
  || wget -qO- https://github.com/mengnanquq/mnagent/releases/latest/download/install.sh) \
  | MNAGENT_TOKEN='<令牌>' sh -s -- --bot https://<服务端地址>/agent
```

> 非 root 用户请写成 `| sudo env MNAGENT_TOKEN='<令牌>' sh -s -- ...`（sudo 默认会清空环境变量，必须显式保留；不要用 `sudo` 包住整个管道，否则脚本会从终端而不是管道读取）。

## Windows（以管理员身份打开 PowerShell）
```powershell
$env:MNAGENT_TOKEN = '<令牌>'
& ([scriptblock]::Create((irm https://github.com/mengnanquq/mnagent/releases/latest/download/install.ps1))) -Bot "https://<服务端地址>/agent"
Remove-Item Env:MNAGENT_TOKEN
```

> 安装脚本从 **v0.3.102** 起随每个 Release 作为附件发布（`releases/latest/download/install.sh` 与 `install.ps1`）。更早的 Release 没有这两个附件，可改用 raw main 分支的脚本：`https://raw.githubusercontent.com/mengnanquq/mnagent/main/install.sh`（Windows 对应 `install.ps1`）。为避免令牌出现在进程 argv 与命令历史中，推荐环境变量 `MNAGENT_TOKEN`、`--token-file`（Linux）或 `-TokenFile`（Windows，需先存在令牌文件），也支持 Linux 下的 `--token-stdin`。`--token` 仅为兼容旧命令保留，使用时会打印警告。
>
> **网络受限 / 国内加速**：
> 在安装参数中附加 `--gh-proxy https://gh-proxy.com/`（Windows 添加 `-GhProxy "https://gh-proxy.com/"`），脚本自身、Agent 更新二进制以及依赖下载均会自动经由加速代理（更新所需的 `.sha256` 校验文件除外，见下）。
>
> **⚠️ gh-proxy 信任说明**：
> - 使用 `--gh-proxy` 安装时，二进制仍可经代理下载，但 `.sha256` 校验文件默认**不经 gh-proxy 镜像获取（仍遵循系统 `HTTPS_PROXY` 环境变量）**；获取失败会中止安装并提示。只有在确认代理可信时，才可用 `--insecure-proxy-checksum`（Windows 为 `-InsecureProxyChecksum`）允许经代理获取校验文件。
> - Agent 自动更新（v0.4.2 起）的校验值按「服务端代取 → 直连 `.sha256` → 直连 API digest」三级获取：服务端代取只尝试一次（10 秒超时），成功后还会用 5 秒窗口单次直连 `.sha256` 交叉校验，两者不一致立即中止更新（fail-closed）；直连失败时直接采用服务端返回的值。配置 `-gh-proxy` 时，直连 `.sha256` 仍**不经 gh-proxy 镜像获取（仍遵循系统 `HTTPS_PROXY` 环境变量）**（二进制仍走代理），获取校验文件失败即拒绝更新。
> - 依赖（nexttrace/miaospeed，v0.4.3 起）**不做 SHA-256 校验**：上游未发布 `.sha256`，只经 HTTPS（可经 gh-proxy）下载，并在替换前执行 `-V` / `-version` 自检确认可执行且版本匹配，自检失败即中止替换。
> - 为避免离线/被墙时长时间挂起，安装脚本中校验文件的直连尝试限时 30 秒（`curl --connect-timeout 5 --max-time 30` / `wget --timeout=30 --tries=2`），失败提示会区分 404 与网络不可达。
>
> **订阅拉取不使用环境代理**：miaospeed 订阅与进程内探针的 HTTP 客户端均显式设置 `Proxy: nil`，不会读取 `HTTP_PROXY` / `HTTPS_PROXY`。这是为了避免代理自行解析目标地址、绕过按解析 IP 做的 SSRF 校验；如需经代理拉取订阅，请改用服务端中转或本地自定义方案，而不是设置环境代理。
>
> 安装脚本还支持 `--sha256 <hex>`（配合 `--binary <url>` 强制校验自定义二进制）与 `--from-source`（显式从源码编译）。使用 `--binary <url>` 时默认必须能取得同名 `.sha256`（或显式提供 `--sha256`），否则安装会中止；只有在确认自定义来源可信且确实无法提供校验文件时，才可显式加 `--insecure-skip-verify` 跳过校验。`--from-source` 在 `--version latest`（默认）时会编译 main 分支最新代码并打印醒目警告，生产环境建议用 `--version <已发布标签>` 固定版本。Release 下载失败时脚本会直接报错，**不会**自动改为编译 main 分支。

---
