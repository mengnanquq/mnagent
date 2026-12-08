# 命令行参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| **`-bot <url>`** | 必填 | 服务端 Agent 接口基地址（如 `https://mnbot.example.org/agent`） |
| **`-token <value>`** | — | 接入令牌（亦可通过环境变量 `MNAGENT_TOKEN` 传入） |
| **`-token-file <path>`** | 平台默认路径 | 令牌持久化文件；动态读取，**线上轮换令牌无需重启服务** |
| **`-auto-update`** | `false` | 是否开启后台定时自动检查并升级（一键脚本安装默认开启） |
| **`-gh-proxy <url>`** | — | GitHub 代理加速前缀（支持环境变量 `GH_PROXY`） |
| **`-result-timeout`** | `5m` | 单次结果回传（含大体积 `/results` 上传）的客户端超时 |
| **`-allow-insecure-http`** | `false` | 允许 `-bot` 用明文 HTTP 连接公网地址（默认仅允许回环/内网；明文会暴露令牌） |
| **`-no-bot-checksum`** | `false` | 禁用服务端代取 SHA-256 校验值（只使用直连 `github.com` / `api.github.com`；服务端疑被入侵或排障时使用） |
| **`-allow-private-probes`** | `false` | 放行对内网私有网段与云元数据地址的探测（默认严格拦截）。只跳过“地址是否落在私网/保留段”这一步：节点测速的协议白名单、payload 结构与禁止字段、server 钉死等安全闸门照常执行 |
| **`-allow-remote-downgrade`** | `false` | 允许服务端远程指令把 Agent 降级到旧版本（默认只接受高于当前版本的目标；本地 `-apply-update` 不受限） |
| **`-log-level`** | `info` | 日志级别：`debug` / `info` / `warn` / `error` |

---
