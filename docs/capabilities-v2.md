# 探针能力与 v2 参数

新版本 Agent 通过 WebSocket `meta` 消息的 `capabilities` 字段（HTTP 轮询路径为请求头 `X-Agent-Features`）上报自身支持的特性，服务端据此决定能否下发 v2 参数。**老服务端不认识这些字段，只会忽略，不影响现有功能**；反之老探针不认识 v2 参数会静默按默认值执行，所以服务端必须先看能力再下发。

| 特性 | 含义 |
| :--- | :--- |
| `probe.dns.v2` | 指定 DNS 服务器、ANY 查询、结构化记录（`type/name/value/ttl/priority`） |
| `probe.ping.v2` | 逐包明细（`seq/rtt_ms/ttl`）与标准差（`stddev_ms`） |
| `probe.http.v2` | `method`/`headers`/`cookie`/`dns_server`/`insecure`/跳转控制/`download_bytes`/全量响应头，以及阶段互斥计时（`phases_exclusive`，按 HTTP/1.1 测量） |
| `probe.mtr.v1` | MTR 逐跳统计（`kind=mtr`，v1 仅 ICMP）；**只有平台实现且本机原始 ICMP 套接字可用时才上报**（非特权 ICMP 不算），否则服务端不下发 |

`-diag` 与启动日志都会打印当前二进制上报的能力列表。

**DNS v2 说明**：任务带 `dns.server` 时才走直连模式，为空则完全沿用系统解析器（行为与旧版本一致；此时即使带了 `dns.record_type` 也不生效，记录类型只看任务的 `query`）。服务器必须是 IP 字面量（如 `8.8.8.8`、`8.8.8.8:53`、`[2001:4860:4860::8888]:53`，域名形式会被拒绝，避免绕过 SSRF 校验）；私有/回环/云元数据地址一律拦截（`-allow-private-probes` 可放行）。默认走 UDP，应答被截断时自动改用 TCP；部分公共 DNS（如 8.8.8.8、223.5.5.5）按 RFC 8482 拒绝 `ANY` 查询，此时应改用具体记录类型。

**超时**：`dns.timeout_ms` 是单次查询的超时，会被夹取到 [1ms, 15000ms]（`15s`），且始终受任务自身超时约束——取值小于任务剩余时间时才生效，否则沿用任务超时；任务被取消时查询立即结束。

**ping v2 说明**：TTL 只在能拿到 IPv4 控制消息时给出（原始套接字 / `CAP_NET_RAW`；Linux 上非特权 `udp4` ping socket 同样可通过 `IP_RECVTTL` 拿到 TTL，不强制要求 root）。拿不到时 `ttl_available=false` 且不报错，属正常降级；IPv6 目标暂不采集 TTL。

**HTTP v2 说明**：`http` 参数为 `null`/缺失时严格走旧路径，结果 JSON 字段与旧版本逐字节一致。带 `http` 对象时**只有确实需要 v2 能力的任务才走 v2**（判定口径与服务端一致：`method` 非 `GET`、`headers`/`cookie`/`dns_server` 非空、`insecure`、`follow_redirect` 显式 `false`、`max_redirects`/`download_bytes` 被设置、`include_headers`、`expect_status`；或任务的 `features` 显式声明 `probe.http.v2`）——只下发了空 `http` 对象（或全是默认值）的任务仍然拿到旧结构，避免老服务端解析新结果失败。参数含义如下。

| 参数 | 默认 | 说明 |
| :--- | :--- | :--- |
| `method` | `GET` | 仅 `GET` / `HEAD` / `POST`（`POST` 为空 body，不下发请求体） |
| `headers` | — | 自定义请求头，最多 32 条、名称+值合计最多 8KB；名称必须是 RFC 7230 token，值不得含换行等控制字符 |
| `cookie` | — | 写入 `Cookie` 请求头，最多 4KB |
| `dns_server` | 系统解析器 | 必须是 IP 字面量（如 `1.1.1.1:53`），用于解析目标主机；服务器地址与解析结果都要过 SSRF 校验 |
| `insecure` | `false` | 跳过证书链/主机名校验（仍采集证书信息）；仅用于诊断自签站点 |
| `follow_redirect` | `true` | 显式 `false` 时不跟随跳转：`status` 保留 3xx、`redirects=0` |
| `max_redirects` | `5` | 最多跳转次数（`0` 视为未设置），夹取到 10；上限为 N 时恰好允许 N 次跳转（共 N+1 个请求），第 N+1 次跳转在发请求之前即被拒绝 |
| `download_bytes` | 1MB | 下载上限，夹取到 10MB；读够即停并标 `download.truncated=true` |
| `include_headers` | `false` | 输出全量响应头（`headers[{name,value}]`，按名称排序；`set-cookie`、`authorization`、`proxy-authorization`、`www-authenticate`、`x-api-key`、`x-auth-token` 及名称含 `token`/`secret`/`session` 的头只保留存在性、值脱敏为 `***`） |
| `expect_status` | — | 期望状态码列表；给出时结果带 `status_match` 布尔 |

**请求头限制**：`Host`、`Content-Length`、`Transfer-Encoding`、`Connection`、`Keep-Alive`、`Proxy-*`、`TE`、`Trailer`、`Upgrade`、`Expect` 不允许覆盖（逐跳头与由传输层决定语义的头），否则直接报错；`Cookie` 请用独立参数 `cookie` 设置。

**阶段互斥计时**：结果里的 `phases_exclusive=true` 表示 `timings` 各段首尾相接、互不重叠，`dns + connect + tls + ttfb + redirect + download == total`（各段先钳位为非负再对齐，总和与 `total` 严格相等；对正常时钟误差不超过 ±2ms）。各段口径：`dns` 请求开始→首跳解析结束（目标本身是 IP 字面量时为 0），`connect` 解析结束→TCP 建连完成，`tls` 建连完成→握手完成（明文为 0），`ttfb` 建连/握手完成→首个响应字节，`redirect` 首跳首个字节→最终响应首个字节（含所有跳转的解析/建连/握手，无跳转时为 0），`download` 最终响应首个字节→读取结束。

**HTTP 协议**：v2 拨测统一按 **HTTP/1.1** 测量——传输层显式关闭 HTTP/2（`TLSNextProto` 置空 map）并把 ALPN 固定为 `http/1.1`，因此 `protocol` 字段恒为 `HTTP/1.1`（服务器支持 h2 也一样）。原因是 h2 的流控、多路复用与连接复用会让「一次探测 = 一次握手 + 一次响应」的阶段互斥计时失真。旧路径仍按真实协商结果输出 `proto`。

**DNS 解析（`dns_server`）**：查询走与 dns 探针相同的实现（报文身份校验：ID/QR/OpCode/问题段）。目标主机**优先 A 记录**，拿不到再查 AAAA；应答只给 CNAME 时**仅跟随一层**再查一次（不递归展开整条链），因此多级 CNAME 的目标可能解析失败——此时应改用系统解析器（不传 `dns_server`）。查询耗时计入 `timings.dns`，并**占用任务自身超时**：DNS 很慢时会挤占后续建连/下载的可用时间，任务超时即整体失败。

旧路径里 httptrace 与自定义 Dialer 两处都记录 DNS 的隐患在 v2 中已消除：解析耗时只由 Dialer 记录（可走指定的 DNS 服务器），建连耗时也只由 Dialer 对真实目标拨号记录——httptrace 的 `ConnectStart/ConnectDone` 挂在同一个 ctx 上，会被 DNS 查询自身的 UDP 拨号触发，混用会把建连算成 0。

**下载与压缩**：v2 关闭 HTTP 自动 gzip 解压（也不自动发送 `Accept-Encoding`），`download.bytes`/`bps` 反映线上传输字节；需要解压内容时由服务端自行处理。带 `Content-Encoding` 的响应不生成 `body_snippet`（避免乱码），其余情况取正文前 8KB 折叠为 120 字摘要。

**SSRF 与安全**：首跳与每一跳跳转目标都要过拦截——URL 里的字面 IP 在发请求前校验，域名在自定义 Dialer 解析后按 IP 校验（解析结果里只要有一条私网/云元数据地址就整次拒绝，因此 DNS 重绑定没有可乘之机）；不允许跳转到非 `http(s)` 协议（`https`→`http` 降级允许）；**带用户名/密码的 URL（含重定向目标）一律拒绝**，结果里的 `url`/`final_url` 输出前也会去掉 userinfo。禁用环境代理（`HTTP_PROXY`/`HTTPS_PROXY` 不生效）。响应头上限 256KB，超大响应头直接报错。

**v2 结果字段**（snake_case，新字段只在 v2 路径出现）：`kind`、`url`、`final_url`、`method`、`status`、`status_text`、`status_match`、`server_ip`、`protocol`（恒为 `HTTP/1.1`）、`tls`、`tls_version`、`cert_issuer`、`cert_expiry`、`cert_days_remaining`、`phases_exclusive`、`timings{dns,connect,tls,ttfb,redirect,download,total}`、`download{bytes,ms,bps,truncated}`、`redirects`、`headers[{name,value}]`、`body_snippet`；旧路径仍为 `url/status/status_text/remote_ip/tls/cert_expiry/redirects/dns_ms/connect_ms/tls_ms/ttfb_ms/total_ms/body_snippet/proto/tls_version/cert_issuer/headers`。

**升级顺序**：新探针（本版）会产出 v2 结构，需要配套的新服务端才能完整解析与展示。**先升级服务端、再升级探针**：服务端按能力协商（`probe.http.v2`）决定是否下发 v2 参数，老服务端既不下发 v2 参数、新探针也不会误走 v2（空参数继续走旧结构），因此顺序错了也不会解析失败，但新探针的 v2 能力要等服务端升级后才用得上。

---

# MTR 逐跳统计（`kind=mtr`）

多轮逐 TTL 探测：第 1..`max_ttl` 跳各发一个 ICMP echo，中间路由器回 **Time Exceeded**、目标回 **Echo Reply**，按跳聚合 sent/recv/丢包与延迟统计（v1 只做 ICMP，TCP/UDP 模式不在本期范围）。

| 参数 | 默认 | 说明 |
| :--- | :--- | :--- |
| `rounds` | `10` | 轮数，夹取到 1–30 |
| `interval_ms` | `1000` | **每轮时间窗**：该轮全部 TTL 探测发出后等待回包的时长，夹取到 200–2000ms（生效下限 500ms；整轮都回包时提前进入下一轮） |
| `max_ttl` | `30` | 最大跳数，夹取到 1–64 |
| `protocol` | `icmp` | 只接受空串或 `icmp`（大小写不敏感）；其它取值（`tcp`/`udp`/…）**直接报错**，不会静默按 ICMP 执行 |

**整体时长**约 `rounds × min(interval_ms, 剩余任务时间)`，始终受任务超时约束，任务取消即立刻停止（已发出的探测照实计数，未发出的不计为丢包；取消发生在发包阶段、`send` 因套接字被关闭而失败时，同样返回已聚合的部分结果而不是错误）。因此 `rounds` 回传的是**实际执行轮数**，可能小于请求值。

**发包节奏**：同一轮的各 TTL 探测连续发出，相邻两包间隔约 **2ms**（`mtrSendPacing`），把突发铺开以降低对沿途设备与本机 ICMP 限速的瞬时压力；这段间隔从该轮时间窗里扣除，因此总时长不变。

**权限与 Socket 选择**：MTR 的价值全在 Time Exceeded，而 Linux 的非特权 ICMP（`udp4`/`udp6` "ping" socket）只会把 Echo Reply 交付用户态（时间超时报文进内核错误队列，`x/net/icmp` 读不到）。因此**原始套接字（需要 `CAP_NET_RAW` / root）是完整能力的唯一实现**，非特权 socket 只保留给本地 CLI 诊断：

- **服务端任务（严格）**：任务到达时若原始套接字创建失败，直接返回明确中文错误（提示 `CAP_NET_RAW` / root 与 `mnagent -diag`），**绝不静默降级**——降级后中间跳恒为丢包，却仍声称是完整的逐跳结果。这类探针也不会被选中，因为 `probe.mtr.v1` 只在原始套接字可用时上报。
- **本地 CLI（允许降级）**：`mnagent -probe-target 8.8.8.8 -probe-kind mtr` 在无原始套接字权限时以非特权模式运行，并在标题下打印「本机无原始 ICMP 套接字权限：以非特权模式运行，中间跳不可见（仅目标跳可测）」，结果会如实体现为中间跳 `loss_pct=100`、仅目标跳有延迟。
- 两种套接字都创建失败时同样给出明确文案（提示 `CAP_NET_RAW` 或 `net.ipv4.ping_group_range`，并建议 `mnagent -diag` 检查）。

`-diag` 的「MTR 逐跳」一行区分三态：🟢 原始套接字正常（已上报 `probe.mtr.v1`）、🟡 仅目标跳可见（无原始套接字权限，不上报能力，仅本地 CLI 可降级）、⚪️ 不可用（平台或权限都不支持）。

**平台支持矩阵**：

| 平台 | 支持情况 | 上报 `probe.mtr.v1` | 说明 |
| :--- | :--- | :--- | :--- |
| Linux | ✅ 完整 | 原始 ICMP 套接字可用时 | 安装脚本生成的 systemd 单元带 `AmbientCapabilities=CAP_NET_RAW`，正常安装即满足；无该权限时不上报，服务端不下发，本地 CLI 仍可降级验证（仅目标跳） |
| macOS | ✅ 完整（推断） | 原始 ICMP 套接字可用时 | 同一套原始套接字代码；`x/net/icmp` 在该平台自动剥掉 IP 头（`IP_STRIPHDR`），解析口径与 Linux 一致 |
| Windows | ❌ 暂不支持 | ❌ 从不上报 | 返回「当前平台暂不支持 MTR」 |
| 其它 | ❌ 暂不支持 | ❌ 从不上报 | 同上 |

**能力上报与完整能力一致**：启动时只探测**原始** ICMP 套接字能否创建（平台还需在支持列表内），可用才上报 `probe.mtr.v1`；非特权 ICMP 可用但原始套接字不可用时**不上报**（否则服务端会下发只产出「只有目标跳」的任务）。

**SSRF 与安全**：与 ping/trace 同口径——目标先解析为 IP，再按私网/回环/链路本地/CGNAT/云元数据段拦截（`-allow-private-probes` 可放行）；所有探测都发往这个已校验的 IP，跳 IP 只来自 ICMP 报文的来源地址。

**噪声过滤**：每个探测的序号编码「轮次 + TTL」（`seq = round*max_ttl + ttl`），因此乱序回包精确归属、**迟到包**（上一轮 seq）与**重复回包**（同一轮同一跳）都被丢弃，不会虚增 recv；原始套接字会读到全机 ICMP，回包还要过「目标 IP + 随机 echo ID + 载荷 cookie」三重校验，Time Exceeded 再校验内嵌原始报文的目标地址、内嵌类型（echo request）与内嵌 ID（引用长度足够时还会比对内嵌 echo 载荷 cookie；只引用 8 字节 ICMP 头时降级为 ID 校验）。目标在 ttl=X 回包后，本轮越过 X 的探测（它们同样到达目标）与后续轮次的更高 TTL 一律不再计入。

**并发隔离**：echo ID 由进程内分配器统一分配（随机起点 + 原子计数器 + 占用登记，结束时释放），轻任务并发（8）下各 MTR 任务的 ID 互不重复；即使 ID 空间只有 16 位、或走非特权路径（内核会改写 ID，只能靠载荷 cookie 区分），也不会出现两个任务互相串包。

**结果字段**（snake_case，`kind=mtr`）：

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `kind` | string | 恒为 `mtr` |
| `target` | string | 任务下发的目标原文 |
| `resolved_ip` | string | 实际探测的 IP |
| `protocol` | string | 恒为 `icmp` |
| `rounds` | int | **实际执行**轮数（受任务超时约束） |
| `max_ttl` | int | 请求的最大跳数（目标提前到达时 `hops` 会更短） |
| `reached` | bool | 是否收到目标自己的 Echo Reply |
| `hops` | array | 逐跳统计，按 `ttl` 升序；从未发出探测的跳不出现 |
| `hops[].ttl` | int | 跳数（1 起） |
| `hops[].ip` | string | 该跳出现次数最多的来源地址；**无响应时为 `""`** |
| `hops[].alt_ips` | string[] | 同跳其它来源地址（ECMP/多路径），仅在存在时出现，按地址排序 |
| `hops[].sent` | int | 该跳实际发出的探测次数（≤ `rounds`） |
| `hops[].recv` | int | 该跳实际收到的回包次数（每轮最多计 1 次） |
| `hops[].loss_pct` | float | 丢包率百分比，保留 2 位小数 |
| `hops[].last_ms` | float | 最近一次成功回包的 RTT（毫秒，保留 3 位）；无响应为 `0` |
| `hops[].avg_ms` | float | 平均 RTT（毫秒） |
| `hops[].best_ms` | float | 最小 RTT（毫秒） |
| `hops[].worst_ms` | float | 最大 RTT（毫秒） |
| `hops[].stddev_ms` | float | RTT 总体标准差（÷n，与 ping 口径一致） |

无响应跳固定为 `ip=""`、`recv=0`、`loss_pct=100`，其余毫秒字段为 `0`。

本地可直接验证（有权限时）：

```sh
mnagent -probe-target 8.8.8.8 -probe-kind mtr
```

---
