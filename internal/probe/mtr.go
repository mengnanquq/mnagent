package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/mengnanquq/mnagent/internal/model"
)

// MTR 探针（对标阿里云拨测 C1，v1 只做 ICMP，见 backend-plan §C1 与决策 D4）。
//
// 每轮对 TTL 1..max_ttl 各发一个 ICMP echo：中间路由器回 Time Exceeded，
// 目标回 Echo Reply；按 TTL 聚合 sent/recv/丢包/延迟统计，目标回包后不再往
// 更高的 TTL 发探测。
//
// 实现要点：
//   - 序号（seq）编码「轮次 + TTL」（seq = round*max_ttl + ttl），因此乱序回包
//     可以精确还原到跳与轮，迟到包（上一轮的 seq）也能被识别并丢弃；
//   - 每次探测使用随机 16 位 echo ID（原始套接字可控）+ 随机载荷 cookie，
//     避免把同机其它 ping/mtr 进程的报文算进结果；
//   - 原始套接字能读到全机 ICMP，Time Exceeded 的内嵌原始报文按「目标地址 +
//     echo ID + 内嵌类型」三重校验，绝不按时间先后猜跳。
const (
	// 参数默认值与夹取区间（服务端已校验，探针侧再夹一次防异常参数）。
	mtrDefaultRounds   = 10
	mtrMaxRounds       = 30
	mtrDefaultInterval = 1000 // 毫秒
	mtrMinIntervalMS   = 200
	mtrMaxIntervalMS   = 2000
	mtrDefaultMaxTTL   = 30
	mtrMaxMaxTTL       = 64

	// mtrMinWindow 是单轮等待回包的最小时间窗：interval_ms 语义是「每轮时间窗」，
	// 过小的窗口会让远跳全部记为丢包，因此给一个下限。
	mtrMinWindow = 500 * time.Millisecond
	// mtrMinRoundBudget 是启动新一轮所需的最小剩余时间，避免为半轮白白多发探测。
	mtrMinRoundBudget = 100 * time.Millisecond
	// mtrSendPacing 是同一轮相邻两个探测的间隔：把突发铺开可以降低对沿途设备与
	// 本机 ICMP 限速的瞬时压力。它仍从该轮时间窗里扣除，因此总时长不变。
	mtrSendPacing = 2 * time.Millisecond

	mtrPayloadSize = 32
	mtrReadBufSize = 1500
)

// errMTRUnsupportedPlatform 是本平台未实现 MTR 时的固定文案。
var errMTRUnsupportedPlatform = errors.New("当前平台暂不支持 MTR（v1 仅支持 Linux、macOS）")

// MTRReport 是 MTR 探针的结构化结果（字段 snake_case，服务端据此解析）。
type MTRReport struct {
	Kind       string   `json:"kind"`        // 恒为 "mtr"
	Target     string   `json:"target"`      // 任务下发的目标原文
	ResolvedIP string   `json:"resolved_ip"` // 实际探测的 IP
	Protocol   string   `json:"protocol"`    // 恒为 "icmp"
	Rounds     int      `json:"rounds"`      // 实际执行的轮数（受任务超时约束，可能小于请求值）
	MaxTTL     int      `json:"max_ttl"`     // 请求的最大跳数
	Reached    bool     `json:"reached"`     // 是否收到目标自己的 Echo Reply
	Hops       []MTRHop `json:"hops"`        // 逐跳统计；无响应的跳 ip="" 且 recv=0
}

// MTRHop 是单跳的聚合统计。
type MTRHop struct {
	TTL      int      `json:"ttl"`
	IP       string   `json:"ip"`                // 出现次数最多的来源地址，无响应时为空串
	AltIPs   []string `json:"alt_ips,omitempty"` // 同跳的其它来源地址（ECMP/多路径）
	Sent     int      `json:"sent"`
	Recv     int      `json:"recv"`
	LossPct  float64  `json:"loss_pct"`
	LastMs   float64  `json:"last_ms"`
	AvgMs    float64  `json:"avg_ms"`
	BestMs   float64  `json:"best_ms"`
	WorstMs  float64  `json:"worst_ms"`
	StddevMs float64  `json:"stddev_ms"`
}

// mtrParams 是校验/夹取后的 MTR 参数。
type mtrParams struct {
	rounds   int
	interval time.Duration
	maxTTL   int
}

// normalizeMTRParams 校验并夹取 MTR 参数。
//
// protocol 只接受空串或 "icmp"（大小写不敏感）：MTR v1 只有 ICMP 模式，
// 悄悄按 icmp 执行会让服务端与用户误以为跑的是 TCP/UDP 模式，因此明确报错。
// 数值参数按区间夹取（与 ping 的 count、http v2 的参数口径一致）。
func normalizeMTRParams(opts *model.MTROptions) (mtrParams, error) {
	params := mtrParams{
		rounds:   mtrDefaultRounds,
		interval: mtrDefaultInterval * time.Millisecond,
		maxTTL:   mtrDefaultMaxTTL,
	}
	if opts == nil {
		return params, nil
	}
	if protocol := strings.ToLower(strings.TrimSpace(opts.Protocol)); protocol != "" && protocol != "icmp" {
		return mtrParams{}, fmt.Errorf("mtr 参数错误：protocol 仅支持 icmp（收到 %q）", opts.Protocol)
	}
	if opts.Rounds > 0 {
		params.rounds = opts.Rounds
		if params.rounds > mtrMaxRounds {
			params.rounds = mtrMaxRounds
		}
	}
	if opts.IntervalMS > 0 {
		ms := opts.IntervalMS
		if ms < mtrMinIntervalMS {
			ms = mtrMinIntervalMS
		}
		if ms > mtrMaxIntervalMS {
			ms = mtrMaxIntervalMS
		}
		params.interval = time.Duration(ms) * time.Millisecond
	}
	if opts.MaxTTL > 0 {
		params.maxTTL = opts.MaxTTL
		if params.maxTTL > mtrMaxMaxTTL {
			params.maxTTL = mtrMaxMaxTTL
		}
	}
	return params, nil
}

// MTRProbe 执行一次 ICMP MTR 探测（服务端任务路径）。
//
// 服务端任务**必须**走原始 ICMP 套接字：能力只在本机原始套接字可用时才上报
// probe.mtr.v1，因此任务到达时若原始套接字不可用，直接返回明确中文错误，
// 绝不静默降级——降级后中间跳恒为丢包，却仍声称是完整的逐跳结果。
// （本地 CLI 诊断走 RunProbeLocal → mtrProbe(..., allowFallback=true)。）
//
// 与 ping/trace 同口径的 SSRF 拦截：目标解析出的 IP 落在私网/回环/云元数据段时，
// 未开启 -allow-private-probes 一律拒绝。
func MTRProbe(ctx context.Context, job model.Job, allowPrivate bool) (MTRReport, error) {
	return mtrProbe(ctx, job, allowPrivate, false)
}

// mtrProbe 是 MTR 的内部实现。
//
// allowFallback 只允许本地 CLI 诊断路径为 true：原始套接字不可用时降级到非特权
// ping socket，此时内核只把 Echo Reply 交给用户态，中间跳收不到 Time Exceeded
// （D4/R6 记录的硬限制），结果会如实体现为中间跳丢包、只有目标跳有延迟。
func mtrProbe(ctx context.Context, job model.Job, allowPrivate, allowFallback bool) (MTRReport, error) {
	target := strings.TrimSpace(job.Target)
	report := MTRReport{Kind: KindMTR, Target: target, Protocol: "icmp", Hops: []MTRHop{}}

	params, err := normalizeMTRParams(job.MTR)
	if err != nil {
		return report, err
	}
	report.MaxTTL = params.maxTTL
	if !mtrPlatformSupported() {
		return report, errMTRUnsupportedPlatform
	}
	if target == "" {
		return report, errors.New("mtr 目标不能为空")
	}

	resolved, ip, ipv6, err := resolveEchoTarget(ctx, target)
	if err != nil {
		return report, err
	}
	if !allowPrivate && IsBlockedProbeIP(ip) {
		return report, fmt.Errorf("安全策略拦截：禁止探测私有或云元数据地址 (%s)", ip.String())
	}
	report.ResolvedIP = resolved

	// echo ID 由进程内分配器保证不重复：并发 MTR 共用原始套接字读到全机 ICMP，
	// ID 碰撞会让两个任务互相串包。
	runID, err := mtrIDs.acquire()
	if err != nil {
		return report, err
	}
	defer mtrIDs.release(runID)
	// 随机载荷同时充当 cookie：非特权 ping socket 的回包 ID 由内核改写，
	// 只能靠 seq + 载荷内容确认归属。
	payload := make([]byte, mtrPayloadSize)
	if _, err := rand.Read(payload[:8]); err != nil {
		return report, fmt.Errorf("生成 MTR 随机载荷失败：%w", err)
	}

	conn, udp, err := openMTRRunConn(ipv6, allowFallback)
	if err != nil {
		return report, err
	}
	mc := newMTRPacketConn(conn, ip, ipv6, udp, runID)
	defer mc.close()

	// 取消时立刻关套接字，避免阻塞在 ReadFrom 上等满时间窗。
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = mc.close()
		case <-stopWatch:
		}
	}()
	defer close(stopWatch)

	return runMTR(ctx, report, params, mc, ip, ipv6, udp, runID, payload)
}

// ---------- 套接字 ----------

// openMTRRunConn 打开 MTR 运行用的 ICMP 套接字。
//
// 顺序是「原始套接字 → 非特权 ping socket」，与 ping 的正相反，原因见文件头：
// MTR 的价值全在 Time Exceeded，而 Linux 的非特权 ping socket 只会把 Echo Reply
// 交付用户态（时间超时报文进内核错误队列，x/net/icmp 读不到）。
// 只有 allowFallback（本地 CLI 诊断）才允许退到非特权 socket；服务端任务直接报错。
func openMTRRunConn(isV6 bool, allowFallback bool) (*icmp.PacketConn, bool, error) {
	networks := mtrRawNetworks(isV6)
	if allowFallback {
		networks = append(append([]string{}, networks...), mtrUDPNetworks(isV6)...)
	}
	conn, udp, err := openMTRConn(networks)
	if err != nil {
		if allowFallback {
			return nil, false, fmt.Errorf("无法创建 ICMP 套接字：%w（原始套接字需要 CAP_NET_RAW / root；"+
				"非特权 ICMP 需要 net.ipv4.ping_group_range；可执行 mnagent -diag 检查）", err)
		}
		return nil, false, fmt.Errorf("无法创建原始 ICMP 套接字：%w（MTR 需要 CAP_NET_RAW 或 root 才能接收 "+
			"Time Exceeded；可执行 mnagent -diag 检查，或本地用 mnagent -probe-kind mtr 以非特权模式验证）", err)
	}
	return conn, udp, nil
}

// openMTRConn 按给定顺序尝试创建 ICMP 套接字，返回是否为非特权（udp）套接字。
func openMTRConn(networks []string) (*icmp.PacketConn, bool, error) {
	var errs []string
	for _, network := range networks {
		conn, err := icmp.ListenPacket(network, "")
		if err == nil {
			return conn, strings.HasPrefix(network, "udp"), nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", network, err))
	}
	return nil, false, errors.New(strings.Join(errs, "；"))
}

// mtrRawNetworks 返回原始 ICMP 套接字候选（能收到 Time Exceeded）。
func mtrRawNetworks(isV6 bool) []string {
	if isV6 {
		return []string{"ip6:ipv6-icmp"}
	}
	return []string{"ip4:icmp"}
}

// mtrUDPNetworks 返回非特权 ping socket 候选（只能收到 Echo Reply）。
func mtrUDPNetworks(isV6 bool) []string {
	if isV6 {
		return []string{"udp6"}
	}
	return []string{"udp4"}
}

// mtrConn 是 MTR 循环依赖的最小连接接口，抽出来便于用假连接做单测。
type mtrConn interface {
	// send 发送一个 TTL 为 ttl、序号为 seq 的 echo 请求。
	send(ttl, seq int, payload []byte) error
	// recv 读取一个 ICMP 报文，返回来源地址。
	recv(buf []byte) (int, net.IP, error)
	setReadDeadline(t time.Time) error
	close() error
}

// mtrPacketConn 是 mtrConn 的真实实现：逐包设置 TTL/Hop Limit 并收发 ICMP。
type mtrPacketConn struct {
	conn  *icmp.PacketConn
	p4    *ipv4.PacketConn
	p6    *ipv6.PacketConn
	ip    net.IP
	isV6  bool
	udp   bool // 非特权 ping socket：目标地址用 *net.UDPAddr、ID 由内核改写
	runID int  // 原始套接字下自选的 echo ID
}

func newMTRPacketConn(conn *icmp.PacketConn, ip net.IP, isV6, udp bool, runID int) *mtrPacketConn {
	c := &mtrPacketConn{conn: conn, ip: ip, isV6: isV6, udp: udp, runID: runID}
	if isV6 {
		c.p6 = conn.IPv6PacketConn()
	} else {
		c.p4 = conn.IPv4PacketConn()
	}
	return c
}

func (c *mtrPacketConn) send(ttl, seq int, payload []byte) error {
	// TTL 必须逐包设置：原始 ICMP 套接字同样支持 IP_TTL，这是逐跳探测的前提。
	if c.isV6 {
		if c.p6 == nil {
			return errors.New("当前平台无法设置 IPv6 跳数（Hop Limit）")
		}
		if err := c.p6.SetHopLimit(ttl); err != nil {
			return fmt.Errorf("设置 IPv6 跳数失败：%w", err)
		}
	} else {
		if c.p4 == nil {
			return errors.New("当前平台无法设置 IPv4 TTL")
		}
		if err := c.p4.SetTTL(ttl); err != nil {
			return fmt.Errorf("设置 IPv4 TTL 失败：%w", err)
		}
	}
	var typ icmp.Type = ipv4.ICMPTypeEcho
	if c.isV6 {
		typ = ipv6.ICMPTypeEchoRequest
	}
	data, err := (&icmp.Message{Type: typ, Body: &icmp.Echo{
		ID:   c.runID,
		Seq:  seq,
		Data: payload,
	}}).Marshal(nil)
	if err != nil {
		return err
	}
	if c.udp {
		_, err = c.conn.WriteTo(data, &net.UDPAddr{IP: c.ip})
	} else {
		_, err = c.conn.WriteTo(data, &net.IPAddr{IP: c.ip})
	}
	return err
}

func (c *mtrPacketConn) recv(buf []byte) (int, net.IP, error) {
	n, addr, err := c.conn.ReadFrom(buf)
	if err != nil {
		return 0, nil, err
	}
	switch a := addr.(type) {
	case *net.IPAddr:
		return n, a.IP, nil
	case *net.UDPAddr:
		return n, a.IP, nil
	}
	return n, nil, nil
}

func (c *mtrPacketConn) setReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

func (c *mtrPacketConn) close() error { return c.conn.Close() }

// ---------- 报文识别 ----------

// mtrClassifier 负责把收到的 ICMP 报文还原成「第几轮、第几跳、来自哪」。
type mtrClassifier struct {
	params  mtrParams
	target  net.IP
	runID   int
	isV6    bool
	udp     bool // 非特权 socket 的 echo ID 由内核分配，不能按 runID 校验
	payload []byte
}

// mtrEvent 是一条可归属的回包。reached 表示目标自己的 Echo Reply。
type mtrEvent struct {
	ttl     int
	round   int
	from    net.IP
	reached bool
}

// classify 判断报文是否属于本次探测，并解析出跳/轮/来源。
//
// 过滤规则（对应「乱序、重复、迟到、同机其它进程」四类噪声）：
//   - Echo Reply：必须来自目标 IP、seq 能还原到本参数区间、载荷 cookie 匹配，
//     原始套接字下还要求 echo ID 等于本次随机 ID；
//   - Time Exceeded：内嵌原始报文的目标地址必须等于目标 IP、内嵌类型必须是
//     echo request、内嵌 ID（原始套接字）必须等于本次随机 ID，来源地址才是跳 IP。
func (c mtrClassifier) classify(data []byte, src net.IP) (mtrEvent, bool) {
	proto := 1
	if c.isV6 {
		proto = 58
	}
	message, err := icmp.ParseMessage(proto, data)
	if err != nil {
		return mtrEvent{}, false
	}
	switch body := message.Body.(type) {
	case *icmp.Echo:
		if message.Type != c.echoReplyType() {
			return mtrEvent{}, false
		}
		if !c.udp && body.ID != c.runID {
			return mtrEvent{}, false
		}
		if len(c.payload) > 0 && !bytes.Equal(body.Data, c.payload) {
			return mtrEvent{}, false
		}
		if !mtrSameIP(src, c.target) {
			return mtrEvent{}, false
		}
		return c.eventFromSeq(body.Seq, src, true)
	case *icmp.TimeExceeded:
		if message.Type != c.timeExceededType() {
			return mtrEvent{}, false
		}
		inner, dst, ok := c.quotedEcho(body.Data)
		if !ok || !mtrSameIP(dst, c.target) {
			return mtrEvent{}, false
		}
		if inner[0] != c.quotedEchoType() {
			return mtrEvent{}, false
		}
		// 原始套接字下 echo ID 是自己设置的，必须匹配（含 IPv6）。
		if !c.udp && int(binary.BigEndian.Uint16(inner[4:6])) != c.runID {
			return mtrEvent{}, false
		}
		// 引用报文带上了 echo 载荷时（部分路由器会多引用几十字节）再做一次 cookie
		// 校验；只引用 8 字节头时无法校验载荷，降级为上面的 ID 校验
		// （非特权 socket 的 ID 由内核改写，此时只能依赖目标地址 + seq + 来源）。
		if !c.quotedPayloadMatches(inner[8:]) {
			return mtrEvent{}, false
		}
		return c.eventFromSeq(int(binary.BigEndian.Uint16(inner[6:8])), src, false)
	default:
		return mtrEvent{}, false
	}
}

func (c mtrClassifier) echoReplyType() icmp.Type {
	if c.isV6 {
		return ipv6.ICMPTypeEchoReply
	}
	return ipv4.ICMPTypeEchoReply
}

func (c mtrClassifier) timeExceededType() icmp.Type {
	if c.isV6 {
		return ipv6.ICMPTypeTimeExceeded
	}
	return ipv4.ICMPTypeTimeExceeded
}

func (c mtrClassifier) quotedEchoType() byte {
	if c.isV6 {
		return byte(ipv6.ICMPTypeEchoRequest)
	}
	return byte(ipv4.ICMPTypeEcho)
}

// eventFromSeq 把 echo 序号还原成 (轮次, TTL)；越界的序号说明不是本次探测。
func (c mtrClassifier) eventFromSeq(seq int, from net.IP, reached bool) (mtrEvent, bool) {
	ttl, round, ok := c.decodeSeq(seq)
	if !ok {
		return mtrEvent{}, false
	}
	return mtrEvent{ttl: ttl, round: round, from: from, reached: reached}, true
}

// decodeSeq 把「轮次 + TTL」编码的序号还原。
func (c mtrClassifier) decodeSeq(seq int) (ttl, round int, ok bool) {
	if seq <= 0 || c.params.maxTTL <= 0 || c.params.rounds <= 0 {
		return 0, 0, false
	}
	ttl = (seq-1)%c.params.maxTTL + 1
	round = (seq - 1) / c.params.maxTTL
	if round >= c.params.rounds {
		return 0, 0, false
	}
	return ttl, round, true
}

// quotedEcho 从 Time Exceeded 的原始数据报里取出目标地址与内嵌的 ICMP echo 头。
//
// 返回值 inner 是原始数据报 IP 头之后的部分：前 8 字节是内嵌 ICMP 头
// （type/code/checksum/ID/seq），之后可能还有路由器多引用的 echo 载荷
// （RFC 792 至少引用 8 字节，Linux/多数路由器只引用这么多）。
// 只接受「目标地址 + 8 字节 echo 头」都在的最小引用。
func (c mtrClassifier) quotedEcho(data []byte) (inner []byte, dst net.IP, ok bool) {
	if c.isV6 {
		const v6HeaderLen = 40
		if len(data) < v6HeaderLen+8 || data[0]>>4 != 6 || data[6] != 58 {
			return nil, nil, false
		}
		// 只处理紧跟在 IPv6 基本头后的 ICMPv6（带扩展头的情况按不可识别丢弃）。
		return data[v6HeaderLen:], net.IP(append([]byte(nil), data[24:40]...)), true
	}
	if len(data) < 20+8 || data[0]>>4 != 4 {
		return nil, nil, false
	}
	headerLen := int(data[0]&0x0f) << 2
	if headerLen < 20 || len(data) < headerLen+8 || data[9] != 1 {
		return nil, nil, false
	}
	return data[headerLen:], net.IP(append([]byte(nil), data[16:20]...)), true
}

// quotedPayloadMatches 校验 Time Exceeded 引用的 echo 载荷是否属于本次探测。
//
// 只引用 8 字节 ICMP 头（RFC 792 的最小引用，最常见）时无从校验，按「不可判定」
// 放行、由调用方的 ID 校验兜底；引用长度足够时按前缀严格比对——这样即使同机
// 另一个 mtr 恰好用了同一 ID（理论上不会，但 ID 空间只有 16 位），也不会串包。
func (c mtrClassifier) quotedPayloadMatches(quoted []byte) bool {
	if len(c.payload) == 0 || len(quoted) < len(c.payload) {
		return true
	}
	return bytes.Equal(quoted[:len(c.payload)], c.payload)
}

// mtrSameIP 判断两个地址是否为同一目标（兼容 4/16 字节表示）。
func mtrSameIP(a, b net.IP) bool {
	return a != nil && b != nil && a.Equal(b)
}

// mtrSeq 生成「轮次 + TTL」编码的 echo 序号，取值区间 [1, rounds*maxTTL]。
func mtrSeq(maxTTL, round, ttl int) int { return round*maxTTL + ttl }

// ---------- 探测循环 ----------

// runMTR 执行多轮逐跳探测并聚合统计。
// 取消（ctx 结束）或任务超时只让结果变小，不作为错误返回。
func runMTR(ctx context.Context, report MTRReport, params mtrParams, conn mtrConn, target net.IP,
	isV6, udp bool, runID int, payload []byte) (MTRReport, error) {
	classifier := mtrClassifier{params: params, target: target, runID: runID, isV6: isV6, udp: udp, payload: payload}
	agg := newMTRAgg()
	buf := make([]byte, mtrReadBufSize)
	currentMaxTTL := params.maxTTL
	rounds := 0

	for round := 0; round < params.rounds; round++ {
		if ctx.Err() != nil {
			break
		}
		window := params.interval
		if window < mtrMinWindow {
			window = mtrMinWindow
		}
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining < mtrMinRoundBudget {
				break
			}
			if remaining < window {
				window = remaining
			}
		}
		deadline := time.Now().Add(window)

		// 1) 本轮把 1..currentMaxTTL 的探测连续发完（相邻包间隔 mtrSendPacing，
		// 把突发铺开）：逐跳等待会让 30 跳 × 10 轮轻易超过任务超时，
		// 发送后用 seq 还原归属是 MTR 的常规做法。间隔从本轮时间窗里扣除。
		sentTTLs := make([]int, 0, currentMaxTTL)
		sendAt := make(map[int]time.Time, currentMaxTTL)
		for ttl := 1; ttl <= currentMaxTTL; ttl++ {
			if ctx.Err() != nil {
				break
			}
			if err := conn.send(ttl, mtrSeq(params.maxTTL, round, ttl), payload); err != nil {
				// 取消/超时会关闭套接字，正在阻塞的 send 会因此失败：这属于正常终止，
				// 已发出的探测照实计数、未发出的不算丢包（与 docs/capabilities-v2.md 口径一致）。
				// 只有 ctx 仍有效时才是真正的套接字错误。
				if ctx.Err() == nil {
					return report, fmt.Errorf("发送 MTR 探测失败：%w", err)
				}
				break
			}
			sentTTLs = append(sentTTLs, ttl)
			sendAt[ttl] = time.Now()
			if ttl < currentMaxTTL {
				sleepCtx(ctx, mtrSendPacing)
			}
		}
		if ctx.Err() != nil {
			// 取消/超时：不再收包，把本轮已发出的探测记入 sent 后结束。
			for _, ttl := range sentTTLs {
				agg.markSent(ttl)
			}
			rounds++
			break
		}

		// 2) 收集本轮回包。迟到的上一轮报文（round 不匹配）与重复回包直接丢弃。
		type roundEvent struct {
			ttl     int
			from    net.IP
			rttMs   float64
			reached bool
		}
		events := make([]roundEvent, 0, len(sentTTLs))
		pending := make(map[int]bool, len(sentTTLs))
		for _, ttl := range sentTTLs {
			pending[ttl] = true
		}
		reachedTTL := 0
		for len(pending) > 0 && ctx.Err() == nil {
			if err := conn.setReadDeadline(deadline); err != nil {
				break
			}
			n, src, err := conn.recv(buf)
			if err != nil {
				break // 时间窗结束或套接字被取消关闭
			}
			event, ok := classifier.classify(buf[:n], src)
			if !ok || event.round != round || !pending[event.ttl] {
				continue
			}
			delete(pending, event.ttl)
			events = append(events, roundEvent{
				ttl:     event.ttl,
				from:    event.from,
				rttMs:   sinceMs(sendAt[event.ttl]),
				reached: event.reached,
			})
			if event.reached && (reachedTTL == 0 || event.ttl < reachedTTL) {
				reachedTTL = event.ttl
			}
		}

		// 3) 目标已在 ttl=X 回包：更远的探测同样会到达目标，属于无意义重复，
		// 既不计入发送次数也不计入延迟，并把后续轮次的 TTL 上限收到 X。
		limit := currentMaxTTL
		if reachedTTL > 0 {
			limit = reachedTTL
			currentMaxTTL = reachedTTL
			report.Reached = true
		}
		for _, ttl := range sentTTLs {
			if ttl <= limit {
				agg.markSent(ttl)
			}
		}
		for _, event := range events {
			if event.ttl > limit {
				continue
			}
			agg.record(mtrSample{round: round, ttl: event.ttl, from: mtrIPString(event.from), rttMs: event.rttMs})
		}
		rounds++
	}

	report.Rounds = rounds
	report.Hops = agg.hops()
	return report, nil
}

// mtrIPString 把来源地址规范化为字符串（nil 时为空串）。
func mtrIPString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

// mtrIDSpace 是 echo ID 的取值空间（16 位，0 保留不用）。
const mtrIDSpace = 1 << 16

// mtrIDAllocator 为进程内并发的 MTR 探测分配互不重复的 echo ID。
//
// 原始套接字会读到全机 ICMP，回包与 Time Exceeded 都靠 16 位 echo ID 归属；
// 轻任务并发上限为 8，纯随机 ID 存在生日碰撞风险——两个 mtr 抢到同一 ID 时
// 会把对方的回包算进自己的结果（串包）。这里用「随机起点 + 全局原子计数器 +
// 占用登记」保证进程内不重复：分配时跳过已占用 ID，探测结束释放。
type mtrIDAllocator struct {
	mu   sync.Mutex
	used map[int]bool
	next atomic.Uint32
}

func newMTRIDAllocator() *mtrIDAllocator {
	a := &mtrIDAllocator{used: map[int]bool{}}
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err == nil {
		a.next.Store(binary.BigEndian.Uint32(seed[:]))
	}
	return a
}

// mtrIDs 是进程级共享分配器（所有并发 MTR 任务共用）。
var mtrIDs = newMTRIDAllocator()

// acquire 分配一个当前未被占用的 echo ID（1..65535）。
func (a *mtrIDAllocator) acquire() (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for range mtrIDSpace {
		id := int(a.next.Add(1) % mtrIDSpace)
		if id == 0 || a.used[id] {
			continue
		}
		a.used[id] = true
		return id, nil
	}
	return 0, errors.New("MTR 探测标识已耗尽（进程内并发探测过多）")
}

// release 释放探测结束占用的 ID。
func (a *mtrIDAllocator) release(id int) {
	if id == 0 {
		return
	}
	a.mu.Lock()
	delete(a.used, id)
	a.mu.Unlock()
}

// ---------- 聚合统计 ----------

// mtrSample 是一条已归属的回复样本。
type mtrSample struct {
	round int
	ttl   int
	from  string
	rttMs float64
}

// mtrAgg 是按跳聚合的纯数据结构：sent 按实际发出的探测累计，record 对同一
// (ttl, round) 只计一次（重复回复只保留首次，不会被算成两次成功）。
type mtrAgg struct {
	sent map[int]int
	seen map[int]map[int]bool
	rtts map[int][]float64
	last map[int]float64
	ips  map[int]map[string]int
}

func newMTRAgg() *mtrAgg {
	return &mtrAgg{
		sent: map[int]int{},
		seen: map[int]map[int]bool{},
		rtts: map[int][]float64{},
		last: map[int]float64{},
		ips:  map[int]map[string]int{},
	}
}

// markSent 记录某一跳实际发出了一次探测。
func (a *mtrAgg) markSent(ttl int) {
	a.sent[ttl]++
}

// record 记录一次成功回包；同一轮同一跳的重复回包被忽略。
func (a *mtrAgg) record(sample mtrSample) {
	if a.seen[sample.ttl] == nil {
		a.seen[sample.ttl] = map[int]bool{}
	}
	if a.seen[sample.ttl][sample.round] {
		return
	}
	a.seen[sample.ttl][sample.round] = true
	a.rtts[sample.ttl] = append(a.rtts[sample.ttl], sample.rttMs)
	a.last[sample.ttl] = sample.rttMs
	if sample.from != "" {
		if a.ips[sample.ttl] == nil {
			a.ips[sample.ttl] = map[string]int{}
		}
		a.ips[sample.ttl][sample.from]++
	}
}

// hops 产出逐跳统计（按 TTL 升序；从未发出探测的跳不出现）。
func (a *mtrAgg) hops() []MTRHop {
	ttls := make([]int, 0, len(a.sent))
	for ttl, sent := range a.sent {
		if sent > 0 {
			ttls = append(ttls, ttl)
		}
	}
	sort.Ints(ttls)
	hops := make([]MTRHop, 0, len(ttls))
	for _, ttl := range ttls {
		hop := MTRHop{TTL: ttl, Sent: a.sent[ttl], IP: "", Recv: len(a.rtts[ttl])}
		if hop.Sent > 0 {
			hop.LossPct = mtrRound2(float64(hop.Sent-hop.Recv) * 100 / float64(hop.Sent))
		}
		hop.IP, hop.AltIPs = mtrPickIPs(a.ips[ttl])
		if hop.Recv > 0 {
			var sum float64
			best, worst := a.rtts[ttl][0], a.rtts[ttl][0]
			for _, rtt := range a.rtts[ttl] {
				sum += rtt
				if rtt < best {
					best = rtt
				}
				if rtt > worst {
					worst = rtt
				}
			}
			avg := sum / float64(hop.Recv)
			var sqSum float64
			for _, rtt := range a.rtts[ttl] {
				diff := rtt - avg
				sqSum += diff * diff
			}
			hop.AvgMs = mtrRound3(avg)
			hop.BestMs = mtrRound3(best)
			hop.WorstMs = mtrRound3(worst)
			hop.StddevMs = mtrRound3(math.Sqrt(sqSum / float64(hop.Recv)))
			hop.LastMs = mtrRound3(a.last[ttl])
		}
		hops = append(hops, hop)
	}
	return hops
}

// mtrPickIPs 选出本跳的主地址（出现次数最多，次数相同按地址排序保证稳定）与备用地址。
func mtrPickIPs(counts map[string]int) (string, []string) {
	if len(counts) == 0 {
		return "", nil
	}
	ips := make([]string, 0, len(counts))
	for ip := range counts {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		if counts[ips[i]] != counts[ips[j]] {
			return counts[ips[i]] > counts[ips[j]]
		}
		return ips[i] < ips[j]
	})
	return ips[0], ips[1:]
}

// mtrRound2 / mtrRound3 收敛浮点噪声：百分比保留 2 位、毫秒保留 3 位（微秒精度）。
func mtrRound2(v float64) float64 { return math.Round(v*100) / 100 }
func mtrRound3(v float64) float64 { return math.Round(v*1000) / 1000 }

// ---------- 平台能力 ----------

// mtrPlatformSupported 报告本平台是否实现并验证过 MTR。
//
// 只在 Linux 与 macOS 上实现：两者都能用原始 ICMP 套接字收到 Time Exceeded，
// 且交付给用户态的报文不含 IP 头（Darwin 由 x/net/icmp 打开 IP_STRIPHDR）。
// 其它平台（含 Windows）明确返回「当前平台暂不支持 MTR」，也不上报 probe.mtr.v1，
// 避免服务端下发本机根本跑不动或结果无意义的任务。
func mtrPlatformSupported() bool {
	switch runtime.GOOS {
	case "linux", "darwin":
		return true
	default:
		return false
	}
}

// mtrSupportedOnce 在启动时探测一次本机**原始** ICMP 套接字是否可用。
//
// 能力上报必须与「完整能力」一致：非特权 ping socket 虽然能发 echo、能收到目标
// 的 Echo Reply，却收不到 Time Exceeded（中间跳恒为丢包），拿它当可用依据会让
// 无 CAP_NET_RAW 的探针被服务端选中，却只产出「只有目标跳」的假逐跳结果。
// 因此 probe.mtr.v1 只在原始套接字可用时上报；非特权路径仅留给本地 CLI 诊断。
var mtrSupportedOnce = sync.OnceValue(func() bool {
	return mtrRawSocketUsable()
})

// mtrFallbackOnce 探测「原始套接字不可用、但非特权 ICMP 可用」的降级状态，
// 仅供 -diag 提示与本机 CLI 验证，不作为能力上报依据。
var mtrFallbackOnce = sync.OnceValue(func() bool {
	if mtrRawSocketUsable() {
		return false
	}
	conn, udp, err := openMTRConn(mtrUDPNetworks(false))
	if err != nil || !udp {
		return false
	}
	_ = conn.Close()
	return true
})

// mtrRawSocketUsable 探测本机能否创建原始 ICMP 套接字（平台不支持时恒为 false）。
func mtrRawSocketUsable() bool {
	if !mtrPlatformSupported() {
		return false
	}
	conn, udp, err := openMTRConn(mtrRawNetworks(false))
	if err != nil || udp {
		return false
	}
	_ = conn.Close()
	return true
}

// MTRPlatformSupported 报告本平台是否实现并验证过 MTR（当前仅 Linux 与 macOS）。
// 与 MTRSupported 的区别：本函数只看平台，不看本机权限（供 CLI/-diag 区分文案）。
func MTRPlatformSupported() bool {
	return mtrPlatformSupported()
}

// MTRSupported 报告本平台与本机权限是否支持完整 MTR（原始 ICMP 套接字可用）。
// 进程内只探测一次，供能力上报、-diag 与测试共用。
func MTRSupported() bool {
	return mtrSupportedOnce()
}

// MTRFallbackAvailable 报告本机是否只能以非特权模式跑 MTR（原始套接字不可用、
// 但非特权 ICMP 可用）。这类探针不上报 probe.mtr.v1，服务端不会下发 mtr 任务；
// 仅本地 CLI（mnagent -probe-kind mtr）会降级运行，且中间跳不可见。
func MTRFallbackAvailable() bool {
	return mtrFallbackOnce()
}
