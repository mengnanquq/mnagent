package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/mengnanquq/mnagent/internal/model"
)

// ---------- 假连接 ----------

type fakeMTRSend struct {
	ttl int
	seq int
}

type fakeMTRRead struct {
	data []byte
	src  net.IP
	err  error
}

// fakeMTRConn 是 mtrConn 的脚本化替身：发送只记录 (ttl, seq)，读取按脚本顺序返回，
// 脚本耗尽后返回超时（等价于真实套接字的时间窗结束）。
type fakeMTRConn struct {
	sent      []fakeMTRSend
	reads     []fakeMTRRead
	deadlines []time.Time
	closed    bool
	// afterRecv 在成功返回一条报文后调用，用于在确定时点取消 context。
	afterRecv func()
}

func (f *fakeMTRConn) send(ttl, seq int, _ []byte) error {
	f.sent = append(f.sent, fakeMTRSend{ttl: ttl, seq: seq})
	return nil
}

func (f *fakeMTRConn) recv(buf []byte) (int, net.IP, error) {
	if len(f.reads) == 0 {
		return 0, nil, os.ErrDeadlineExceeded
	}
	read := f.reads[0]
	f.reads = f.reads[1:]
	if read.err != nil {
		return 0, nil, read.err
	}
	n := copy(buf, read.data)
	if f.afterRecv != nil {
		f.afterRecv()
	}
	return n, read.src, nil
}

func (f *fakeMTRConn) setReadDeadline(t time.Time) error {
	f.deadlines = append(f.deadlines, t)
	return nil
}

func (f *fakeMTRConn) close() error {
	f.closed = true
	return nil
}

// ---------- 报文构造 ----------

// mtrEchoReplyPacket 构造一个 IPv4 echo reply 报文（载荷与请求一致）。
func mtrEchoReplyPacket(t *testing.T, id, seq int, payload []byte) []byte {
	t.Helper()
	data, err := (&icmp.Message{
		Type: ipv4.ICMPTypeEchoReply,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: payload},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造 echo reply 失败: %v", err)
	}
	return data
}

// mtrTimeExceededPacket 构造 Time Exceeded：内嵌「发往 dst 的 echo 请求」的
// IP 头 + 8 字节 ICMP 头（与真实路由器引用的长度一致）。
func mtrTimeExceededPacket(t *testing.T, id, seq int, dst net.IP) []byte {
	t.Helper()
	inner, err := (&icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("cookie12")},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造内嵌 echo 失败: %v", err)
	}
	quoted := make([]byte, 20, 20+8)
	quoted[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(quoted[2:4], uint16(20+len(inner)))
	quoted[8] = 64
	quoted[9] = 1 // ICMP
	copy(quoted[12:16], net.ParseIP("10.1.2.3").To4())
	copy(quoted[16:20], dst.To4())
	quoted = append(quoted, inner[:8]...)

	data, err := (&icmp.Message{
		Type: ipv4.ICMPTypeTimeExceeded,
		Body: &icmp.TimeExceeded{Data: quoted},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造 time exceeded 失败: %v", err)
	}
	return data
}

// mtrTimeExceededPacketWithPayload 构造把 echo 载荷也引用进去的 Time Exceeded
// （部分路由器会引用超过 8 字节）。quotePayload=false 时退化为只引用 ICMP 头。
func mtrTimeExceededPacketWithPayload(t *testing.T, id, seq int, dst net.IP, payload []byte, quotePayload bool) []byte {
	t.Helper()
	inner, err := (&icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: payload},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造内嵌 echo 失败: %v", err)
	}
	quoted := make([]byte, 20, 20+len(inner))
	quoted[0] = 0x45
	binary.BigEndian.PutUint16(quoted[2:4], uint16(20+len(inner)))
	quoted[8] = 64
	quoted[9] = 1
	copy(quoted[12:16], net.ParseIP("10.1.2.3").To4())
	copy(quoted[16:20], dst.To4())
	if quotePayload {
		quoted = append(quoted, inner...)
	} else {
		quoted = append(quoted, inner[:8]...)
	}
	data, err := (&icmp.Message{
		Type: ipv4.ICMPTypeTimeExceeded,
		Body: &icmp.TimeExceeded{Data: quoted},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造 time exceeded 失败: %v", err)
	}
	return data
}

// mtrEchoReplyV6Packet 构造 ICMPv6 echo reply 报文。
func mtrEchoReplyV6Packet(t *testing.T, id, seq int, payload []byte) []byte {
	t.Helper()
	data, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoReply,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: payload},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造 ICMPv6 echo reply 失败: %v", err)
	}
	return data
}

// mtrTimeExceededV6Packet 构造 ICMPv6 Time Exceeded，内嵌发往 dst 的 echo 请求。
// quotePayload 为 false 时只引用 8 字节 ICMPv6 头（真实路由器的常见做法）。
func mtrTimeExceededV6Packet(t *testing.T, id, seq int, dst net.IP, payload []byte, quotePayload bool) []byte {
	t.Helper()
	inner, err := (&icmp.Message{
		Type: ipv6.ICMPTypeEchoRequest,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: payload},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造内嵌 ICMPv6 echo 失败: %v", err)
	}
	if dst.To4() != nil || dst.To16() == nil {
		t.Fatalf("ICMPv6 测试目标必须是 IPv6: %v", dst)
	}
	quoted := make([]byte, 40, 40+len(inner))
	quoted[0] = 0x60 // IPv6
	binary.BigEndian.PutUint16(quoted[4:6], uint16(len(inner)))
	quoted[6] = 58 // ICMPv6
	quoted[7] = 64 // hop limit
	copy(quoted[8:24], net.ParseIP("2001:db8::1").To16())
	copy(quoted[24:40], dst.To16())
	if quotePayload {
		quoted = append(quoted, inner...)
	} else {
		quoted = append(quoted, inner[:8]...)
	}
	data, err := (&icmp.Message{
		Type: ipv6.ICMPTypeTimeExceeded,
		Body: &icmp.TimeExceeded{Data: quoted},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造 ICMPv6 time exceeded 失败: %v", err)
	}
	return data
}

// newMTRClassifier 返回与服务端参数一致的分类器（maxTTL/rounds 决定 seq 编码）。
func newMTRClassifier(maxTTL, rounds, runID int, payload []byte) mtrClassifier {
	return mtrClassifier{
		params:  mtrParams{rounds: rounds, interval: time.Second, maxTTL: maxTTL},
		target:  net.ParseIP("1.1.1.1"),
		runID:   runID,
		payload: payload,
	}
}

// ---------- 参数校验 ----------

func TestNormalizeMTRParamsDefaults(t *testing.T) {
	params, err := normalizeMTRParams(nil)
	if err != nil {
		t.Fatalf("空参数不应报错: %v", err)
	}
	if params.rounds != mtrDefaultRounds || params.maxTTL != mtrDefaultMaxTTL {
		t.Fatalf("默认值异常: %+v", params)
	}
	if params.interval != mtrDefaultInterval*time.Millisecond {
		t.Fatalf("默认时间窗异常: %v", params.interval)
	}
	empty := model.MTROptions{}
	if params, err = normalizeMTRParams(&empty); err != nil {
		t.Fatalf("空结构体不应报错: %v", err)
	}
	if params.rounds != mtrDefaultRounds || params.interval != mtrDefaultInterval*time.Millisecond {
		t.Fatalf("空结构体应等价于默认值: %+v", params)
	}
}

func TestNormalizeMTRParamsClamps(t *testing.T) {
	cases := []struct {
		name string
		opts model.MTROptions
		want mtrParams
	}{
		{"上界夹取", model.MTROptions{Rounds: 999, IntervalMS: 99999, MaxTTL: 999}, mtrParams{rounds: mtrMaxRounds, interval: mtrMaxIntervalMS * time.Millisecond, maxTTL: mtrMaxMaxTTL}},
		{"下界夹取", model.MTROptions{Rounds: -5, IntervalMS: 1, MaxTTL: -1}, mtrParams{rounds: mtrDefaultRounds, interval: mtrMinIntervalMS * time.Millisecond, maxTTL: mtrDefaultMaxTTL}},
		{"区间内原样保留", model.MTROptions{Rounds: 3, IntervalMS: 500, MaxTTL: 8}, mtrParams{rounds: 3, interval: 500 * time.Millisecond, maxTTL: 8}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			params, err := normalizeMTRParams(&opts)
			if err != nil {
				t.Fatalf("不应报错: %v", err)
			}
			if params != tc.want {
				t.Fatalf("参数 = %+v，期望 %+v", params, tc.want)
			}
		})
	}
}

func TestNormalizeMTRParamsProtocol(t *testing.T) {
	for _, proto := range []string{"", "icmp", "ICMP", " Icmp "} {
		opts := model.MTROptions{Protocol: proto}
		if _, err := normalizeMTRParams(&opts); err != nil {
			t.Fatalf("protocol=%q 应被接受: %v", proto, err)
		}
	}
	for _, proto := range []string{"tcp", "udp", "icmp6"} {
		opts := model.MTROptions{Protocol: proto}
		_, err := normalizeMTRParams(&opts)
		if err == nil {
			t.Fatalf("protocol=%q 必须报错（v1 只有 ICMP）", proto)
		}
		if !strings.Contains(err.Error(), "protocol 仅支持 icmp") || !strings.Contains(err.Error(), proto) {
			t.Fatalf("错误文案应明确说明 protocol 取值：%v", err)
		}
	}
}

// ---------- 报文识别 ----------

func TestMTRClassifyEchoReply(t *testing.T) {
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	classifier := newMTRClassifier(10, 3, 0x2a2a, payload)

	event, ok := classifier.classify(mtrEchoReplyPacket(t, 0x2a2a, mtrSeq(10, 1, 4), payload), classifier.target)
	if !ok || !event.reached || event.ttl != 4 || event.round != 1 {
		t.Fatalf("目标回包未正确归属: ok=%v event=%+v", ok, event)
	}

	// 非目标来源（同机其它进程的回包 / 别的探测目标）必须丢弃。
	if _, ok := classifier.classify(mtrEchoReplyPacket(t, 0x2a2a, mtrSeq(10, 1, 4), payload), net.ParseIP("9.9.9.9")); ok {
		t.Fatal("非目标来源的回包不应被接受")
	}
	// 原始套接字路径会读到全机 ICMP：ID 不匹配必须丢弃。
	if _, ok := classifier.classify(mtrEchoReplyPacket(t, 0x1111, mtrSeq(10, 1, 4), payload), classifier.target); ok {
		t.Fatal("echo ID 不匹配的回包不应被接受")
	}
	// 载荷 cookie 不匹配（同机别的 mtr 进程）必须丢弃。
	foreign := append([]byte(nil), payload...)
	foreign[0] ^= 0xff
	if _, ok := classifier.classify(mtrEchoReplyPacket(t, 0x2a2a, mtrSeq(10, 1, 4), foreign), classifier.target); ok {
		t.Fatal("载荷不匹配的回包不应被接受")
	}
	// 序号越界（超出 rounds*maxTTL）不是本次探测。
	if _, ok := classifier.classify(mtrEchoReplyPacket(t, 0x2a2a, mtrSeq(10, 3, 1), payload), classifier.target); ok {
		t.Fatal("超出轮数范围的序号不应被接受")
	}
	// 非递交的报文类型（如 ping 的 echo request）忽略。
	echoRequest, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: 0x2a2a, Seq: 1, Data: payload}}).Marshal(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := classifier.classify(echoRequest, classifier.target); ok {
		t.Fatal("echo request 不应被当成回包")
	}
}

func TestMTRClassifyTimeExceeded(t *testing.T) {
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	classifier := newMTRClassifier(10, 3, 0x2a2a, payload)

	// 第 2 轮、TTL=3 的探测被中间路由器 10.0.0.7 丢弃。
	event, ok := classifier.classify(mtrTimeExceededPacket(t, 0x2a2a, mtrSeq(10, 2, 3), classifier.target), net.ParseIP("10.0.0.7"))
	if !ok || event.reached || event.ttl != 3 || event.round != 2 {
		t.Fatalf("Time Exceeded 未正确归属: ok=%v event=%+v", ok, event)
	}
	if got := event.from.String(); got != "10.0.0.7" {
		t.Fatalf("跳 IP = %s，期望 10.0.0.7", got)
	}

	// 内嵌目标不是本次目标（别的主机的探测）必须丢弃。
	if _, ok := classifier.classify(mtrTimeExceededPacket(t, 0x2a2a, mtrSeq(10, 0, 1), net.ParseIP("8.8.4.4")), net.ParseIP("10.0.0.7")); ok {
		t.Fatal("内嵌目标不匹配的 Time Exceeded 不应被接受")
	}
	// 内嵌 echo ID 不是本次随机 ID 必须丢弃。
	if _, ok := classifier.classify(mtrTimeExceededPacket(t, 0x1111, mtrSeq(10, 0, 1), classifier.target), net.ParseIP("10.0.0.7")); ok {
		t.Fatal("内嵌 ID 不匹配的 Time Exceeded 不应被接受")
	}
	// 内嵌报文类型不是 echo request（例如本机别的 traceroute 用 UDP）必须丢弃。
	broken := mtrTimeExceededPacket(t, 0x2a2a, mtrSeq(10, 0, 1), classifier.target)
	const outerHeaderLen = 8       // 外层 ICMP 头
	broken[outerHeaderLen+20] = 17 // 把内嵌类型改成非 echo request
	if _, ok := classifier.classify(broken, net.ParseIP("10.0.0.7")); ok {
		t.Fatal("内嵌类型不是 echo request 时应丢弃")
	}
}

// ---------- 聚合与循环 ----------

func TestMTRAggStatistics(t *testing.T) {
	agg := newMTRAgg()
	for round := 0; round < 3; round++ {
		agg.markSent(1)
	}
	agg.record(mtrSample{round: 0, ttl: 1, from: "10.0.0.1", rttMs: 10})
	agg.record(mtrSample{round: 1, ttl: 1, from: "10.0.0.2", rttMs: 20})
	agg.record(mtrSample{round: 2, ttl: 1, from: "10.0.0.2", rttMs: 30})
	// 同一轮重复回包只计一次（重复回复不能拉低丢包率、也不能污染平均值）。
	agg.record(mtrSample{round: 2, ttl: 1, from: "10.0.0.1", rttMs: 99})
	for round := 0; round < 3; round++ {
		agg.markSent(2)
	}
	agg.record(mtrSample{round: 0, ttl: 2, from: "10.0.0.9", rttMs: 7.5})
	for round := 0; round < 3; round++ {
		agg.markSent(3)
	}

	hops := agg.hops()
	if len(hops) != 3 {
		t.Fatalf("跳数异常: %+v", hops)
	}
	hop := hops[0]
	if hop.TTL != 1 || hop.Sent != 3 || hop.Recv != 3 || hop.LossPct != 0 {
		t.Fatalf("第 1 跳统计异常: %+v", hop)
	}
	if hop.IP != "10.0.0.2" || len(hop.AltIPs) != 1 || hop.AltIPs[0] != "10.0.0.1" {
		t.Fatalf("主/备 IP 选取异常: ip=%s alt=%v", hop.IP, hop.AltIPs)
	}
	if math.Abs(hop.AvgMs-20) > 1e-9 || hop.BestMs != 10 || hop.WorstMs != 30 || hop.LastMs != 30 {
		t.Fatalf("延迟统计异常: %+v", hop)
	}
	if math.Abs(hop.StddevMs-math.Sqrt(float64(200)/3)) > 1e-3 {
		t.Fatalf("标准差应按总体口径（÷n）: %v", hop.StddevMs)
	}
	if hops[1].Recv != 1 || math.Abs(hops[1].LossPct-66.67) > 1e-9 || hops[1].LastMs != 7.5 {
		t.Fatalf("第 2 跳丢包统计异常: %+v", hops[1])
	}
	third := hops[2]
	if third.TTL != 3 || third.Recv != 0 || third.IP != "" || third.LossPct != 100 || third.LastMs != 0 ||
		third.AvgMs != 0 || third.StddevMs != 0 || len(third.AltIPs) != 0 {
		t.Fatalf("无响应跳应为 ip=\"\"、recv=0、loss_pct=100: %+v", third)
	}
}

// TestRunMTRRoundAggregation 覆盖乱序、重复、迟到回包与丢包：所有噪声都不能
// 影响 sent/recv 的计数。
func TestRunMTRRoundAggregation(t *testing.T) {
	const (
		maxTTL = 3
		rounds = 2
		runID  = 0x3c3c
	)
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	params := mtrParams{rounds: rounds, interval: time.Second, maxTTL: maxTTL}
	target := net.ParseIP("1.1.1.1")
	conn := &fakeMTRConn{reads: []fakeMTRRead{
		// 第 1 轮：乱序（先 TTL2 后 TTL1）、重复（TTL1 两条）、TTL3 无响应。
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 0, 2), target), src: net.ParseIP("10.0.0.2")},
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 0, 1), target), src: net.ParseIP("10.0.0.1")},
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 0, 1), target), src: net.ParseIP("10.0.0.9")},
		{err: os.ErrDeadlineExceeded},
		// 第 2 轮：迟到的第 1 轮 TTL3 报文必须被丢弃；TTL1 换成另一个路由器。
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 0, 3), target), src: net.ParseIP("10.0.0.99")},
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 1, 1), target), src: net.ParseIP("10.0.0.2")},
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 1, 2), target), src: net.ParseIP("10.0.0.5")},
		{err: os.ErrDeadlineExceeded},
	}}
	report, err := runMTR(context.Background(), MTRReport{Kind: KindMTR, Target: "1.1.1.1"}, params,
		conn, target, false, false, runID, payload)
	if err != nil {
		t.Fatalf("runMTR 失败: %v", err)
	}
	if report.Rounds != rounds {
		t.Fatalf("轮数 = %d，期望 %d", report.Rounds, rounds)
	}
	if report.Reached {
		t.Fatal("目标未回包时 reached 应为 false")
	}
	if len(report.Hops) != 3 {
		t.Fatalf("跳数异常: %+v", report.Hops)
	}
	// 两轮各来自一个路由器：出现次数相同按地址排序，主地址取 10.0.0.1。
	if hop := report.Hops[0]; hop.Sent != 2 || hop.Recv != 2 || hop.LossPct != 0 || hop.IP != "10.0.0.1" ||
		len(hop.AltIPs) != 1 || hop.AltIPs[0] != "10.0.0.2" {
		t.Fatalf("第 1 跳统计异常: %+v", hop)
	}
	if hop := report.Hops[1]; hop.Sent != 2 || hop.Recv != 2 || hop.IP != "10.0.0.2" ||
		len(hop.AltIPs) != 1 || hop.AltIPs[0] != "10.0.0.5" {
		t.Fatalf("第 2 跳统计异常: %+v", hop)
	}
	if hop := report.Hops[2]; hop.Sent != 2 || hop.Recv != 0 || hop.LossPct != 100 || hop.IP != "" {
		t.Fatalf("第 3 跳统计异常: %+v", hop)
	}
	// 发送序列必须是「每轮 1..maxTTL」且 seq 按轮次编码。
	wantSent := []fakeMTRSend{
		{ttl: 1, seq: 1}, {ttl: 2, seq: 2}, {ttl: 3, seq: 3},
		{ttl: 1, seq: 4}, {ttl: 2, seq: 5}, {ttl: 3, seq: 6},
	}
	if len(conn.sent) != len(wantSent) {
		t.Fatalf("发送次数 = %d，期望 %d: %+v", len(conn.sent), len(wantSent), conn.sent)
	}
	for i, want := range wantSent {
		if conn.sent[i] != want {
			t.Fatalf("第 %d 次发送 = %+v，期望 %+v", i+1, conn.sent[i], want)
		}
	}
}

// TestRunMTRStopsAtTarget 覆盖「到达目标后停止更高 TTL」：本轮越过目标的探测
// 既不计发送次数也不计入延迟，后续轮次的 TTL 上限收到目标跳。
func TestRunMTRStopsAtTarget(t *testing.T) {
	const (
		maxTTL = 5
		rounds = 3
		runID  = 0x4d4d
	)
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	params := mtrParams{rounds: rounds, interval: time.Second, maxTTL: maxTTL}
	target := net.ParseIP("1.1.1.1")
	conn := &fakeMTRConn{reads: []fakeMTRRead{
		// 第 1 轮：TTL1/2 是路由器，TTL3 是目标；TTL4/5 的探测同样到达目标，
		// 它们的回包（seq=5）必须被丢弃。
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 0, 1), target), src: net.ParseIP("10.0.0.1")},
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 0, 2), target), src: net.ParseIP("10.0.0.2")},
		{data: mtrEchoReplyPacket(t, runID, mtrSeq(maxTTL, 0, 3), payload), src: target},
		{data: mtrEchoReplyPacket(t, runID, mtrSeq(maxTTL, 0, 5), payload), src: target},
		{err: os.ErrDeadlineExceeded},
		// 第 2、3 轮只发 1..3。
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 1, 1), target), src: net.ParseIP("10.0.0.1")},
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 1, 2), target), src: net.ParseIP("10.0.0.2")},
		{data: mtrEchoReplyPacket(t, runID, mtrSeq(maxTTL, 1, 3), payload), src: target},
		// 第 2、3 轮每一跳都回包，pending 清空即结束本轮，无需再排超时。
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 2, 1), target), src: net.ParseIP("10.0.0.1")},
		{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 2, 2), target), src: net.ParseIP("10.0.0.2")},
		{data: mtrEchoReplyPacket(t, runID, mtrSeq(maxTTL, 2, 3), payload), src: target},
	}}
	report, err := runMTR(context.Background(), MTRReport{Kind: KindMTR, Target: "1.1.1.1", MaxTTL: maxTTL}, params,
		conn, target, false, false, runID, payload)
	if err != nil {
		t.Fatalf("runMTR 失败: %v", err)
	}
	if !report.Reached || report.Rounds != rounds {
		t.Fatalf("reached/rounds 异常: reached=%v rounds=%d", report.Reached, report.Rounds)
	}
	if len(report.Hops) != 3 {
		t.Fatalf("应在目标跳停止，实际跳数 %d: %+v", len(report.Hops), report.Hops)
	}
	for i, hop := range report.Hops {
		if hop.TTL != i+1 || hop.Sent != rounds || hop.Recv != rounds || hop.LossPct != 0 {
			t.Fatalf("第 %d 跳统计异常: %+v", i+1, hop)
		}
	}
	wantSent := []fakeMTRSend{
		{ttl: 1, seq: 1}, {ttl: 2, seq: 2}, {ttl: 3, seq: 3}, {ttl: 4, seq: 4}, {ttl: 5, seq: 5},
		{ttl: 1, seq: 6}, {ttl: 2, seq: 7}, {ttl: 3, seq: 8},
		{ttl: 1, seq: 11}, {ttl: 2, seq: 12}, {ttl: 3, seq: 13},
	}
	if len(conn.sent) != len(wantSent) {
		t.Fatalf("发送次数 = %d，期望 %d: %+v", len(conn.sent), len(wantSent), conn.sent)
	}
	for i, want := range wantSent {
		if conn.sent[i] != want {
			t.Fatalf("第 %d 次发送 = %+v，期望 %+v", i+1, conn.sent[i], want)
		}
	}
	if report.MaxTTL != maxTTL {
		t.Fatalf("max_ttl 应回显请求值 %d，实际 %d", maxTTL, report.MaxTTL)
	}
}

// TestRunMTRCancelKeepsCountsConsistent 覆盖取消：未发完的跳不会被算成丢包，
// 已发出的探测仍按实计数。
func TestRunMTRCancelKeepsCountsConsistent(t *testing.T) {
	const (
		maxTTL = 3
		rounds = 5
		runID  = 0x5e5e
	)
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	params := mtrParams{rounds: rounds, interval: time.Second, maxTTL: maxTTL}
	target := net.ParseIP("1.1.1.1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &fakeMTRConn{
		reads: []fakeMTRRead{
			{data: mtrTimeExceededPacket(t, runID, mtrSeq(maxTTL, 0, 1), target), src: net.ParseIP("10.0.0.1")},
		},
		afterRecv: cancel,
	}
	report, err := runMTR(ctx, MTRReport{Kind: KindMTR, Target: "1.1.1.1"}, params,
		conn, target, false, false, runID, payload)
	if err != nil {
		t.Fatalf("取消不应返回错误: %v", err)
	}
	if report.Rounds != 1 {
		t.Fatalf("取消后轮数 = %d，期望 1", report.Rounds)
	}
	if len(report.Hops) != maxTTL {
		t.Fatalf("第一轮已发满 %d 跳，实际 %+v", maxTTL, report.Hops)
	}
	for _, hop := range report.Hops {
		if hop.Sent != 1 {
			t.Fatalf("第 %d 跳 sent = %d，期望 1", hop.TTL, hop.Sent)
		}
	}
	if report.Hops[0].Recv != 1 || report.Hops[1].Recv != 0 || report.Hops[1].LossPct != 100 {
		t.Fatalf("取消后统计异常: %+v", report.Hops)
	}
	if len(conn.sent) != maxTTL {
		t.Fatalf("取消后不应继续发包: %+v", conn.sent)
	}
}

// TestMTRReportJSONContract 锁定回传契约（服务端按这些键解析，只加不删）。
func TestMTRReportJSONContract(t *testing.T) {
	report := MTRReport{
		Kind:       KindMTR,
		Target:     "example.com",
		ResolvedIP: "93.184.216.34",
		Protocol:   "icmp",
		Rounds:     2,
		MaxTTL:     30,
		Reached:    true,
		Hops: []MTRHop{
			{TTL: 1, IP: "10.0.0.1", Sent: 2, Recv: 2, LossPct: 0, LastMs: 12.5, AvgMs: 12, BestMs: 11.5, WorstMs: 12.5, StddevMs: 0.5},
			{TTL: 2, IP: "", Sent: 2, Recv: 0, LossPct: 100},
		},
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"kind":"mtr"`, `"target"`, `"resolved_ip"`, `"protocol":"icmp"`,
		`"rounds":2`, `"max_ttl":30`, `"reached":true`, `"hops"`, `"ttl":1`, `"ip":"10.0.0.1"`,
		`"sent"`, `"recv"`, `"loss_pct"`, `"last_ms"`, `"avg_ms"`, `"best_ms"`, `"worst_ms"`, `"stddev_ms"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("回传缺少 %s: %s", key, raw)
		}
	}
	if strings.Contains(string(raw), `"alt_ips"`) {
		t.Fatalf("无备用地址时不应输出 alt_ips: %s", raw)
	}
	var decoded MTRReport
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("回传 JSON 无法解析: %v", err)
	}
	if len(decoded.Hops) != 2 || decoded.Hops[1].IP != "" || decoded.Hops[1].LossPct != 100 {
		t.Fatalf("往返后逐跳数据异常: %+v", decoded.Hops)
	}
}

// ---------- SSRF 与平台 ----------

func TestMTRProbeBlocksPrivateTargets(t *testing.T) {
	for _, target := range []string{"127.0.0.1", "192.168.1.1", "169.254.169.254", "10.0.0.1"} {
		_, err := MTRProbe(context.Background(), model.Job{Kind: KindMTR, Target: target}, false)
		if err == nil {
			t.Fatalf("目标 %s 应被 SSRF 拦截", target)
		}
		if !strings.Contains(err.Error(), "安全策略拦截") || !strings.Contains(err.Error(), target) {
			t.Fatalf("目标 %s 的拦截文案异常: %v", target, err)
		}
	}
}

func TestMTRProbeRejectsBadProtocol(t *testing.T) {
	_, err := MTRProbe(context.Background(), model.Job{
		Kind:   KindMTR,
		Target: "8.8.8.8",
		MTR:    &model.MTROptions{Protocol: "udp"},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "protocol 仅支持 icmp") {
		t.Fatalf("非 icmp 协议应明确报错: %v", err)
	}
}

func TestMTRPlatformSupport(t *testing.T) {
	supported := runtime.GOOS == "linux" || runtime.GOOS == "darwin"
	if mtrPlatformSupported() != supported {
		t.Fatalf("%s 上的平台支持判定异常: %v", runtime.GOOS, mtrPlatformSupported())
	}
	if supported {
		return
	}
	_, err := MTRProbe(context.Background(), model.Job{Kind: KindMTR, Target: "8.8.8.8"}, true)
	if err == nil || !strings.Contains(err.Error(), "当前平台暂不支持 MTR") {
		t.Fatalf("不支持的平台应返回固定文案: %v", err)
	}
}

// TestMTRSupportedRequiresRawSocket 锁定「probe.mtr.v1 只在原始 ICMP 套接字可用时上报」。
//
// 非特权 ping socket 能发 echo、也能收到目标的 Echo Reply，但收不到 Time Exceeded
// （中间跳恒为丢包），拿它当能力依据会让无 CAP_NET_RAW 的探针被服务端选中，
// 却只产出「只有目标跳」的假逐跳结果。降级状态只影响 -diag 与本地 CLI。
func TestMTRSupportedRequiresRawSocket(t *testing.T) {
	rawUsable := mtrRawSocketUsable()
	if got := MTRSupported(); got != rawUsable {
		t.Fatalf("MTRSupported() = %v，但原始 ICMP 套接字可用 = %v", got, rawUsable)
	}
	if got := supportsFeature(FeatureMTRv1); got != rawUsable {
		t.Fatalf("probe.mtr.v1 上报 = %v，但原始 ICMP 套接字可用 = %v", got, rawUsable)
	}
	if rawUsable && MTRFallbackAvailable() {
		t.Fatal("原始套接字可用时不应处于「仅目标跳可见」的降级状态")
	}
	if !rawUsable && MTRFallbackAvailable() && supportsFeature(FeatureMTRv1) {
		t.Fatal("只能降级运行时不得上报 probe.mtr.v1")
	}
}

// TestMTRCapabilityMatchesSupport 守护「能力上报与实际可用一致」。
func TestMTRCapabilityMatchesSupport(t *testing.T) {
	has := supportsFeature(FeatureMTRv1)
	if has != MTRSupported() {
		t.Fatalf("probe.mtr.v1 上报 = %v，但 MTRSupported() = %v", has, MTRSupported())
	}
	if !mtrPlatformSupported() {
		if has {
			t.Fatal("平台不支持 MTR 时不得上报 probe.mtr.v1")
		}
		return
	}
	job := model.Job{Kind: KindMTR, Target: "1.1.1.1"}
	feats := JobFeatures(job)
	if has {
		if len(feats) != 1 || feats[0] != FeatureMTRv1 {
			t.Fatalf("mtr 任务应带 %s，实际 %+v", FeatureMTRv1, feats)
		}
	} else if len(feats) != 0 {
		t.Fatalf("本机无 ICMP 权限时不应声明 %s，实际 %+v", FeatureMTRv1, feats)
	}
	if feats := JobFeatures(model.Job{Kind: KindPing, Target: "1.1.1.1"}); len(feats) != 1 || feats[0] != FeaturePingv2 {
		t.Fatalf("ping 任务不应捎带 mtr 特性: %+v", feats)
	}
}

// ---------- 真实套接字 ----------

// TestMTRProbeStrictRequiresRawSocket 锁定服务端任务路径不降级。
//
// 能力已声明为 raw 级：任务到达时若原始套接字不可用，必须返回明确中文错误，
// 而不是悄悄降级成「中间跳全丢包」的结果；本地 CLI（RunProbeLocal）才允许降级。
func TestMTRProbeStrictRequiresRawSocket(t *testing.T) {
	if !mtrPlatformSupported() {
		t.Skipf("%s 不支持 MTR，跳过", runtime.GOOS)
	}
	if mtrRawSocketUsable() {
		t.Skip("本机具备原始 ICMP 套接字权限，无法构造降级场景")
	}
	job := model.Job{
		Kind:   KindMTR,
		Target: "127.0.0.1",
		MTR:    &model.MTROptions{Rounds: 1, IntervalMS: 200, MaxTTL: 2},
	}
	if _, err := MTRProbe(context.Background(), job, true); err == nil ||
		!strings.Contains(err.Error(), "原始 ICMP 套接字") {
		t.Fatalf("MTRProbe 在无原始套接字权限时应明确报错，实际: %v", err)
	}
	// RunProbe 是服务端任务入口，绝不能悄悄把降级开关打开。
	if _, err := RunProbe(context.Background(), job, true); err == nil ||
		!strings.Contains(err.Error(), "原始 ICMP 套接字") {
		t.Fatalf("RunProbe 在无原始套接字权限时应明确报错，实际: %v", err)
	}
	// 本地 CLI 路径允许降级：非特权 ICMP 也不可用时跳过。
	if !MTRFallbackAvailable() {
		t.Skip("本机连非特权 ICMP 都不可用，跳过降级断言")
	}
	outcome, err := RunProbeLocal(context.Background(), job, true)
	if err != nil {
		t.Fatalf("本地 CLI 路径应能降级运行: %v", err)
	}
	var report MTRReport
	if err := json.Unmarshal(outcome.Data, &report); err != nil {
		t.Fatalf("降级结果无法解析: %v", err)
	}
	if !report.Reached || len(report.Hops) == 0 {
		t.Fatalf("降级路径仍应测到目标跳: %+v", report)
	}
	for _, hop := range report.Hops[:len(report.Hops)-1] {
		if hop.Recv != 0 {
			t.Fatalf("降级路径中间跳不应有回包（内核不交付 Time Exceeded）: %+v", hop)
		}
	}
}

// TestMTRProbeLoopback 用真实套接字跑一次单跳 MTR（本地 CLI 语义，允许降级）。
// 本机既无原始套接字权限、也无非特权 ICMP 时跳过；回环地址的 TTL 不会被扣减，
// 因此 TTL=1 也能拿到回包。
func TestMTRProbeLoopback(t *testing.T) {
	if !mtrPlatformSupported() {
		t.Skipf("%s 不支持 MTR，跳过", runtime.GOOS)
	}
	report, err := mtrProbe(context.Background(), model.Job{
		Kind:   KindMTR,
		Target: "127.0.0.1",
		MTR:    &model.MTROptions{Rounds: 2, IntervalMS: 200, MaxTTL: 2},
	}, true, true)
	if err != nil {
		t.Skipf("本机无法创建 ICMP 套接字，跳过：%v", err)
	}
	if report.Kind != KindMTR || report.Protocol != "icmp" || report.ResolvedIP != "127.0.0.1" {
		t.Fatalf("报告基础字段异常: %+v", report)
	}
	if report.Rounds != 2 || report.MaxTTL != 2 {
		t.Fatalf("轮数/跳数回显异常: %+v", report)
	}
	if !report.Reached {
		t.Skipf("本机回环 ICMP 无响应（可能被内核策略拦截），跳过")
	}
	if len(report.Hops) != 1 || report.Hops[0].TTL != 1 {
		t.Fatalf("回环应在第 1 跳到达目标: %+v", report.Hops)
	}
	hop := report.Hops[0]
	if hop.Recv != 2 || hop.Sent != 2 || hop.LossPct != 0 || hop.IP != "127.0.0.1" {
		t.Fatalf("回环跳统计异常: %+v", hop)
	}
	if hop.AvgMs <= 0 || hop.StddevMs < 0 || hop.LastMs <= 0 {
		t.Fatalf("回环延迟统计异常: %+v", hop)
	}
}

// ---------- 并发隔离 / 取消 / IPv6 与降级分类 ----------

// TestMTRIDAllocatorUnique 验证进程内并发分配不重复、耗尽时报错、释放后可复用。
func TestMTRIDAllocatorUnique(t *testing.T) {
	alloc := newMTRIDAllocator()
	const workers = 8
	const perWorker = 64
	var (
		mu   sync.Mutex
		seen = map[int]bool{}
		wg   sync.WaitGroup
	)
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				id, err := alloc.acquire()
				if err != nil {
					errs <- err
					return
				}
				mu.Lock()
				if seen[id] {
					mu.Unlock()
					errs <- fmt.Errorf("分配了重复 ID %d", id)
					return
				}
				seen[id] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if len(seen) != workers*perWorker {
		t.Fatalf("分配数量 = %d，期望 %d", len(seen), workers*perWorker)
	}
	if id, err := alloc.acquire(); err != nil || id == 0 || seen[id] {
		t.Fatalf("继续分配应得到未占用 ID: id=%d err=%v", id, err)
	}
	// 释放后可以复用：清空登记表再分配必须成功。
	for id := range seen {
		alloc.release(id)
	}
	if _, err := alloc.acquire(); err != nil {
		t.Fatalf("释放后应能继续分配: %v", err)
	}
}

// TestMTRIDAllocatorExhausted 覆盖 ID 空间耗尽：不阻塞、不返回重复值。
func TestMTRIDAllocatorExhausted(t *testing.T) {
	alloc := newMTRIDAllocator()
	ids := make([]int, 0, mtrIDSpace)
	for {
		id, err := alloc.acquire()
		if err != nil {
			if !strings.Contains(err.Error(), "已耗尽") {
				t.Fatalf("耗尽时的错误文案异常: %v", err)
			}
			break
		}
		ids = append(ids, id)
	}
	if len(ids) != mtrIDSpace-1 {
		t.Fatalf("可用 ID 数量 = %d，期望 %d", len(ids), mtrIDSpace-1)
	}
	alloc.release(ids[0])
	if id, err := alloc.acquire(); err != nil || id != ids[0] {
		t.Fatalf("释放后应立刻可复用该 ID: id=%d want=%d err=%v", id, ids[0], err)
	}
}

// cancelSendMTRConn 在第 abortAt 次发送时取消 context 并返回套接字错误，
// 模拟「任务取消/超时 → 套接字被关闭 → 正在阻塞的 send 失败」。
type cancelSendMTRConn struct {
	fakeMTRConn
	cancel  context.CancelFunc
	abortAt int
}

func (f *cancelSendMTRConn) send(ttl, seq int, payload []byte) error {
	if len(f.sent)+1 == f.abortAt {
		f.cancel()
		return net.ErrClosed
	}
	return f.fakeMTRConn.send(ttl, seq, payload)
}

// TestRunMTRCancelDuringSend 验证发包阶段被取消时返回已聚合的部分结果而不是错误，
// 且未发出的探测不被算成丢包。
func TestRunMTRCancelDuringSend(t *testing.T) {
	const (
		maxTTL = 5
		rounds = 3
		runID  = 0x6f6f
	)
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	params := mtrParams{rounds: rounds, interval: time.Second, maxTTL: maxTTL}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conn := &cancelSendMTRConn{cancel: cancel, abortAt: 3}
	report, err := runMTR(ctx, MTRReport{Kind: KindMTR, Target: "1.1.1.1", MaxTTL: maxTTL}, params,
		conn, net.ParseIP("1.1.1.1"), false, false, runID, payload)
	if err != nil {
		t.Fatalf("取消期间的 send 失败不应作为错误返回: %v", err)
	}
	if len(conn.sent) != 2 {
		t.Fatalf("取消前应只发出 2 个探测，实际 %+v", conn.sent)
	}
	if report.Rounds != 1 {
		t.Fatalf("参与执行的轮数 = %d，期望 1", report.Rounds)
	}
	if len(report.Hops) != 2 {
		t.Fatalf("未发出的探测不应出现在 hops 中: %+v", report.Hops)
	}
	for _, hop := range report.Hops {
		if hop.Sent != 1 || hop.Recv != 0 || hop.LossPct != 100 {
			t.Fatalf("第 %d 跳统计异常: %+v", hop.TTL, hop)
		}
	}
}

// TestMTRConcurrentSessionsNoCrosstalk 用 8 个并发 runMTR 模拟轻任务并发上限：
// 每个 fake conn 都喂入全部 8 个会话的 Time Exceeded，各会话必须只认自己的回包。
func TestMTRConcurrentSessionsNoCrosstalk(t *testing.T) {
	const (
		sessions = 8
		maxTTL   = 3
		rounds   = 1
	)
	params := mtrParams{rounds: rounds, interval: time.Second, maxTTL: maxTTL}
	target := net.ParseIP("1.1.1.1")

	runIDs := make([]int, sessions)
	for i := range runIDs {
		id, err := mtrIDs.acquire()
		if err != nil {
			t.Fatalf("分配 ID 失败: %v", err)
		}
		defer mtrIDs.release(id)
		runIDs[i] = id
	}
	for i := 0; i < sessions; i++ {
		for j := i + 1; j < sessions; j++ {
			if runIDs[i] == runIDs[j] {
				t.Fatalf("并发会话拿到了重复 ID: %d", runIDs[i])
			}
		}
	}

	payloads := make([][]byte, sessions)
	for i := range payloads {
		payloads[i] = make([]byte, mtrPayloadSize)
		payloads[i][0] = byte(i + 1)
	}

	type result struct {
		report MTRReport
		err    error
	}
	results := make([]result, sessions)
	var wg sync.WaitGroup
	for i := 0; i < sessions; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			reads := make([]fakeMTRRead, 0, sessions)
			for j := 0; j < sessions; j++ {
				reads = append(reads, fakeMTRRead{
					data: mtrTimeExceededPacket(t, runIDs[j], mtrSeq(maxTTL, 0, 1), target),
					src:  net.ParseIP(fmt.Sprintf("10.9.0.%d", j+1)),
				})
			}
			reads = append(reads, fakeMTRRead{err: os.ErrDeadlineExceeded})
			conn := &fakeMTRConn{reads: reads}
			report, err := runMTR(context.Background(),
				MTRReport{Kind: KindMTR, Target: target.String(), MaxTTL: maxTTL},
				params, conn, target, false, false, runIDs[i], payloads[i])
			results[i] = result{report: report, err: err}
		}(i)
	}
	wg.Wait()

	for i, res := range results {
		if res.err != nil {
			t.Fatalf("会话 %d 执行失败: %v", i, res.err)
		}
		if len(res.report.Hops) != maxTTL {
			t.Fatalf("会话 %d 跳数异常: %+v", i, res.report.Hops)
		}
		wantIP := fmt.Sprintf("10.9.0.%d", i+1)
		if hop := res.report.Hops[0]; hop.IP != wantIP || hop.Recv != 1 || hop.LossPct != 0 {
			t.Fatalf("会话 %d 出现串包：第 1 跳 = %+v，期望 ip=%s recv=1", i, hop, wantIP)
		}
		for _, hop := range res.report.Hops[1:] {
			if hop.Recv != 0 {
				t.Fatalf("会话 %d 把别人的回包算进了第 %d 跳: %+v", i, hop.TTL, hop)
			}
		}
	}
}

// TestMTRClassifyUDPEchoReplyByCookie 覆盖非特权（udp）路径：内核改写 echo ID，
// 只能靠 seq + 载荷 cookie 确认归属；载荷不匹配必须丢弃。
func TestMTRClassifyUDPEchoReplyByCookie(t *testing.T) {
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	classifier := newMTRClassifier(10, 3, 0x2a2a, payload)
	classifier.udp = true

	// 内核分配的 ID 与 runID 不同也应收下（只校验 seq + 载荷 + 来源）。
	event, ok := classifier.classify(mtrEchoReplyPacket(t, 0x7777, mtrSeq(10, 0, 2), payload), classifier.target)
	if !ok || !event.reached || event.ttl != 2 {
		t.Fatalf("非特权回包应凭 cookie 归属: ok=%v event=%+v", ok, event)
	}
	foreign := append([]byte(nil), payload...)
	foreign[3] ^= 0xff
	if _, ok := classifier.classify(mtrEchoReplyPacket(t, 0x7777, mtrSeq(10, 0, 2), foreign), classifier.target); ok {
		t.Fatal("非特权路径也必须按载荷 cookie 拒绝别人的回包")
	}
}

// TestMTRClassifyTimeExceededQuotedPayload 覆盖 Time Exceeded 引用长度两种情形：
// 引用带上载荷时做 cookie 校验，只引用 8 字节头时降级为 ID 校验。
func TestMTRClassifyTimeExceededQuotedPayload(t *testing.T) {
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	router := net.ParseIP("10.0.0.7")
	classifier := newMTRClassifier(10, 3, 0x2a2a, payload)

	if _, ok := classifier.classify(
		mtrTimeExceededPacketWithPayload(t, 0x2a2a, mtrSeq(10, 0, 1), classifier.target, payload, true), router); !ok {
		t.Fatal("引用载荷匹配的 Time Exceeded 应被接受")
	}
	foreign := append([]byte(nil), payload...)
	foreign[0] ^= 0xff
	if _, ok := classifier.classify(
		mtrTimeExceededPacketWithPayload(t, 0x2a2a, mtrSeq(10, 0, 1), classifier.target, foreign, true), router); ok {
		t.Fatal("引用载荷不匹配的 Time Exceeded 必须丢弃（同机其它 mtr 的串包）")
	}
	// 只引用 8 字节头：载荷无从校验，退回 ID 校验后接受。
	if _, ok := classifier.classify(
		mtrTimeExceededPacketWithPayload(t, 0x2a2a, mtrSeq(10, 0, 1), classifier.target, payload, false), router); !ok {
		t.Fatal("只引用 echo 头时应降级为 ID 校验并接受")
	}

	// 非特权 socket：ID 由内核改写不可校验，引用带载荷时仍要用 cookie 兜住。
	udpClassifier := newMTRClassifier(10, 3, 0x2a2a, payload)
	udpClassifier.udp = true
	if _, ok := udpClassifier.classify(
		mtrTimeExceededPacketWithPayload(t, 0x7777, mtrSeq(10, 0, 1), udpClassifier.target, payload, true), router); !ok {
		t.Fatal("非特权路径引用载荷匹配时应接受")
	}
	if _, ok := udpClassifier.classify(
		mtrTimeExceededPacketWithPayload(t, 0x7777, mtrSeq(10, 0, 1), udpClassifier.target, foreign, true), router); ok {
		t.Fatal("非特权路径引用载荷不匹配时必须丢弃")
	}
}

// TestMTRClassifyIPv6 覆盖 ICMPv6 的 Time Exceeded 与 echo reply 归属。
func TestMTRClassifyIPv6(t *testing.T) {
	payload := []byte("0123456789abcdefghijklmnopqrstuv")
	target := net.ParseIP("2001:4860:4860::8888")
	classifier := mtrClassifier{
		params:  mtrParams{rounds: 3, interval: time.Second, maxTTL: 10},
		target:  target,
		runID:   0x2a2a,
		isV6:    true,
		payload: payload,
	}
	router := net.ParseIP("2001:db8::ff")

	event, ok := classifier.classify(mtrTimeExceededV6Packet(t, 0x2a2a, mtrSeq(10, 1, 4), target, payload, false), router)
	if !ok || event.reached || event.ttl != 4 || event.round != 1 || !event.from.Equal(router) {
		t.Fatalf("ICMPv6 Time Exceeded 归属异常: ok=%v event=%+v", ok, event)
	}
	// 引用带载荷：cookie 必须匹配。
	if _, ok := classifier.classify(mtrTimeExceededV6Packet(t, 0x2a2a, mtrSeq(10, 1, 4), target, payload, true), router); !ok {
		t.Fatal("ICMPv6 引用载荷匹配时应接受")
	}
	foreign := append([]byte(nil), payload...)
	foreign[0] ^= 0xff
	if _, ok := classifier.classify(mtrTimeExceededV6Packet(t, 0x2a2a, mtrSeq(10, 1, 4), target, foreign, true), router); ok {
		t.Fatal("ICMPv6 引用载荷不匹配时必须丢弃")
	}
	// 内嵌目标不是本次目标。
	otherTarget := net.ParseIP("2001:4860:4860::8844")
	if _, ok := classifier.classify(mtrTimeExceededV6Packet(t, 0x2a2a, mtrSeq(10, 1, 4), otherTarget, payload, false), router); ok {
		t.Fatal("内嵌目标不匹配的 ICMPv6 Time Exceeded 必须丢弃")
	}
	// 非 ICMPv6 的原始报文（例如 IPv6 扩展头场景）按不可识别丢弃。
	broken := mtrTimeExceededV6Packet(t, 0x2a2a, mtrSeq(10, 1, 4), target, payload, false)
	broken[8+6] = 17 // 把内嵌 IPv6 的 Next Header 改成 UDP
	if _, ok := classifier.classify(broken, router); ok {
		t.Fatal("内嵌 Next Header 不是 ICMPv6 时应丢弃")
	}

	// 目标回包：IPv6 echo reply 必须能到达，IPv4 回包不能混入。
	if _, ok := classifier.classify(mtrEchoReplyPacket(t, 0x2a2a, mtrSeq(10, 0, 1), payload), target); ok {
		t.Fatal("IPv6 路径不应接受 IPv4 回包")
	}
	event, ok = classifier.classify(mtrEchoReplyV6Packet(t, 0x2a2a, mtrSeq(10, 0, 1), payload), target)
	if !ok || !event.reached || event.ttl != 1 {
		t.Fatalf("ICMPv6 目标回包归属异常: ok=%v event=%+v", ok, event)
	}
}
