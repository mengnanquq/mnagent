package probe

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"

	"github.com/mengnanquq/mnagent/internal/model"
)

// fakePingConn 是 pingConn 的测试替身：按脚本顺序返回读结果，记录发送次数。
// 用来覆盖「原始套接字能拿到 TTL / 非特权 socket 拿不到 TTL」两种分支，
// 后者在内核 ping socket 上取决于平台，无法在单测里稳定构造。
type fakePingConn struct {
	reads     []fakePingRead
	closed    bool
	sentSeqs  []int
	deadlines []time.Time
}

type fakePingRead struct {
	data         []byte
	ttl          int
	ttlAvailable bool
	err          error
}

func (f *fakePingConn) ReadFrom(buf []byte) (int, int, bool, error) {
	if len(f.reads) == 0 {
		return 0, 0, false, os.ErrDeadlineExceeded
	}
	r := f.reads[0]
	f.reads = f.reads[1:]
	if r.err != nil {
		return 0, 0, false, r.err
	}
	n := copy(buf, r.data)
	return n, r.ttl, r.ttlAvailable, nil
}

func (f *fakePingConn) writeEcho(_ net.IP, _, _ bool, seq int, _ []byte) error {
	f.sentSeqs = append(f.sentSeqs, seq)
	return nil
}

func (f *fakePingConn) SetReadDeadline(t time.Time) error {
	f.deadlines = append(f.deadlines, t)
	return nil
}

func (f *fakePingConn) Close() error {
	f.closed = true
	return nil
}

// echoReply 构造一个匹配 cookie 与序号的 echo reply 报文。
// 原始套接字路径会校验 ID 是否为当前进程（同机存在其它 ping 进程时用于区分），
// 因此这里必须带上真实的进程 ID。
func echoReply(t *testing.T, seq int, payload []byte) []byte {
	t.Helper()
	data, err := (&icmp.Message{
		Type: ipv4.ICMPTypeEchoReply,
		Body: &icmp.Echo{ID: os.Getpid() & 0xffff, Seq: seq, Data: payload},
	}).Marshal(nil)
	if err != nil {
		t.Fatalf("构造回包失败: %v", err)
	}
	return data
}

// TestRunPingLoopCollectsTTL 覆盖原始套接字分支：packets 带 seq/rtt/ttl 且 ttl_available=true。
func TestRunPingLoopCollectsTTL(t *testing.T) {
	payload := []byte("cookie12-rest-of-payload-padding")
	conn := &fakePingConn{reads: []fakePingRead{
		{data: echoReply(t, 0, payload), ttl: 56, ttlAvailable: true},
		{data: echoReply(t, 1, payload), ttl: 57, ttlAvailable: true},
	}}
	report := runPingLoop(context.Background(), LatencyReport{Kind: KindPing, Target: "example.com"},
		conn, net.ParseIP("1.1.1.1"), false, false, payload, 2, 500*time.Millisecond)

	if len(report.Packets) != 2 || len(report.Attempts) != 2 {
		t.Fatalf("逐包明细数量异常: packets=%d attempts=%d", len(report.Packets), len(report.Attempts))
	}
	for i, p := range report.Packets {
		if p.Seq != i+1 || !p.OK || !p.TTLAvailable || p.TTL == 0 {
			t.Fatalf("第 %d 包异常: %+v", i+1, p)
		}
	}
	if report.Packets[0].TTL != 56 || report.Packets[1].TTL != 57 {
		t.Fatalf("TTL 未按回包记录: %+v", report.Packets)
	}
	if report.Recv != 2 || report.Loss != 0 || report.Sent != 2 {
		t.Fatalf("统计异常: %+v", report)
	}
	if len(conn.sentSeqs) != 2 || conn.sentSeqs[0] != 0 || conn.sentSeqs[1] != 1 {
		t.Fatalf("发送序号异常: %+v", conn.sentSeqs)
	}
}

// TestRunPingLoopWithoutTTL 覆盖非特权 ping socket 分支：拿不到 TTL 时不报错，
// 只是 ttl_available=false 且 ttl 字段省略。
func TestRunPingLoopWithoutTTL(t *testing.T) {
	payload := []byte("cookie12-rest-of-payload-padding")
	conn := &fakePingConn{reads: []fakePingRead{
		{data: echoReply(t, 0, payload)},
	}}
	report := runPingLoop(context.Background(), LatencyReport{Kind: KindPing, Target: "example.com"},
		conn, net.ParseIP("1.1.1.1"), false, false, payload, 1, 500*time.Millisecond)

	if len(report.Packets) != 1 {
		t.Fatalf("逐包明细数量异常: %+v", report.Packets)
	}
	p := report.Packets[0]
	if !p.OK || p.TTLAvailable || p.TTL != 0 {
		t.Fatalf("非特权分支应 ok 且 ttl_available=false: %+v", p)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"ttl"`) {
		t.Fatalf("ttl 不可用时不应输出 ttl 字段: %s", raw)
	}
	if !strings.Contains(string(raw), `"ttl_available":false`) {
		t.Fatalf("应显式输出 ttl_available=false: %s", raw)
	}
}

// TestRunPingLoopTimeoutRecorded 覆盖超时：包标记 ok=false 并带错误原因，Sent 与明细一致。
func TestRunPingLoopTimeoutRecorded(t *testing.T) {
	payload := []byte("cookie12-rest-of-payload-padding")
	conn := &fakePingConn{reads: []fakePingRead{{err: os.ErrDeadlineExceeded}}}
	report := runPingLoop(context.Background(), LatencyReport{Kind: KindPing, Target: "example.com"},
		conn, net.ParseIP("1.1.1.1"), false, false, payload, 1, 500*time.Millisecond)

	if report.Sent != 1 || report.Recv != 0 || report.Loss != 100 {
		t.Fatalf("超时统计异常: %+v", report)
	}
	if len(report.Packets) != 1 || report.Packets[0].OK || report.Packets[0].Error == "" {
		t.Fatalf("超时明细异常: %+v", report.Packets)
	}
}

// TestRunPingLoopIgnoresForeignReplies 覆盖回包过滤：非本次 cookie 的报文不能记成成功。
func TestRunPingLoopIgnoresForeignReplies(t *testing.T) {
	payload := []byte("cookie12-rest-of-payload-padding")
	foreign := append([]byte(nil), payload...)
	foreign[0] ^= 0xff
	conn := &fakePingConn{reads: []fakePingRead{
		{data: echoReply(t, 0, foreign), ttl: 64, ttlAvailable: true},
		{data: echoReply(t, 0, payload), ttl: 64, ttlAvailable: true},
	}}
	report := runPingLoop(context.Background(), LatencyReport{Kind: KindPing, Target: "example.com"},
		conn, net.ParseIP("1.1.1.1"), false, false, payload, 1, 500*time.Millisecond)

	if len(report.Packets) != 1 || !report.Packets[0].OK {
		t.Fatalf("应忽略其它 cookie 的回包: %+v", report.Packets)
	}
}

// TestFillLatencyStatsStddev 验证标准差与手算一致（总体标准差，除以 n）。
func TestFillLatencyStatsStddev(t *testing.T) {
	cases := []struct {
		name    string
		rtts    []float64
		wantAvg float64
		wantSd  float64
	}{
		{"全部相同", []float64{10, 10, 10, 10}, 10, 0},
		{"单个样本", []float64{7.5}, 7.5, 0},
		{"典型抖动", []float64{10, 12, 14, 16}, 13, math.Sqrt(5)},
		{"含失败", []float64{10, 0, 20}, 15, 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var report LatencyReport
			for i, rtt := range tc.rtts {
				report.Attempts = append(report.Attempts, LatencyAttempt{Index: i + 1, OK: rtt != 0, RTTms: rtt})
			}
			report.Sent = len(report.Attempts)
			fillLatencyStats(&report)
			if math.Abs(report.AvgMs-tc.wantAvg) > 1e-9 {
				t.Fatalf("avg = %v，期望 %v", report.AvgMs, tc.wantAvg)
			}
			if math.Abs(report.StddevMs-tc.wantSd) > 1e-9 {
				t.Fatalf("stddev = %v，期望 %v", report.StddevMs, tc.wantSd)
			}
		})
	}
}

// TestLatencyReportJSONKeepsLegacyFields 验证 ping 回传在保留老字段的同时带上 v2 字段。
func TestLatencyReportJSONKeepsLegacyFields(t *testing.T) {
	payload := []byte("cookie12-rest-of-payload-padding")
	conn := &fakePingConn{reads: []fakePingRead{{data: echoReply(t, 0, payload), ttl: 64, ttlAvailable: true}}}
	report := runPingLoop(context.Background(), LatencyReport{Kind: KindPing, Target: "example.com"},
		conn, net.ParseIP("1.1.1.1"), false, false, payload, 1, 500*time.Millisecond)
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"kind"`, `"target"`, `"sent"`, `"recv"`, `"loss_pct"`, `"min_ms"`,
		`"avg_ms"`, `"max_ms"`, `"jitter_ms"`, `"attempts"`, `"stddev_ms"`, `"packets"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("回传缺少 %s: %s", key, raw)
		}
	}
	var decoded LatencyReport
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("回传 JSON 无法解析: %v", err)
	}
	if len(decoded.Packets) != 1 || decoded.Packets[0].TTL != 64 {
		t.Fatalf("往返后逐包明细异常: %+v", decoded.Packets)
	}
}

// TestTCPingOmitsPackets 验证 tcping 不产生 ping 专用结构与空 stddev 之外的额外键。
func TestTCPingOmitsPackets(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	report, err := TCPingProbe(context.Background(), model.Job{Target: "127.0.0.1", Port: port, Count: 2, TimeoutMS: 2000}, true)
	if err != nil {
		t.Fatalf("tcping 失败: %v", err)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"packets"`) {
		t.Fatalf("tcping 不应输出 ping 专用逐包明细: %s", raw)
	}
	if !strings.Contains(string(raw), `"stddev_ms"`) {
		t.Fatalf("tcping 也应给出 stddev_ms: %s", raw)
	}
}

// TestPingProbeTTLOrDegraded 用真实套接字跑一次 ping：有权限时 TTL 可用，
// 非特权模式必须 ttl_available=false 且不报错（不允许因为拿不到 TTL 就让探测失败）。
func TestPingProbeTTLOrDegraded(t *testing.T) {
	report, err := PingProbe(context.Background(), model.Job{Target: "127.0.0.1", Count: 2, TimeoutMS: 2000}, true)
	if err != nil {
		t.Skipf("本机无法创建 ICMP 套接字，跳过：%v", err)
	}
	if len(report.Packets) != report.Sent || len(report.Packets) != len(report.Attempts) {
		t.Fatalf("逐包明细与统计不一致: packets=%d sent=%d attempts=%d",
			len(report.Packets), report.Sent, len(report.Attempts))
	}
	if report.Recv > 0 {
		for _, p := range report.Packets {
			if !p.OK {
				continue
			}
			if p.TTLAvailable && p.TTL == 0 {
				t.Fatalf("ttl_available=true 但 ttl 为 0: %+v", p)
			}
			if !p.TTLAvailable && p.TTL != 0 {
				t.Fatalf("ttl_available=false 时不应带 TTL: %+v", p)
			}
		}
		if report.StddevMs < 0 {
			t.Fatalf("stddev 不应为负: %v", report.StddevMs)
		}
	}
}

// TestNewPingConnMarksTTLAvailability 验证 TTL 能力判定与套接字类型一致：
// 非特权 ping socket 下即使内核允许 IP_RECVTTL，也会读不到控制消息，
// 这里只确保构造过程不返回错误、Close 正常。
func TestNewPingConnMarksTTLAvailability(t *testing.T) {
	conn, _, err := ListenICMP(false)
	if err != nil {
		t.Skipf("本机无法创建 ICMP 套接字，跳过：%v", err)
	}
	wrapped := newPingConn(conn, false)
	// 没有回包时必须靠 deadline 结束读取：不设 deadline 会永久阻塞。
	if err := wrapped.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("设置读超时失败: %v", err)
	}
	if n, ttl, available, err := wrapped.ReadFrom(make([]byte, 64)); err == nil {
		t.Fatalf("无回包时不应读到数据: n=%d ttl=%d available=%v", n, ttl, available)
	}
	if err := wrapped.Close(); err != nil {
		t.Fatalf("关闭套接字失败: %v", err)
	}
}
