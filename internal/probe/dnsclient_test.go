package probe

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/mengnanquq/mnagent/internal/model"
)

// fakeDNS 是本地假 DNS 服务器：同一端口同时监听 UDP 与 TCP，
// handle 收到查询报文后分别返回 UDP 与 TCP 应答（返回 nil 表示不回包）。
type fakeDNS struct {
	addr     string
	udpHits  atomic.Int32
	tcpHits  atomic.Int32
	lastName atomic.Value // string：最近一次查询的 QNAME
	lastType atomic.Value // dnsmessage.Type
}

// startFakeDNS 启动假 DNS 服务器，test 结束时自动关闭。
func startFakeDNS(t *testing.T, handle func(query []byte) (udpResp, tcpResp []byte)) *fakeDNS {
	t.Helper()
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听 UDP 失败: %v", err)
	}
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	tcpLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		udpConn.Close()
		t.Fatalf("监听 TCP 失败: %v", err)
	}
	srv := &fakeDNS{addr: fmt.Sprintf("127.0.0.1:%d", port)}
	t.Cleanup(func() {
		udpConn.Close()
		tcpLn.Close()
	})

	go func() {
		buf := make([]byte, dnsUDPMaxMessage)
		for {
			n, src, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			srv.udpHits.Add(1)
			srv.recordQuery(buf[:n])
			udpResp, _ := handle(append([]byte(nil), buf[:n]...))
			if len(udpResp) == 0 {
				continue
			}
			_, _ = udpConn.WriteTo(udpResp, src)
		}
	}()
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lenBuf [2]byte
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
					return
				}
				query := make([]byte, int(binary.BigEndian.Uint16(lenBuf[:])))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				srv.tcpHits.Add(1)
				srv.recordQuery(query)
				_, tcpResp := handle(query)
				if len(tcpResp) == 0 {
					return
				}
				frame := make([]byte, 2+len(tcpResp))
				binary.BigEndian.PutUint16(frame[:2], uint16(len(tcpResp)))
				copy(frame[2:], tcpResp)
				_, _ = conn.Write(frame)
			}(conn)
		}
	}()
	return srv
}

// recordQuery 记录最近一次查询的 QNAME 与类型，供断言使用。
func (s *fakeDNS) recordQuery(query []byte) {
	var p dnsmessage.Parser
	if _, err := p.Start(query); err != nil {
		return
	}
	q, err := p.Question()
	if err != nil {
		return
	}
	s.lastName.Store(q.Name.String())
	s.lastType.Store(q.Type)
}

// buildDNSResponse 按查询报文构造应答：保留 ID 与问题段，附加给定答案。
func buildDNSResponse(t *testing.T, query []byte, truncated bool, rcode dnsmessage.RCode, answers []dnsmessage.Resource) []byte {
	t.Helper()
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		t.Fatalf("解析查询失败: %v", err)
	}
	q, err := p.Question()
	if err != nil {
		t.Fatalf("解析问题段失败: %v", err)
	}
	resp := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 hdr.ID,
			Response:           true,
			Authoritative:      true,
			RecursionAvailable: true,
			Truncated:          truncated,
			RCode:              rcode,
		},
		Questions: []dnsmessage.Question{q},
		Answers:   answers,
	}
	out, err := resp.Pack()
	if err != nil {
		t.Fatalf("构造应答失败: %v", err)
	}
	return out
}

// dnsName 构造报文用域名（必须带末尾点）。
func dnsName(t *testing.T, name string) dnsmessage.Name {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatalf("非法域名 %q: %v", name, err)
	}
	return n
}

// aAnswer 构造 A 记录答案。
func aAnswer(t *testing.T, name, ip string, ttl uint32) dnsmessage.Resource {
	t.Helper()
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		t.Fatalf("非法 IPv4: %s", ip)
	}
	var a [4]byte
	copy(a[:], parsed)
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsName(t, name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.AResource{A: a},
	}
}

// TestDNSProbeDirectServerA 覆盖指定服务器 + A 记录：返回结构化记录、TTL 与 server 字段，
// 同时保留旧的 records 文本行（老服务端渲染）。
func TestDNSProbeDirectServerA(t *testing.T) {
	srv := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
			aAnswer(t, "example.com.", "93.184.216.34", 300),
		})
		return resp, resp
	})

	report, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "example.com", TimeoutMS: 5000,
		DNS: &model.DNSOptions{RecordType: "A", Server: srv.addr},
	}, true)
	if err != nil {
		t.Fatalf("直连查询失败: %v", err)
	}
	if report.Server != srv.addr {
		t.Fatalf("server 字段 = %q，期望 %q", report.Server, srv.addr)
	}
	if report.Type != "A" {
		t.Fatalf("type 字段 = %q", report.Type)
	}
	if len(report.RecordsStructured) != 1 {
		t.Fatalf("结构化记录 = %+v", report.RecordsStructured)
	}
	rec := report.RecordsStructured[0]
	if rec.Type != "A" || rec.Name != "example.com" || rec.Value != "93.184.216.34" || rec.TTL != 300 || rec.Priority != nil {
		t.Fatalf("结构化记录内容异常: %+v", rec)
	}
	if len(report.Records) != 1 || report.Records[0] != "93.184.216.34" {
		t.Fatalf("旧 records 文本行异常: %+v", report.Records)
	}
	if srv.udpHits.Load() == 0 || srv.tcpHits.Load() != 0 {
		t.Fatalf("默认应走 UDP，UDP=%d TCP=%d", srv.udpHits.Load(), srv.tcpHits.Load())
	}
	if got, _ := srv.lastType.Load().(dnsmessage.Type); got != dnsmessage.TypeA {
		t.Fatalf("查询类型 = %v", got)
	}
}

// TestDNSProbeDirectTruncatedRetriesTCP 覆盖 UDP 截断（TC=1）后自动改用 TCP 取完整应答。
func TestDNSProbeDirectTruncatedRetriesTCP(t *testing.T) {
	srv := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		udp := buildDNSResponse(t, query, true, dnsmessage.RCodeSuccess, nil)
		tcp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
			aAnswer(t, "example.com.", "93.184.216.34", 60),
		})
		return udp, tcp
	})

	report, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "example.com", TimeoutMS: 5000,
		DNS: &model.DNSOptions{RecordType: "A", Server: srv.addr},
	}, true)
	if err != nil {
		t.Fatalf("截断重试失败: %v", err)
	}
	if srv.udpHits.Load() != 1 || srv.tcpHits.Load() != 1 {
		t.Fatalf("应先 UDP 再 TCP，UDP=%d TCP=%d", srv.udpHits.Load(), srv.tcpHits.Load())
	}
	if len(report.RecordsStructured) != 1 || report.RecordsStructured[0].Value != "93.184.216.34" {
		t.Fatalf("TCP 完整应答未生效: %+v", report.RecordsStructured)
	}
}

// TestDNSProbeDirectAny 覆盖 ANY 原始查询：查询类型为 TypeALL，应答中的多类型记录全部结构化。
func TestDNSProbeDirectAny(t *testing.T) {
	srv := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
			aAnswer(t, "example.com.", "93.184.216.34", 120),
			{
				Header: dnsmessage.ResourceHeader{Name: dnsName(t, "example.com."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: dnsName(t, "example.com."), Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.MXResource{Pref: 10, MX: dnsName(t, "mail.example.com.")},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: dnsName(t, "example.com."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 120},
				Body:   &dnsmessage.TXTResource{TXT: []string{"v=spf1 ", "-all"}},
			},
		})
		return resp, resp
	})

	report, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "example.com", Query: "ANY", TimeoutMS: 5000,
		DNS: &model.DNSOptions{Server: srv.addr},
	}, true)
	if err != nil {
		t.Fatalf("ANY 查询失败: %v", err)
	}
	if got, _ := srv.lastType.Load().(dnsmessage.Type); got != dnsmessage.TypeALL {
		t.Fatalf("ANY 应发 TypeALL 原始查询，实际 %v", got)
	}
	if len(report.RecordsStructured) != 4 {
		t.Fatalf("结构化记录数量 = %d，期望 4: %+v", len(report.RecordsStructured), report.RecordsStructured)
	}
	mx := report.RecordsStructured[2]
	if mx.Type != "MX" || mx.Value != "mail.example.com" || mx.Priority == nil || *mx.Priority != 10 {
		t.Fatalf("MX 记录异常: %+v", mx)
	}
	if mx := report.Records[2]; mx != "mail.example.com（优先级 10）" {
		t.Fatalf("MX 旧文本行异常: %q", mx)
	}
	txt := report.RecordsStructured[3]
	if txt.Type != "TXT" || txt.Value != "v=spf1 -all" {
		t.Fatalf("TXT 记录异常: %+v", txt)
	}
}

// TestDNSProbeDirectPTR 覆盖 PTR 反向查询：输入 IP 应转换为 in-addr.arpa 查询名。
func TestDNSProbeDirectPTR(t *testing.T) {
	srv := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsName(t, "8.8.8.8.in-addr.arpa."), Type: dnsmessage.TypePTR, Class: dnsmessage.ClassINET, TTL: 900},
			Body:   &dnsmessage.PTRResource{PTR: dnsName(t, "dns.google.")},
		}})
		return resp, resp
	})

	report, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "8.8.8.8", Query: "PTR", TimeoutMS: 5000,
		DNS: &model.DNSOptions{Server: srv.addr},
	}, true)
	if err != nil {
		t.Fatalf("PTR 查询失败: %v", err)
	}
	if name, _ := srv.lastName.Load().(string); name != "8.8.8.8.in-addr.arpa." {
		t.Fatalf("PTR 查询名 = %q", name)
	}
	if len(report.RecordsStructured) != 1 || report.RecordsStructured[0].Value != "dns.google" {
		t.Fatalf("PTR 记录异常: %+v", report.RecordsStructured)
	}
}

// TestDNSProbeDirectForceTCP 覆盖 dns.tcp=true：直接从 TCP 发起查询。
func TestDNSProbeDirectForceTCP(t *testing.T) {
	srv := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
			aAnswer(t, "example.com.", "1.2.3.4", 30),
		})
		return resp, resp
	})

	if _, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "example.com", TimeoutMS: 5000,
		DNS: &model.DNSOptions{RecordType: "A", Server: srv.addr, TCP: true},
	}, true); err != nil {
		t.Fatalf("强制 TCP 查询失败: %v", err)
	}
	if srv.udpHits.Load() != 0 || srv.tcpHits.Load() != 1 {
		t.Fatalf("应只走 TCP，UDP=%d TCP=%d", srv.udpHits.Load(), srv.tcpHits.Load())
	}
}

// TestDNSProbeDirectNxdomain 覆盖服务器返回 NXDOMAIN 时的可读错误。
func TestDNSProbeDirectNxdomain(t *testing.T) {
	srv := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeNameError, nil)
		return resp, resp
	})

	_, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "nope.example.com", TimeoutMS: 5000,
		DNS: &model.DNSOptions{RecordType: "A", Server: srv.addr},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "NXDOMAIN") {
		t.Fatalf("NXDOMAIN 应返回可读错误，实际: %v", err)
	}
}

// TestDNSProbeRejectsBlockedServer 覆盖 SSRF 拦截：私网/回环/元数据地址不得作为 DNS 服务器。
func TestDNSProbeRejectsBlockedServer(t *testing.T) {
	for _, server := range []string{"127.0.0.1", "127.0.0.1:5353", "10.0.0.1:53", "[::1]:53", "169.254.169.254", "100.64.0.1:53"} {
		_, err := DNSProbe(context.Background(), model.Job{
			Kind: KindDNS, Target: "example.com", TimeoutMS: 1000,
			DNS: &model.DNSOptions{RecordType: "A", Server: server},
		}, false)
		if err == nil || !strings.Contains(err.Error(), "安全策略拦截") {
			t.Fatalf("DNS 服务器 %s 应被拦截，实际: %v", server, err)
		}
	}
}

// TestDNSProbeRejectsHostnameServer 守护「DNS 服务器必须是 IP 字面量」：
// 域名要经系统解析器解析，那条路径未做 IsBlockedProbeIP 校验（DNS 重绑定风险）。
func TestDNSProbeRejectsHostnameServer(t *testing.T) {
	_, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "example.com", TimeoutMS: 1000,
		DNS: &model.DNSOptions{RecordType: "A", Server: "dns.google"},
	}, false)
	if err == nil || !strings.Contains(err.Error(), "必须是 IP 地址") {
		t.Fatalf("域名形式的 DNS 服务器应被拒绝，实际: %v", err)
	}
}

// TestCheckDNSRecordsPublic 验证结果侧 SSRF 校验：A/AAAA 指向私网/元数据地址时拒绝，
// 其它记录类型（CNAME/MX/NS/TXT/PTR）不参与地址判定。
func TestCheckDNSRecordsPublic(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.0.1", "::1", "fd00::1"}
	for _, value := range blocked {
		recordType := "A"
		if strings.Contains(value, ":") {
			recordType = "AAAA"
		}
		err := checkDNSRecordsPublic([]DNSRecord{{Type: recordType, Value: value}})
		if err == nil || !strings.Contains(err.Error(), "安全策略拦截") {
			t.Fatalf("%s 结果应被拦截，实际: %v", value, err)
		}
	}
	allowed := []DNSRecord{
		{Type: "A", Value: "93.184.216.34"},
		{Type: "AAAA", Value: "2606:2800:220:1:248:1893:25c8:1946"},
		{Type: "MX", Value: "mail.example.com"},
		{Type: "TXT", Value: "v=spf1 -all"},
	}
	if err := checkDNSRecordsPublic(allowed); err != nil {
		t.Fatalf("公网结果不应被拦截: %v", err)
	}
	// 畸形地址 fail-closed。
	if err := checkDNSRecordsPublic([]DNSRecord{{Type: "A", Value: "not-an-ip"}}); err == nil {
		t.Fatal("无法解析的结果地址应 fail-closed 拦截")
	}
}

// TestDNSProbeLegacyPathUnchanged 守护旧路径：不带 dns 参数时完全走系统解析器，
// 回传 JSON 里不出现 v2 字段（逐字节不变）。
func TestDNSProbeLegacyPathUnchanged(t *testing.T) {
	report, err := DNSProbe(context.Background(), model.Job{Kind: KindDNS, Target: "localhost", Query: "A"}, true)
	if err != nil {
		t.Fatalf("旧路径查询失败: %v", err)
	}
	if report.Server != "" || report.RecordsStructured != nil {
		t.Fatalf("旧路径不应产生 v2 字段: %+v", report)
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"server", "records_structured", "ttl", "priority"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("旧路径 JSON 不应包含 %q: %s", forbidden, raw)
		}
	}
}

// TestDNSProbeDirectNullMX 覆盖 RFC 7505 的 null MX（目标为根域名 "."）：
// 根域名必须原样保留，不能被去点后变成空串。
func TestDNSProbeDirectNullMX(t *testing.T) {
	srv := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsName(t, "example.com."), Type: dnsmessage.TypeMX, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.MXResource{Pref: 0, MX: dnsName(t, ".")},
		}})
		return resp, resp
	})
	report, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "example.com", TimeoutMS: 5000,
		DNS: &model.DNSOptions{RecordType: "MX", Server: srv.addr},
	}, true)
	if err != nil {
		t.Fatalf("MX 查询失败: %v", err)
	}
	if len(report.RecordsStructured) != 1 || report.RecordsStructured[0].Value != "." {
		t.Fatalf("null MX 目标应保留为 \".\": %+v", report.RecordsStructured)
	}
	if len(report.Records) != 1 || report.Records[0] != ".（优先级 0）" {
		t.Fatalf("null MX 旧文本行异常: %+v", report.Records)
	}
}

// TestDNSProbeAnyRefusedByServer 覆盖服务器按 RFC 8482 拒绝 ANY 时的可读错误与提示。
func TestDNSProbeAnyRefusedByServer(t *testing.T) {
	srv := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeNotImplemented, nil)
		return resp, resp
	})
	_, err := DNSProbe(context.Background(), model.Job{
		Kind: KindDNS, Target: "example.com", Query: "ANY", TimeoutMS: 5000,
		DNS: &model.DNSOptions{Server: srv.addr},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "NOTIMP") || !strings.Contains(err.Error(), "RFC 8482") {
		t.Fatalf("ANY 被拒绝时应给出可操作提示，实际: %v", err)
	}
}

// TestTrimDNSName 覆盖末尾点的处理（根域名必须保留）。
func TestTrimDNSName(t *testing.T) {
	cases := map[string]string{
		"example.com.": "example.com",
		".":            ".",
		"a.b.":         "a.b",
		"nodot":        "nodot",
	}
	for in, want := range cases {
		if got := trimDNSName(in); got != want {
			t.Fatalf("trimDNSName(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestParseDNSServer 覆盖服务器地址解析的各种写法。
func TestParseDNSServer(t *testing.T) {
	cases := []struct {
		server   string
		wantAddr string
		wantIP   string
		wantErr  string
	}{
		{"8.8.8.8", "8.8.8.8:53", "8.8.8.8", ""},
		{"8.8.8.8:5353", "8.8.8.8:5353", "8.8.8.8", ""},
		{"[2001:4860:4860::8888]", "[2001:4860:4860::8888]:53", "2001:4860:4860::8888", ""},
		{"[2001:4860:4860::8888]:5353", "[2001:4860:4860::8888]:5353", "2001:4860:4860::8888", ""},
		{"2001:4860:4860::8888", "[2001:4860:4860::8888]:53", "2001:4860:4860::8888", ""},
		{"", "", "", "缺少 DNS 服务器"},
		{"dns.google", "", "", "必须是 IP 地址"},
		{"8.8.8.8:0", "", "", "端口非法"},
		{"8.8.8.8:99999", "", "", "端口非法"},
		{"https://8.8.8.8", "", "", "地址非法"},
	}
	for _, tc := range cases {
		addr, ip, err := parseDNSServer(tc.server)
		if tc.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("parseDNSServer(%q) 错误 = %v，期望包含 %q", tc.server, err, tc.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("parseDNSServer(%q) 失败: %v", tc.server, err)
		}
		if addr != tc.wantAddr || ip.String() != tc.wantIP {
			t.Fatalf("parseDNSServer(%q) = (%q, %v)，期望 (%q, %q)", tc.server, addr, ip, tc.wantAddr, tc.wantIP)
		}
	}
}

// TestReverseDNSName 覆盖 IPv4/IPv6 反向查询域名生成。
func TestReverseDNSName(t *testing.T) {
	if got := reverseDNSName(net.ParseIP("8.8.4.4")); got != "4.4.8.8.in-addr.arpa." {
		t.Fatalf("IPv4 反向域名 = %q", got)
	}
	got := reverseDNSName(net.ParseIP("2001:db8::1"))
	if !strings.HasSuffix(got, ".ip6.arpa.") || !strings.HasPrefix(got, "1.0.0.0.") {
		t.Fatalf("IPv6 反向域名异常 = %q", got)
	}
	if n, err := dnsmessage.NewName(got); err != nil || n.String() != got {
		t.Fatalf("生成的 IPv6 反向域名不是合法 DNS 名: %q (%v)", got, err)
	}
}
