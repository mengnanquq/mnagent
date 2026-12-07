package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// DNS 报文与传输的硬性边界。
const (
	// dnsDefaultPort 是指定服务器未带端口时使用的端口。
	dnsDefaultPort = "53"
	// dnsUDPMaxMessage 是 UDP 应答的读取上限（EDNS0 未协商时通常不超过 512 字节，
	// 部分服务器仍会直接返回更大的报文；4096 足以覆盖常见应答）。
	dnsUDPMaxMessage = 4096
	// dnsUDPMaxIgnoredPackets 是 UDP 上最多忽略多少个「与查询不匹配」的报文。
	// 伪造包可能先于真实应答到达，如果见到第一个错包就失败，攻击者只要抢先发包
	// 就能让真实应答被丢弃；因此错包要忽略并继续等待，只用一个较小上限防止被
	// 持续错包拖住（超时时间本身也是硬约束）。
	dnsUDPMaxIgnoredPackets = 8
)

// dnsOpCodeQuery 是标准查询的 OpCode 值（dnsmessage 未导出该常量）。
const dnsOpCodeQuery dnsmessage.OpCode = 0

// errDNSResponseMismatch 标识「收到的报文不是本次查询的应答」。
// UDP 收包循环据此决定忽略该报文并继续等待，而不是立刻失败。
var errDNSResponseMismatch = errors.New("DNS 应答与查询不匹配")

// dnsQueryIdentity 是一次查询的身份：报文 ID + 问题段。
//
// UDP 源地址可以被伪造，仅凭「报文能解析成 DNS 应答」就采信，等于把伪造应答
// 当成解析结果（缓存投毒），或让伪造包挤掉真实应答（拒绝服务）。因此所有应答
// 在解析答案前都必须校验 ID、QR、OpCode 与问题段。
type dnsQueryIdentity struct {
	id       uint16
	question dnsmessage.Question
}

// DNSRecord 是一条结构化的 DNS 记录（保留 type/name/value 三要素，MX 额外带优先级）。
type DNSRecord struct {
	Type     string  `json:"type"`
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	TTL      uint32  `json:"ttl"`
	Priority *uint16 `json:"priority,omitempty"`
}

// dnsTypeByName 把记录类型名映射为 dnsmessage 的查询类型；ANY 走原始查询（TypeALL）。
func dnsTypeByName(recordType string) (dnsmessage.Type, error) {
	switch strings.ToUpper(strings.TrimSpace(recordType)) {
	case "A":
		return dnsmessage.TypeA, nil
	case "AAAA":
		return dnsmessage.TypeAAAA, nil
	case "CNAME":
		return dnsmessage.TypeCNAME, nil
	case "MX":
		return dnsmessage.TypeMX, nil
	case "NS":
		return dnsmessage.TypeNS, nil
	case "TXT":
		return dnsmessage.TypeTXT, nil
	case "PTR":
		return dnsmessage.TypePTR, nil
	case "ANY", "ALL":
		// ANY 走一次原始查询：由服务器决定返回哪些记录类型。
		return dnsmessage.TypeALL, nil
	default:
		return 0, fmt.Errorf("不支持的记录类型：%s", recordType)
	}
}

// parseDNSServer 解析指定 DNS 服务器地址，返回可直接拨号的 host:port 与服务器 IP。
//
// 只接受 IP 字面量（可带端口，IPv6 用 [addr]:port）：服务器名称要走系统解析器，
// 那条路径未经 IsBlockedProbeIP 校验，可能被 DNS 重绑定指向内网，因此直接拒绝。
func parseDNSServer(server string) (dialAddr string, ip net.IP, err error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", nil, errors.New("缺少 DNS 服务器地址")
	}
	if strings.ContainsAny(server, " /") || strings.Contains(server, "://") {
		return "", nil, fmt.Errorf("DNS 服务器地址非法：%s", server)
	}
	host, port := server, dnsDefaultPort
	if h, p, splitErr := net.SplitHostPort(server); splitErr == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	parsed := net.ParseIP(host)
	if parsed == nil {
		return "", nil, fmt.Errorf("DNS 服务器必须是 IP 地址（如 8.8.8.8:53）：%s", server)
	}
	portNum, portErr := strconv.Atoi(port)
	if portErr != nil || portNum < 1 || portNum > 65535 {
		return "", nil, fmt.Errorf("DNS 服务器端口非法：%s", server)
	}
	return net.JoinHostPort(host, strconv.Itoa(portNum)), parsed, nil
}

// dnsQueryName 把查询目标转换为报文中使用的 FQDN。
// PTR 支持输入 IP 或现成的反向域名；其它类型直接补上末尾的点。
func dnsQueryName(host, recordType string) (dnsmessage.Name, error) {
	host = strings.TrimSpace(host)
	if strings.EqualFold(recordType, "PTR") {
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			host = reverseDNSName(ip)
		} else if _, ok := parseReverseDNSName(host); !ok {
			return dnsmessage.Name{}, fmt.Errorf("PTR 反向解析需要 IP 地址（如 8.8.8.8）或 in-addr.arpa / ip6.arpa 反向域名，收到：%s", host)
		}
	}
	if !strings.HasSuffix(host, ".") {
		host += "."
	}
	return dnsmessage.NewName(host)
}

// reverseDNSName 把 IP 转换为 in-addr.arpa / ip6.arpa 反向查询域名。
func reverseDNSName(ip net.IP) string {
	if ip4 := ip.To4(); ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", ip4[3], ip4[2], ip4[1], ip4[0])
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return ""
	}
	// IPv6 按半字节（nibble）逆序展开。
	const hexDigits = "0123456789abcdef"
	var b strings.Builder
	b.Grow(72)
	for i := len(ip16) - 1; i >= 0; i-- {
		b.WriteByte(hexDigits[ip16[i]&0x0f])
		b.WriteByte('.')
		b.WriteByte(hexDigits[ip16[i]>>4])
		b.WriteByte('.')
	}
	b.WriteString("ip6.arpa.")
	return b.String()
}

// dnsQuery 用指定服务器执行一次查询（默认 UDP，应答被截断或 forceTCP 时转 TCP）。
func dnsQuery(ctx context.Context, dialAddr, host, recordType string, forceTCP bool, timeout time.Duration) ([]DNSRecord, error) {
	qtype, err := dnsTypeByName(recordType)
	if err != nil {
		return nil, err
	}
	name, err := dnsQueryName(host, recordType)
	if err != nil {
		return nil, err
	}
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("生成 DNS 查询 ID 失败：%w", err)
	}
	query := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               binary.BigEndian.Uint16(idBytes[:]),
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{{
			Name:  name,
			Type:  qtype,
			Class: dnsmessage.ClassINET,
		}},
	}
	packed, err := query.Pack()
	if err != nil {
		return nil, fmt.Errorf("构造 DNS 查询失败：%w", err)
	}
	want := dnsQueryIdentity{id: query.Header.ID, question: query.Questions[0]}

	if !forceTCP {
		resp, truncated, udpErr := dnsExchangeUDP(ctx, dialAddr, packed, want, timeout)
		if udpErr == nil && !truncated {
			return parseDNSAnswers(resp, qtype, want)
		}
		if udpErr != nil {
			// UDP 失败不再重试 TCP：常见原因是服务器不可达或被防火墙丢弃，
			// 再打一次 TCP 只会把失败耗时翻倍，错误语义也更模糊。
			return nil, udpErr
		}
		// 截断（TC=1）：按 RFC 1035 改用 TCP 重新查询，取完整应答。
	}
	resp, err := dnsExchangeTCP(ctx, dialAddr, packed, timeout)
	if err != nil {
		return nil, err
	}
	return parseDNSAnswers(resp, qtype, want)
}

// parseDNSAnswers 解析应答，并为 ANY 查询被拒绝补一条可操作提示：
// 按 RFC 8482，服务器可以用 NOTIMP / 最小化应答拒绝 ANY，
// 8.8.8.8 与 223.5.5.5 都是这样，只回「服务器不支持该查询」用户无法判断该怎么办。
func parseDNSAnswers(resp []byte, qtype dnsmessage.Type, want dnsQueryIdentity) ([]DNSRecord, error) {
	records, err := parseDNSResponse(resp, want)
	if err != nil && qtype == dnsmessage.TypeALL {
		msg := err.Error()
		if strings.Contains(msg, "NOTIMP") || strings.Contains(msg, "REFUSED") {
			return records, fmt.Errorf("%w；部分 DNS 服务器按 RFC 8482 拒绝 ANY 查询，可改用具体记录类型", err)
		}
	}
	return records, err
}

// dnsExchangeUDP 发送一次 UDP 查询，返回应答与是否被截断。
//
// 每个收到的报文都先用 want 校验身份（ID / QR / OpCode / 问题段），再判断 TC 标志：
// 不匹配的报文直接忽略并继续等待，直到收到真实应答或超时。这样伪造包既不能被
// 当成结果，也不能靠抢先到达把真实应答挤掉。
func dnsExchangeUDP(ctx context.Context, dialAddr string, query []byte, want dnsQueryIdentity, timeout time.Duration) ([]byte, bool, error) {
	var dialer net.Dialer
	deadline := time.Now().Add(timeout)
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	conn, err := dialer.DialContext(dctx, "udp", dialAddr)
	if err != nil {
		return nil, false, fmt.Errorf("连接 DNS 服务器失败：%s", shortDialError(err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil, false, fmt.Errorf("发送 DNS 查询失败：%s", shortDialError(err))
	}
	buf := make([]byte, dnsUDPMaxMessage)
	ignored := 0
	var lastMismatch error
	for {
		n, readErr := conn.Read(buf)
		if readErr != nil {
			if lastMismatch != nil {
				return nil, false, fmt.Errorf("等待 DNS 应答失败：%s（已忽略 %d 个与查询不匹配的报文，最近一个：%v）",
					echoErrorText(readErr), ignored, lastMismatch)
			}
			return nil, false, fmt.Errorf("等待 DNS 应答失败：%s", echoErrorText(readErr))
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err == nil {
			err = checkDNSResponse(&p, hdr, want)
		}
		if err == nil {
			return buf[:n], hdr.Truncated, nil
		}
		// 可能是伪造包或串话报文：忽略后继续等待真实应答。
		lastMismatch = err
		ignored++
		if ignored > dnsUDPMaxIgnoredPackets {
			return nil, false, fmt.Errorf("DNS 应答校验失败：连续忽略 %d 个不匹配的报文（最近一个：%v）",
				dnsUDPMaxIgnoredPackets, err)
		}
	}
}

// dnsExchangeTCP 发送一次 TCP 查询（报文前有 2 字节长度前缀）。
func dnsExchangeTCP(ctx context.Context, dialAddr string, query []byte, timeout time.Duration) ([]byte, error) {
	var dialer net.Dialer
	deadline := time.Now().Add(timeout)
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	conn, err := dialer.DialContext(dctx, "tcp", dialAddr)
	if err != nil {
		return nil, fmt.Errorf("连接 DNS 服务器失败（TCP）：%s", shortDialError(err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, fmt.Errorf("发送 DNS 查询失败（TCP）：%s", shortDialError(err))
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, fmt.Errorf("等待 DNS 应答失败（TCP）：%s", echoErrorText(err))
	}
	size := int(binary.BigEndian.Uint16(lenBuf[:]))
	if size == 0 {
		return nil, errors.New("DNS 应答为空（TCP）")
	}
	// 长度前缀是 2 字节，size 天然不超过 65535（64KB），无需再夹取上限。
	buf := make([]byte, size)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("读取 DNS 应答失败（TCP）：%s", echoErrorText(err))
	}
	return buf, nil
}

// checkDNSResponse 校验应答确实是本次查询的应答，并消费问题段。
//
// 校验项：ID 一致、QR=1（是应答而非查询）、OpCode=QUERY、问题段恰好一条且
// Name（大小写不敏感）/Type/Class 与查询一致。调用方随后才能读 RCode 与答案。
func checkDNSResponse(p *dnsmessage.Parser, hdr dnsmessage.Header, want dnsQueryIdentity) error {
	if hdr.ID != want.id {
		return fmt.Errorf("%w：ID 不符（期望 %d，收到 %d）", errDNSResponseMismatch, want.id, hdr.ID)
	}
	if !hdr.Response {
		return fmt.Errorf("%w：缺少 QR 标志（不是应答报文）", errDNSResponseMismatch)
	}
	if hdr.OpCode != dnsOpCodeQuery {
		return fmt.Errorf("%w：OpCode = %v，期望标准查询", errDNSResponseMismatch, hdr.OpCode)
	}
	questions, err := p.AllQuestions()
	if err != nil {
		return fmt.Errorf("%w：问题段解析失败：%v", errDNSResponseMismatch, err)
	}
	if len(questions) != 1 {
		return fmt.Errorf("%w：问题段数量 = %d，期望 1", errDNSResponseMismatch, len(questions))
	}
	got := questions[0]
	if got.Type != want.question.Type || got.Class != want.question.Class ||
		!strings.EqualFold(got.Name.String(), want.question.Name.String()) {
		return fmt.Errorf("%w：问题段不符（期望 %s/%v/%v，收到 %s/%v/%v）", errDNSResponseMismatch,
			want.question.Name.String(), want.question.Type, want.question.Class,
			got.Name.String(), got.Type, got.Class)
	}
	return nil
}

// parseDNSResponse 校验应答身份后，把 answer 段解析为结构化记录。
// 记录值统一使用与系统解析器路径一致的文本形式（域名去掉末尾的点）。
func parseDNSResponse(resp []byte, want dnsQueryIdentity) ([]DNSRecord, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil {
		return nil, fmt.Errorf("DNS 应答解析失败：%w", err)
	}
	// 身份校验必须在读 RCode / 答案之前：伪造包也可能带一个漂亮的 NOERROR。
	if err := checkDNSResponse(&p, hdr, want); err != nil {
		return nil, err
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DNS 服务器返回错误：%s", dnsRCodeText(hdr.RCode))
	}
	var records []DNSRecord
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return records, nil
		}
		if err != nil {
			return records, fmt.Errorf("DNS 应答解析失败：%w", err)
		}
		name := trimDNSName(h.Name.String())
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			records = append(records, DNSRecord{Type: "A", Name: name, Value: net.IP(r.A[:]).String(), TTL: h.TTL})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			records = append(records, DNSRecord{Type: "AAAA", Name: name, Value: net.IP(r.AAAA[:]).String(), TTL: h.TTL})
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			records = append(records, DNSRecord{Type: "CNAME", Name: name, Value: trimDNSName(r.CNAME.String()), TTL: h.TTL})
		case dnsmessage.TypeNS:
			r, err := p.NSResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			records = append(records, DNSRecord{Type: "NS", Name: name, Value: trimDNSName(r.NS.String()), TTL: h.TTL})
		case dnsmessage.TypePTR:
			r, err := p.PTRResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			records = append(records, DNSRecord{Type: "PTR", Name: name, Value: trimDNSName(r.PTR.String()), TTL: h.TTL})
		case dnsmessage.TypeMX:
			r, err := p.MXResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			pref := r.Pref
			records = append(records, DNSRecord{Type: "MX", Name: name, Value: trimDNSName(r.MX.String()), TTL: h.TTL, Priority: &pref})
		case dnsmessage.TypeTXT:
			r, err := p.TXTResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			records = append(records, DNSRecord{Type: "TXT", Name: name, Value: strings.Join(r.TXT, ""), TTL: h.TTL})
		case dnsmessage.TypeSRV:
			r, err := p.SRVResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			records = append(records, DNSRecord{
				Type: "SRV", Name: name, TTL: h.TTL,
				Value: fmt.Sprintf("%s:%d", trimDNSName(r.Target.String()), r.Port),
			})
		case dnsmessage.TypeSOA:
			r, err := p.SOAResource()
			if err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
			records = append(records, DNSRecord{
				Type: "SOA", Name: name, TTL: h.TTL,
				Value: fmt.Sprintf("%s %s", trimDNSName(r.NS.String()), trimDNSName(r.MBox.String())),
			})
		default:
			// 其它类型（DNSSEC/DNAME 等）当前不上报，跳过但保持解析器位置正确。
			if err := p.SkipAnswer(); err != nil {
				return records, fmt.Errorf("DNS 应答解析失败：%w", err)
			}
		}
	}
}

// trimDNSName 去掉 dnsmessage 生成的末尾点，与系统解析器路径的文本形式保持一致。
// 根域名 "."（如 RFC 7505 的 null MX）必须原样保留：去掉点会变成空串，
// 既看不出含义，MX 文本行也会退化成「（优先级 0）」这种无法解读的内容。
func trimDNSName(name string) string {
	if len(name) > 1 && strings.HasSuffix(name, ".") {
		return name[:len(name)-1]
	}
	return name
}

// dnsRCodeText 把 RCode 转为可读原因（现场排障只需要最常见的几种）。
func dnsRCodeText(code dnsmessage.RCode) string {
	switch code {
	case dnsmessage.RCodeFormatError:
		return "FORMERR（服务器无法解析查询）"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL（服务器处理失败）"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN（域名不存在）"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP（服务器不支持该查询）"
	case dnsmessage.RCodeRefused:
		return "REFUSED（服务器拒绝查询）"
	default:
		return code.String()
	}
}

// dnsRecordsToLines 把结构化记录转成与旧 records []string 兼容的文本行：
// 老服务端/老渲染路径只读 records，新增字段不影响它们。
func dnsRecordsToLines(records []DNSRecord) []string {
	lines := make([]string, 0, len(records))
	for _, r := range records {
		if r.Priority != nil {
			lines = append(lines, fmt.Sprintf("%s（优先级 %d）", r.Value, *r.Priority))
			continue
		}
		lines = append(lines, r.Value)
	}
	return lines
}
