package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mengnanquq/mnagent/internal/model"
)

// HTTP v2（对标阿里云拨测 P2e）的参数边界。
//
// 全部在探针侧做防御性夹取/校验：服务端已经校验过一遍，但探针是最终执行者，
// 不能让异常参数（超长请求头、超大下载、无限跳转）把探针主机拖死。
const (
	// httpV2MaxHeaders / httpV2MaxHeadersBytes 限制自定义请求头的条数与总长度。
	httpV2MaxHeaders      = 32
	httpV2MaxHeadersBytes = 8 << 10
	// httpV2MaxCookieBytes 限制 Cookie 字段长度。
	httpV2MaxCookieBytes = 4 << 10
	// httpV2DefaultDownloadBytes / httpV2MaxDownloadBytes：下载字节缺省 1MB，最多 10MB。
	httpV2DefaultDownloadBytes = 1 << 20
	httpV2MaxDownloadBytes     = 10 << 20
	// httpV2DefaultMaxRedirects / httpV2MaxRedirects：跟随跳转缺省 5 次，最多 10 次。
	httpV2DefaultMaxRedirects = 5
	httpV2MaxMaxRedirects     = 10
	// httpV2SnippetBytes 是正文摘要取样的字节数（与 v1 的 httpMaxBodyBytes 对齐）。
	httpV2SnippetBytes = 8 << 10
	// httpV2ReadBufBytes 是下载时的读取缓冲区大小。
	httpV2ReadBufBytes = 32 << 10
)

// httpV2ForbiddenHeaders 是不允许由任务覆盖的请求头：逐跳头（RFC 7230 §6.1）
// 与由传输层/框架决定语义的头。允许覆盖 Host 会让 SSRF 校验与 SNI 目标脱节；
// 允许覆盖 Content-Length/Transfer-Encoding 会让报文与声明不一致（请求走私）。
// Cookie 有独立参数，禁止在 headers 里重复设置，避免两处取值冲突。
var httpV2ForbiddenHeaders = map[string]string{
	"host":                "Host 由目标 URL 决定",
	"content-length":      "Content-Length 由请求体决定",
	"transfer-encoding":   "Transfer-Encoding 由传输层决定",
	"connection":          "Connection 是逐跳头",
	"keep-alive":          "Keep-Alive 是逐跳头",
	"proxy-connection":    "Proxy-Connection 是逐跳头",
	"proxy-authorization": "Proxy-Authorization 是逐跳头",
	"proxy-authenticate":  "Proxy-Authenticate 是逐跳头",
	"te":                  "TE 是逐跳头",
	"trailer":             "Trailer 是逐跳头",
	"upgrade":             "Upgrade 是逐跳头",
	"expect":              "Expect 会改变请求语义",
	"cookie":              "Cookie 请用任务参数 cookie 设置",
}

// HTTPHeader 是一条原始响应头（名称小写、保留重复项的顺序）。
type HTTPHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// HTTPV2Timings 是阶段互斥耗时（毫秒）。
//
// 各阶段互不重叠：dns 是首跳解析耗时，connect 是首跳 TCP 建连（已扣除 dns），
// tls 是首跳握手，ttfb 是首跳从建连/握手结束到首个响应字节，
// redirect 是所有后续跳转耗时（含其 dns/connect/tls/ttfb，只有发生跳转时非 0），
// download 是从最终响应首个字节到读取结束。sum(dns,connect,tls,ttfb,redirect,download)
// 与 total 相等（按构造，见 httpV2Trace.finalize）。
type HTTPV2Timings struct {
	DNS      float64 `json:"dns"`
	Connect  float64 `json:"connect"`
	TLS      float64 `json:"tls"`
	TTFB     float64 `json:"ttfb"`
	Redirect float64 `json:"redirect"`
	Download float64 `json:"download"`
	Total    float64 `json:"total"`
}

// HTTPV2Download 是正文下载统计。truncated 表示因为读够 download_bytes 而提前停止
// （bytes 等于读到的上限值，服务端可能还有剩余数据未读）。
type HTTPV2Download struct {
	Bytes     int64   `json:"bytes"`
	Ms        float64 `json:"ms"`
	Bps       float64 `json:"bps"`
	Truncated bool    `json:"truncated"`
}

// HTTPReportV2 是 HTTP 拨测 v2 的结构化结果。
//
// 只在任务带 http 参数（job.HTTP != nil）时产生；不带参数的老任务仍然走
// HTTPProbe 的旧路径，结果 JSON 逐字节不变。字段名统一 snake_case。
type HTTPReportV2 struct {
	Kind              string         `json:"kind"`
	URL               string         `json:"url"`
	FinalURL          string         `json:"final_url"`
	Method            string         `json:"method"`
	Status            int            `json:"status"`
	StatusText        string         `json:"status_text,omitempty"`
	StatusMatch       *bool          `json:"status_match,omitempty"`
	ServerIP          string         `json:"server_ip,omitempty"`
	Protocol          string         `json:"protocol,omitempty"`
	TLS               bool           `json:"tls"`
	TLSVersion        string         `json:"tls_version,omitempty"`
	CertIssuer        string         `json:"cert_issuer,omitempty"`
	CertExpiry        string         `json:"cert_expiry,omitempty"`
	CertDaysRemaining *int           `json:"cert_days_remaining,omitempty"`
	PhasesExclusive   bool           `json:"phases_exclusive"`
	Timings           HTTPV2Timings  `json:"timings"`
	Download          HTTPV2Download `json:"download"`
	Redirects         int            `json:"redirects"`
	Headers           []HTTPHeader   `json:"headers,omitempty"`
	BodySnippet       string         `json:"body_snippet,omitempty"`
}

// httpV2Options 是校验/夹取后的 v2 请求参数（对外契约见 model.HTTPOptions）。
type httpV2Options struct {
	method         string
	headers        map[string]string
	cookie         string
	dnsServer      string // 已规范为 IP 字面量的 host:port；空表示走系统解析器
	dnsServerIP    net.IP // dnsServer 对应的 IP，用于 SSRF 校验
	insecure       bool
	followRedirect bool
	maxRedirects   int
	downloadBytes  int64
	includeHeaders bool
	expectStatus   []int
}

// normalizeHTTPV2Options 校验并夹取任务参数。
//
// 只返回可读的中文错误：这些文案会随结果回传给服务端展示，不得包含环境变量名。
func normalizeHTTPV2Options(opts model.HTTPOptions) (httpV2Options, error) {
	out := httpV2Options{
		method:         strings.ToUpper(strings.TrimSpace(opts.Method)),
		followRedirect: opts.FollowRedirect == nil || *opts.FollowRedirect,
		maxRedirects:   opts.MaxRedirects,
		downloadBytes:  opts.DownloadBytes,
		includeHeaders: opts.IncludeHeaders,
		insecure:       opts.Insecure,
	}
	switch out.method {
	case "":
		out.method = http.MethodGet
	case http.MethodGet, http.MethodHead, http.MethodPost:
	default:
		return out, fmt.Errorf("不支持的 HTTP 方法：%s（仅支持 GET/HEAD/POST）", opts.Method)
	}

	if out.maxRedirects <= 0 {
		out.maxRedirects = httpV2DefaultMaxRedirects
	}
	if out.maxRedirects > httpV2MaxMaxRedirects {
		out.maxRedirects = httpV2MaxMaxRedirects
	}
	if out.downloadBytes <= 0 {
		out.downloadBytes = httpV2DefaultDownloadBytes
	}
	if out.downloadBytes > httpV2MaxDownloadBytes {
		out.downloadBytes = httpV2MaxDownloadBytes
	}

	if len(opts.Headers) > httpV2MaxHeaders {
		return out, fmt.Errorf("自定义请求头过多（%d 条，最多 %d 条）", len(opts.Headers), httpV2MaxHeaders)
	}
	if len(opts.Headers) > 0 {
		// map 的遍历顺序是随机的：先排序，保证同样的非法输入总是给出同样的错误文案。
		names := make([]string, 0, len(opts.Headers))
		for name := range opts.Headers {
			names = append(names, name)
		}
		sort.Strings(names)

		headers := make(map[string]string, len(opts.Headers))
		total := 0
		for _, name := range names {
			value := opts.Headers[name]
			trimmed := strings.TrimSpace(name)
			if trimmed == "" {
				return out, errors.New("自定义请求头包含空名称")
			}
			if !validHTTPV2HeaderName(trimmed) {
				return out, fmt.Errorf("自定义请求头名称非法：%q", name)
			}
			if !validHTTPV2HeaderValue(value) {
				return out, fmt.Errorf("自定义请求头 %q 的值非法（不允许换行等控制字符）", name)
			}
			if reason, forbidden := httpV2ForbiddenHeaders[strings.ToLower(trimmed)]; forbidden {
				return out, fmt.Errorf("不允许覆盖请求头 %s：%s", trimmed, reason)
			}
			// 按 http.Header 的规范名去重（同名不同大小写会被 net/http 合并成一条，
			// 取值冲突时必须报错而不是静默覆盖）。
			canonical := http.CanonicalHeaderKey(trimmed)
			if _, dup := headers[canonical]; dup {
				return out, fmt.Errorf("自定义请求头重复：%s", trimmed)
			}
			total += len(trimmed) + len(value)
			headers[canonical] = value
		}
		if total > httpV2MaxHeadersBytes {
			return out, fmt.Errorf("自定义请求头过长（共 %d 字节，最多 %d 字节）", total, httpV2MaxHeadersBytes)
		}
		out.headers = headers
	}

	if cookie := strings.TrimSpace(opts.Cookie); cookie != "" {
		if len(cookie) > httpV2MaxCookieBytes {
			return out, fmt.Errorf("Cookie 过长（%d 字节，最多 %d 字节）", len(cookie), httpV2MaxCookieBytes)
		}
		if !validHTTPV2HeaderValue(cookie) {
			return out, errors.New("Cookie 值非法（不允许换行等控制字符）")
		}
		out.cookie = cookie
	}

	if server := strings.TrimSpace(opts.DNSServer); server != "" {
		// 只接受 IP 字面量：域名形式要先走系统解析器，那条路径未经 SSRF 校验，
		// 可能被 DNS 重绑定指向内网（与 dns 探针的 dns.server 同一口径）。
		// 解析与 SSRF 校验在真正发请求时做（见 resolveHTTPV2Target），
		// 这样目标本身是 IP 字面量、用不到 DNS 时不因无关参数报错。
		dialAddr, ip, err := parseDNSServer(server)
		if err != nil {
			return out, err
		}
		out.dnsServer = dialAddr
		out.dnsServerIP = ip
	}

	for _, code := range opts.ExpectStatus {
		if code < 100 || code > 599 {
			return out, fmt.Errorf("expect_status 状态码非法：%d", code)
		}
	}
	if len(opts.ExpectStatus) > 0 {
		out.expectStatus = append([]int(nil), opts.ExpectStatus...)
	}
	return out, nil
}

// isHTTPV2TokenChar 判断字符是否属于 RFC 7230 的 token（请求头名称允许的字符集）。
func isHTTPV2TokenChar(c byte) bool {
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	switch {
	case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return true
	}
	return false
}

// validHTTPV2HeaderName 校验请求头名称：只能是 RFC 7230 token 字符。
// 禁止空白与控制字符，也就能阻止通过名称注入额外的头或行。
func validHTTPV2HeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		if !isHTTPV2TokenChar(name[i]) {
			return false
		}
	}
	return true
}

// validHTTPV2HeaderValue 校验请求头值：允许可见 ASCII、空格与水平制表符，
// 拒绝 CR/LF/NUL 等控制字符（否则可注入额外的头或报文段）。
func validHTTPV2HeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// httpV2Guard 判断一个 IP 是否必须拦截（SSRF）。
//
// 生产路径固定为 IsBlockedProbeIP；抽成参数只为让单测能构造「首跳放行、跳转目标
// 被拦」的场景——否则 httptest 都在回环地址上，无法在 allowPrivate=false 下同时
// 放行首跳和拦截第二跳。
type httpV2Guard func(net.IP) bool

// HTTPProbeV2 执行一次 HTTP(S) 拨测（v2 路径：method/headers/cookie/dns_server/
// insecure/跳转控制/下载字节/全量响应头/阶段互斥计时）。
//
// allowPrivate=false 时对首跳与每一跳跳转目标都按解析后的 IP 做 SSRF 拦截；
// 自定义 dns_server 必须是 IP 字面量且同样过校验，解析结果也会逐条校验。
func HTTPProbeV2(ctx context.Context, job model.Job, allowPrivate bool) (HTTPReportV2, error) {
	return runHTTPProbeV2(ctx, job, allowPrivate, IsBlockedProbeIP)
}

// runHTTPProbeV2 是 HTTPProbeV2 的实现，guard 为可注入的 IP 拦截判定。
func runHTTPProbeV2(ctx context.Context, job model.Job, allowPrivate bool, guard httpV2Guard) (HTTPReportV2, error) {
	if job.HTTP == nil {
		return HTTPReportV2{}, errors.New("缺少 http v2 参数")
	}
	if guard == nil {
		guard = IsBlockedProbeIP
	}
	opts, err := normalizeHTTPV2Options(*job.HTTP)
	if err != nil {
		return HTTPReportV2{}, err
	}
	parsed, err := parseHTTPProbeURL(job.Target)
	if err != nil {
		return HTTPReportV2{}, err
	}
	// 首跳先按 URL 里的字面 IP 校验一次：域名目标由自定义 Dialer 在解析后校验
	// （见 httpV2Dialer），重定向目标在 CheckRedirect 与 Dialer 两处都校验。
	if err := validateHTTPV2URL(parsed, allowPrivate, guard, "禁止探测"); err != nil {
		return HTTPReportV2{}, err
	}
	// 自定义 DNS 服务器同样要过 SSRF 校验（不可被当成内网 DNS/元数据地址的探针）；
	// 即使目标本身是 IP 字面量、实际不会查询 DNS，也按参数口径先拦住。
	if opts.dnsServerIP != nil && !allowPrivate && guard(opts.dnsServerIP) {
		return HTTPReportV2{}, fmt.Errorf("安全策略拦截：禁止使用私有或云元数据地址作为 DNS 服务器 (%s)", opts.dnsServerIP.String())
	}

	timeout := probeTimeout(ctx, job.TimeoutMS)
	report := HTTPReportV2{
		Kind:            KindHTTP,
		URL:             parsed.String(),
		FinalURL:        parsed.String(),
		Method:          opts.method,
		TLS:             parsed.Scheme == "https",
		PhasesExclusive: true,
	}

	trace := newHTTPV2Trace()
	reqCtx, cancel := context.WithTimeout(httptrace.WithClientTrace(ctx, trace.clientTrace()), timeout)
	defer cancel()

	var body io.Reader
	if opts.method == http.MethodPost {
		// POST 使用空 body：v2 不下发请求体（契约里没有 body 字段）。
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(reqCtx, opts.method, parsed.String(), body)
	if err != nil {
		return HTTPReportV2{}, err
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "mnagent/"+Version)
	}
	for name, value := range opts.headers {
		req.Header.Set(name, value)
	}
	if opts.cookie != "" {
		req.Header.Set("Cookie", opts.cookie)
	}

	dialer := &httpV2Dialer{
		dialer:       &net.Dialer{Timeout: timeout},
		allowPrivate: allowPrivate,
		guard:        guard,
		dnsServer:    opts.dnsServer,
		dnsTimeout:   timeout,
		trace:        trace,
	}
	transport := newHTTPV2Transport(opts.insecure, dialer)
	defer transport.CloseIdleConnections()

	redirects := 0
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			redirects = len(via)
			if !opts.followRedirect {
				// 保留 3xx 响应本身（status 原样回传，redirects 记 0）。
				redirects = 0
				return http.ErrUseLastResponse
			}
			if len(via) > opts.maxRedirects {
				return fmt.Errorf("重定向次数过多（超过 %d 次）", opts.maxRedirects)
			}
			if err := validateHTTPV2URL(next.URL, allowPrivate, guard, "禁止跳转到"); err != nil {
				return err
			}
			return nil
		},
	}

	start := time.Now()
	trace.markStart(start)
	resp, err := client.Do(req)
	if err != nil {
		return HTTPReportV2{}, httpV2RequestError(err)
	}
	defer resp.Body.Close()

	download, snippet := readHTTPV2Body(resp, opts.downloadBytes)
	end := time.Now()

	return buildHTTPV2Report(report, resp, opts, trace, download, snippet, redirects, start, end), nil
}

// newHTTPV2Transport 构造 v2 传输层：禁用环境代理、按 IP 拨号、按需跳过证书校验。
//
// DisableCompression 让 bytes/bps 反映线上传输的字节数（自动 gzip 解压会把
// 下载量记成解压后的体积，速率也随之虚高）；任务显式设置了 Accept-Encoding 时
// 行为仍然一致——由调用方自行决定是否接受压缩响应。
func newHTTPV2Transport(insecure bool, dialer *httpV2Dialer) *http.Transport {
	transport := &http.Transport{
		// 与 v1 同口径：环境代理会自行解析目标并连接，绕过按解析 IP 做的 SSRF 校验。
		Proxy:              nil,
		ForceAttemptHTTP2:  true,
		DisableCompression: true,
		// 关闭连接复用：每跳都重新拨号，阶段互斥计时与 SSRF 校验才是逐跳真实的。
		DisableKeepAlives: true,
		DialContext:       dialer.DialContext,
	}
	if insecure {
		// 只跳过证书链/主机名校验，其余（版本、SNI）保持默认。
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // 由任务参数显式开启
	}
	return transport
}

// httpV2Dialer 先解析（可指定 DNS 服务器）并校验目标 IP，再按 IP 拨号，
// 避免 DNS 重绑定绕过检查；解析耗时是 dns 阶段的唯一记录点。
type httpV2Dialer struct {
	dialer       *net.Dialer
	allowPrivate bool
	guard        httpV2Guard
	dnsServer    string // 空表示用系统解析器
	dnsTimeout   time.Duration
	trace        *httpV2Trace
}

func (d *httpV2Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		dnsStart := time.Now()
		var lookupErr error
		if d.dnsServer != "" {
			ips, lookupErr = resolveHTTPV2ViaDNS(ctx, d.dnsServer, host, d.dnsTimeout)
		} else {
			ips, lookupErr = net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
		dnsDone := time.Now()
		// 只记录首跳的解析耗时：跳转之后的所有阶段都记入 redirect。
		d.trace.observeDNS(dnsStart, dnsDone)
		if lookupErr != nil {
			return nil, lookupErr
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("无法解析目标主机: %s", host)
	}
	if !d.allowPrivate {
		for _, ip := range ips {
			if d.guard(ip) {
				return nil, fmt.Errorf("安全策略拦截：禁止探测私有或云元数据地址 (%s)", ip.String())
			}
		}
	}
	targetIP := ips[0]
	for _, ip := range ips {
		if ip.To4() != nil {
			targetIP = ip
			break
		}
	}
	dialStart := time.Now()
	conn, err := d.dialer.DialContext(ctx, network, net.JoinHostPort(targetIP.String(), port))
	d.dialerDone(dialStart, err)
	return conn, err
}

// dialerDone 只在建连成功时记录首跳建连耗时。
func (d *httpV2Dialer) dialerDone(start time.Time, err error) {
	if err != nil {
		return
	}
	d.trace.observeConnect(start, time.Now())
}

// resolveHTTPV2ViaDNS 用任务指定的 DNS 服务器解析目标主机。
//
// 复用 dnsclient 的查询实现（含报文身份校验：ID/QR/OpCode/问题段），先查 A，
// 只拿到 CNAME 时跟随一次，再不行才查 AAAA；返回的 IP 由调用方逐条做 SSRF 校验。
func resolveHTTPV2ViaDNS(ctx context.Context, dialAddr, host string, timeout time.Duration) ([]net.IP, error) {
	name := host
	var lastErr error
	for _, recordType := range []string{"A", "AAAA"} {
		current := name
		for hop := 0; hop < 2; hop++ {
			records, err := dnsQuery(ctx, dialAddr, current, recordType, false, timeout)
			if err != nil {
				lastErr = err
				break
			}
			var ips []net.IP
			cname := ""
			for _, rec := range records {
				switch rec.Type {
				case "A", "AAAA":
					if ip := net.ParseIP(rec.Value); ip != nil {
						ips = append(ips, ip)
					}
				case "CNAME":
					if cname == "" {
						cname = rec.Value
					}
				}
			}
			if len(ips) > 0 {
				return ips, nil
			}
			if cname == "" || cname == current {
				break
			}
			// 应答只给了 CNAME：跟随一层再查一次（每层都过身份校验）。
			current = cname
		}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("DNS 服务器未返回可用地址: %s", host)
}

// validateHTTPV2URL 校验一跳目标：协议必须是 http(s)，字面 IP 必须过 SSRF 判定。
// 域名目标的解析结果由 httpV2Dialer 在拨号时校验（每一跳都会重新拨号）。
func validateHTTPV2URL(target *url.URL, allowPrivate bool, guard httpV2Guard, action string) error {
	if target == nil {
		return errors.New("重定向目标为空")
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return fmt.Errorf("安全策略拦截：%s非 http(s) 地址 (%s)", action, target.Redacted())
	}
	host := target.Hostname()
	if host == "" {
		return fmt.Errorf("无效的目标地址：%s", target.Redacted())
	}
	if allowPrivate {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && guard(ip) {
		return fmt.Errorf("安全策略拦截：%s私有或云元数据地址 (%s)", action, ip.String())
	}
	return nil
}

// readHTTPV2Body 按上限读取正文，返回下载统计与正文摘要取样。
//
// 多读 1 字节用于区分「恰好等于上限」与「被截断」；truncated=true 时 Bytes 取上限值。
func readHTTPV2Body(resp *http.Response, limit int64) (HTTPV2Download, string) {
	var download HTTPV2Download
	if limit <= 0 {
		limit = httpV2DefaultDownloadBytes
	}
	buf := make([]byte, httpV2ReadBufBytes)
	reader := io.LimitReader(resp.Body, limit+1)
	snippet := make([]byte, 0, httpV2SnippetBytes)
	var total int64
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			total += int64(n)
			if len(snippet) < httpV2SnippetBytes {
				remaining := httpV2SnippetBytes - len(snippet)
				if n < remaining {
					remaining = n
				}
				snippet = append(snippet, buf[:remaining]...)
			}
			if total > limit {
				break
			}
		}
		if err != nil {
			break
		}
	}
	download.Bytes = total
	if total > limit {
		download.Bytes = limit
		download.Truncated = true
	}
	// 压缩响应（gzip/br/…）的原始字节不是文本，不做摘要取样，避免产出乱码。
	if resp.Header.Get("Content-Encoding") != "" {
		return download, ""
	}
	snippetText := strings.TrimSpace(string(snippet))
	if snippetText == "" {
		return download, ""
	}
	return download, collapseWhitespace(snippetText, 120)
}

// buildHTTPV2Report 汇总状态、TLS、阶段耗时、下载统计与响应头。
func buildHTTPV2Report(report HTTPReportV2, resp *http.Response, opts httpV2Options,
	trace *httpV2Trace, download HTTPV2Download, snippet string, redirects int,
	start, end time.Time) HTTPReportV2 {
	report.Status = resp.StatusCode
	report.StatusText = resp.Status
	report.Redirects = redirects
	report.Protocol = resp.Proto
	report.Timings = trace.finalize(start, end)
	report.ServerIP = trace.serverIP()
	if resp.Request != nil && resp.Request.URL != nil {
		report.FinalURL = resp.Request.URL.String()
	}
	if len(opts.expectStatus) > 0 {
		matched := false
		for _, code := range opts.expectStatus {
			if code == resp.StatusCode {
				matched = true
				break
			}
		}
		report.StatusMatch = &matched
	}

	if resp.TLS != nil {
		report.TLS = true
		switch resp.TLS.Version {
		case tls.VersionTLS13:
			report.TLSVersion = "TLS 1.3"
		case tls.VersionTLS12:
			report.TLSVersion = "TLS 1.2"
		case tls.VersionTLS11:
			report.TLSVersion = "TLS 1.1"
		default:
			report.TLSVersion = "TLS"
		}
		if len(resp.TLS.PeerCertificates) > 0 {
			cert := resp.TLS.PeerCertificates[0]
			report.CertExpiry = cert.NotAfter.Format("2006-01-02")
			if cert.Issuer.CommonName != "" {
				report.CertIssuer = cert.Issuer.CommonName
			} else if len(cert.Issuer.Organization) > 0 {
				report.CertIssuer = cert.Issuer.Organization[0]
			}
			days := int(math.Floor(time.Until(cert.NotAfter).Hours() / 24))
			report.CertDaysRemaining = &days
		}
	}

	download.Ms = report.Timings.Download
	if download.Ms > 0 {
		download.Bps = float64(download.Bytes) * 1000 / download.Ms
	}
	report.Download = download
	report.BodySnippet = snippet
	if opts.includeHeaders {
		report.Headers = collectHTTPV2Headers(resp.Header)
	}
	return report
}

// collectHTTPV2Headers 输出全量响应头：名称小写、同名多值按响应顺序保留、
// 按名称排序（保证结果可比对）。set-cookie 的值只保留存在性（"***"）：
// Cookie 内容属于凭据，不应出现在拨测结果与分享页里。
func collectHTTPV2Headers(header http.Header) []HTTPHeader {
	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, strings.ToLower(name))
	}
	sort.Strings(names)
	out := make([]HTTPHeader, 0, len(names))
	for _, name := range names {
		for _, value := range header.Values(name) {
			if name == "set-cookie" {
				value = "***"
			}
			out = append(out, HTTPHeader{Name: name, Value: value})
		}
	}
	return out
}

// httpV2RequestError 把请求失败的错误精简为可读原因，但保留安全拦截的原始文案：
// 跳转目标被拦时必须让服务端看到「安全策略拦截」，而不是被截断成裸主机名。
func httpV2RequestError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if idx := strings.Index(msg, "安全策略拦截"); idx >= 0 {
		trimmed := msg[idx:]
		// url.Error 会在末尾再包一层引号，这里只截到第一个 '\n'。
		if nl := strings.IndexByte(trimmed, '\n'); nl >= 0 {
			trimmed = trimmed[:nl]
		}
		return errors.New(trimmed)
	}
	return errors.New(shortHTTPError(err))
}

// httpV2Trace 收集阶段互斥计时所需的显式时间戳。
//
// httptrace 回调与自定义 DialContext 可能在不同 goroutine 上并发执行，全部字段
// 都要加锁。只有首跳（还没记录到任何响应字节之前）的 dns/connect/tls 会被记录：
// 跳转之后发生的所有阶段都算进 redirect，否则会与 redirect 段重复计时。
type httpV2Trace struct {
	mu sync.Mutex

	start time.Time

	dnsStart, dnsDone   time.Time
	dnsSet              bool
	connStart, connDone time.Time
	connSet             bool
	tlsStart, tlsDone   time.Time
	tlsSet              bool

	remoteAddr   string
	hopFirstByte []time.Time
}

// newHTTPV2Trace 构造计时器。
func newHTTPV2Trace() *httpV2Trace { return &httpV2Trace{} }

// markStart 记录整体起点（请求发出前）。
func (t *httpV2Trace) markStart(start time.Time) {
	t.mu.Lock()
	if t.start.IsZero() {
		t.start = start
	}
	t.mu.Unlock()
}

// clientTrace 绑定 httptrace 回调。
//
// 这里刻意只注册 TLS / GotConn / 首字节回调：
//
//   - DNSStart/DNSDone 不能用：本探针用自定义 DialContext 自行解析（可能走任务指定的
//     DNS 服务器），解析耗时由 Dialer 记录。两处都记录就是 v1 里潜在的 DNS 双计。
//   - ConnectStart/ConnectDone 也不能用：httptrace 是挂在 context 上的，我们自己的
//     DNS 查询（dnsQuery / 系统解析器）用同一个 ctx 拨 UDP/TCP，net.Dialer 会为这些
//     内部拨号也触发 ConnectStart/ConnectDone（实测 net=udp），把 DNS 拨号的完成时刻
//     当成 TCP 建连完成，connect 段因此被算成 0、耗时挤进 tls/ttfb。
//     建连耗时改为在 httpV2Dialer 内对真正的目标拨号单独记录（observeConnect）。
func (t *httpV2Trace) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		TLSHandshakeStart:    func() { t.startTLS() },
		TLSHandshakeDone:     func(_ tls.ConnectionState, err error) { t.doneTLS(err) },
		GotConn:              func(info httptrace.GotConnInfo) { t.gotConn(info) },
		GotFirstResponseByte: func() { t.firstByte() },
	}
}

// isFirstHop 返回当前是否仍在首跳（尚未收到任何响应字节）。
func (t *httpV2Trace) isFirstHop() bool { return len(t.hopFirstByte) == 0 }

func (t *httpV2Trace) observeDNS(start, done time.Time) {
	t.mu.Lock()
	if !t.dnsSet && t.isFirstHop() {
		t.dnsSet = true
		t.dnsStart, t.dnsDone = start, done
	}
	t.mu.Unlock()
}

// observeConnect 记录首跳 TCP 建连耗时（由 Dialer 在真正拨号目标时调用）。
// 跳转之后的每次拨号都不记录：那些时间已经计入 redirect。
func (t *httpV2Trace) observeConnect(start, done time.Time) {
	t.mu.Lock()
	if !t.connSet && t.isFirstHop() {
		t.connSet = true
		t.connStart, t.connDone = start, done
	}
	t.mu.Unlock()
}

func (t *httpV2Trace) startTLS() {
	t.mu.Lock()
	if !t.tlsSet && t.isFirstHop() {
		t.tlsStart = time.Now()
	}
	t.mu.Unlock()
}

func (t *httpV2Trace) doneTLS(err error) {
	t.mu.Lock()
	if !t.tlsSet && t.isFirstHop() && err == nil && !t.tlsStart.IsZero() {
		t.tlsSet = true
		t.tlsDone = time.Now()
	}
	t.mu.Unlock()
}

func (t *httpV2Trace) gotConn(info httptrace.GotConnInfo) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if info.Conn != nil && info.Conn.RemoteAddr() != nil {
		addr := info.Conn.RemoteAddr().String()
		if host, _, err := net.SplitHostPort(addr); err == nil {
			addr = host
		}
		// 覆盖写：server_ip 取最终响应的服务端地址（与 final_url 对应）。
		t.remoteAddr = addr
	}
}

func (t *httpV2Trace) firstByte() {
	t.mu.Lock()
	t.hopFirstByte = append(t.hopFirstByte, time.Now())
	t.mu.Unlock()
}

// serverIP 返回最终响应所在服务端 IP。
func (t *httpV2Trace) serverIP() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.remoteAddr
}

// finalize 计算阶段互斥耗时。
//
// 边界按时间顺序首尾相接，因此 sum(dns,connect,tls,ttfb,redirect,download) == total
// 是按构造成立的，不依赖各回调之间的空隙是否可忽略：
//
//	dns      = 请求开始到首跳解析结束（目标本身是 IP 字面量时为 0）
//	connect  = 首跳解析结束到 TCP 建连完成
//	tls      = 首跳建连完成到握手完成（明文请求为 0）
//	ttfb     = 首跳建连/握手完成到首个响应字节
//	redirect = 首跳首个响应字节到最终响应首个字节（无跳转时为 0）
//	download = 最终响应首个字节到读取结束
func (t *httpV2Trace) finalize(start, end time.Time) HTTPV2Timings {
	t.mu.Lock()
	defer t.mu.Unlock()

	origin := t.start
	if origin.IsZero() {
		origin = start
	}

	var timings HTTPV2Timings

	// 各段用「上一段的结束时刻」作为起点首尾相接，保证不重叠、不重不漏：
	// dns 的起点是整个请求的起点，它顺带吸收了发起请求到开始解析之间的一点点开销。
	base := origin
	if t.dnsSet && t.dnsDone.After(origin) {
		timings.DNS = durationMs(t.dnsDone.Sub(origin))
		base = t.dnsDone
	}
	if t.connSet && t.connDone.After(base) {
		timings.Connect = durationMs(t.connDone.Sub(base))
		base = t.connDone
	}
	if t.tlsSet && t.tlsDone.After(base) {
		timings.TLS = durationMs(t.tlsDone.Sub(base))
		base = t.tlsDone
	}

	firstByte := end
	if len(t.hopFirstByte) > 0 {
		firstByte = t.hopFirstByte[0]
	}
	ttfb := durationMs(firstByte.Sub(base))
	if ttfb < 0 {
		ttfb = 0
	}
	timings.TTFB = ttfb

	lastByte := firstByte
	if len(t.hopFirstByte) > 1 {
		lastByte = t.hopFirstByte[len(t.hopFirstByte)-1]
		timings.Redirect = durationMs(lastByte.Sub(firstByte))
	}
	if end.After(lastByte) {
		timings.Download = durationMs(end.Sub(lastByte))
	}
	timings.Total = durationMs(end.Sub(origin))
	return timings
}
