package probe

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/mengnanquq/mnagent/internal/model"
)

// boolPtr 是 *bool 的测试辅助（follow_redirect 三态）。
func boolPtr(v bool) *bool { return &v }

// sortedKeys 返回 JSON 对象顶层键（排序后），用于断言「新增字段只在 v2 路径出现」。
func sortedKeys(t *testing.T, raw []byte) []string {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("解析结果 JSON 失败: %v（原文 %s）", err, raw)
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// v1HTTPResultKeys 是 HTTP 探针 v1 结果的完整键集合（冻结契约）。
// job.HTTP 为 nil 时必须逐字节保持这些字段：不多、不少、不改名。
var v1HTTPResultKeys = []string{
	"body_snippet",
	"connect_ms",
	"dns_ms",
	"headers",
	"proto",
	"redirects",
	"remote_ip",
	"status",
	"status_text",
	"tls",
	"tls_ms",
	"total_ms",
	"ttfb_ms",
	"url",
}

// TestHTTPV1ResultJSONFrozen 回归测试：不带 http 参数的任务继续走旧路径，
// 结果字段集合与键顺序（encoding/json 按结构体顺序输出）都必须保持原样。
func TestHTTPV1ResultJSONFrozen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "test-server")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	outcome, err := RunProbe(context.Background(), model.Job{Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000}, true)
	if err != nil {
		t.Fatalf("v1 路径失败: %v", err)
	}
	if got := sortedKeys(t, outcome.Data); strings.Join(got, ",") != strings.Join(v1HTTPResultKeys, ",") {
		t.Fatalf("v1 结果字段集合被改动:\n期望 %v\n实际 %v", v1HTTPResultKeys, got)
	}

	// 键顺序同样冻结（字节级稳定的一部分；omitempty 字段无值时不出现在序列化结果里）。
	dec := json.NewDecoder(bytes.NewReader(outcome.Data))
	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("读取 JSON 失败: %v", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		t.Fatalf("结果不是 JSON 对象: %v", tok)
	}
	var order []string
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			t.Fatalf("读取键失败: %v", err)
		}
		key, _ := keyTok.(string)
		order = append(order, key)
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			t.Fatalf("跳过 %s 失败: %v", key, err)
		}
	}
	// 与 HTTPReport 结构体字段顺序一致；cert_expiry/tls_version/cert_issuer 在
	// 明文响应里为空且带 omitempty，因此不出现。
	wantOrder := []string{
		"url", "status", "status_text", "remote_ip", "tls", "redirects",
		"dns_ms", "connect_ms", "tls_ms", "ttfb_ms", "total_ms", "body_snippet", "proto", "headers",
	}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("v1 结果键顺序被改动:\n期望 %v\n实际 %v", wantOrder, order)
	}
	// v2 专属字段一个都不能出现在旧路径里。
	for _, v2Key := range []string{"kind", "final_url", "phases_exclusive", "timings", "download", "server_ip", "protocol", "status_match"} {
		if strings.Contains(string(outcome.Data), `"`+v2Key+`"`) {
			t.Fatalf("v1 结果不应包含 v2 字段 %q: %s", v2Key, outcome.Data)
		}
	}
}

// TestHTTPProbeRejectsV2ParamsOnV1Entry 守护入口守卫：直接调用 v1 入口但带 v2 参数时
// 必须报错，不能静默丢参数（否则服务端会收到「参数没生效却成功」的结果）。
func TestHTTPProbeRejectsV2ParamsOnV1Entry(t *testing.T) {
	_, err := HTTPProbe(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://example.com/", TimeoutMS: 1000,
		HTTP: &model.HTTPOptions{Method: "POST"},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "HTTPProbeV2") {
		t.Fatalf("v1 入口带 v2 参数应报错，实际: %v", err)
	}
}

// TestHTTPProbeV2RunProbeRouting 验证 RunProbe 会把带 http 参数的任务路由到 v2，
// 并输出 v2 专属字段（供服务端镜像）。
func TestHTTPProbeV2RunProbeRouting(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("v2"))
	}))
	defer srv.Close()

	outcome, err := RunProbe(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{IncludeHeaders: true, ExpectStatus: []int{200}},
	}, true)
	if err != nil {
		t.Fatalf("v2 路径失败: %v", err)
	}
	var report HTTPReportV2
	if err := json.Unmarshal(outcome.Data, &report); err != nil {
		t.Fatalf("解析 v2 结果失败: %v", err)
	}
	if report.Kind != KindHTTP || report.Status != http.StatusOK || report.StatusMatch == nil || !*report.StatusMatch {
		t.Fatalf("v2 结果内容异常: %+v", report)
	}
	if !report.PhasesExclusive {
		t.Fatal("v2 结果必须标记 phases_exclusive=true")
	}
	if report.FinalURL == "" || report.ServerIP == "" || report.Download.Bytes != 2 {
		t.Fatalf("v2 结果字段缺失: %+v", report)
	}
	if !strings.Contains(outcome.Output, "下载 2 字节") {
		t.Fatalf("摘要文本异常: %q", outcome.Output)
	}
	if feats := JobFeatures(model.Job{Kind: KindHTTP, HTTP: &model.HTTPOptions{Method: "POST"}}); len(feats) != 1 || feats[0] != FeatureHTTPv2 {
		t.Fatalf("结果 features 应含 %s，实际 %+v", FeatureHTTPv2, feats)
	}
	if feats := JobFeatures(model.Job{Kind: KindHTTP, HTTP: &model.HTTPOptions{}}); len(feats) != 0 {
		t.Fatalf("空 http 参数走 v1，不应声明 %s，实际 %+v", FeatureHTTPv2, feats)
	}
}

// assertPhasesExclusive 断言阶段互斥：各阶段非负、sum(dns,connect,tls,ttfb,redirect,download)
// 与 total 一致（±2ms 或相对误差 2%），且没有任何阶段倒挂。
func assertPhasesExclusive(t *testing.T, timings HTTPV2Timings) {
	t.Helper()
	for name, v := range map[string]float64{
		"dns": timings.DNS, "connect": timings.Connect, "tls": timings.TLS,
		"ttfb": timings.TTFB, "redirect": timings.Redirect, "download": timings.Download,
		"total": timings.Total,
	} {
		if v < 0 {
			t.Fatalf("阶段 %s 为负值: %+v", name, timings)
		}
	}
	if timings.Total <= 0 {
		t.Fatalf("total 应大于 0: %+v", timings)
	}
	sum := timings.DNS + timings.Connect + timings.TLS + timings.TTFB + timings.Redirect + timings.Download
	tolerance := math.Max(2.0, timings.Total*0.02)
	if math.Abs(sum-timings.Total) > tolerance {
		t.Fatalf("阶段之和 %.3f 与 total %.3f 不一致（容差 %.3f）: %+v", sum, timings.Total, tolerance, timings)
	}
}

// TestHTTPProbeV2BasicPhases 覆盖单跳请求的阶段互斥：dns/connect/tls/ttfb/download 首尾相接。
func TestHTTPProbeV2BasicPhases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err != nil {
		t.Fatalf("v2 探针失败: %v", err)
	}
	if !report.PhasesExclusive {
		t.Fatal("phases_exclusive 应为 true")
	}
	assertPhasesExclusive(t, report.Timings)
	if report.Timings.DNS != 0 {
		t.Fatalf("IP 字面量目标的 dns 阶段应为 0: %+v", report.Timings)
	}
	if report.Timings.Connect <= 0 || report.Timings.TLS != 0 {
		t.Fatalf("明文请求应有 connect 且无 tls: %+v", report.Timings)
	}
	if report.Redirects != 0 || report.Timings.Redirect != 0 {
		t.Fatalf("无跳转时 redirect 应为 0: %+v", report)
	}
	if report.Download.Bytes != int64(len("hello world")) || report.Download.Truncated {
		t.Fatalf("下载统计异常: %+v", report.Download)
	}
	if report.Download.Ms != report.Timings.Download {
		t.Fatalf("download.ms 应与 timings.download 一致: %+v", report.Download)
	}
	if report.Download.Bps <= 0 {
		t.Fatalf("bps 应大于 0: %+v", report.Download)
	}
	if report.BodySnippet != "hello world" {
		t.Fatalf("正文摘要 = %q", report.BodySnippet)
	}
	if report.FinalURL != report.URL || report.ServerIP != "127.0.0.1" {
		t.Fatalf("final_url/server_ip 异常: %+v", report)
	}
	if report.StatusText != "200 OK" || report.Method != http.MethodGet {
		t.Fatalf("状态文本/方法异常: %+v", report)
	}
}

// TestHTTPProbeV2RedirectChain 覆盖跳转链：每一跳单独计入 redirect 阶段，
// total 仍然等于各阶段之和，final_url 是最后一跳，server_ip 取最终响应方。
func TestHTTPProbeV2RedirectChain(t *testing.T) {
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("final"))
	}))
	defer final.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusFound)
	}))
	defer second.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL, http.StatusMovedPermanently)
	}))
	defer first.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: first.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err != nil {
		t.Fatalf("跳转链失败: %v", err)
	}
	if report.Redirects != 2 || report.Status != http.StatusOK {
		t.Fatalf("跳转处理异常: %+v", report)
	}
	if report.FinalURL != final.URL+"/" && report.FinalURL != final.URL {
		t.Fatalf("final_url = %q，期望 %q", report.FinalURL, final.URL)
	}
	if report.Timings.Redirect <= 0 {
		t.Fatalf("有跳转时 redirect 阶段应大于 0: %+v", report.Timings)
	}
	assertPhasesExclusive(t, report.Timings)
	if report.Download.Bytes != int64(len("final")) {
		t.Fatalf("下载字节应来自最终响应: %+v", report.Download)
	}
}

// TestHTTPProbeV2RedirectToPrivateBlocked 覆盖「跳转目标必须过 SSRF 拦截」：
// 首跳正常，第二跳指向私有地址时整次探测失败并给出安全策略拦截文案。
func TestHTTPProbeV2RedirectToPrivateBlocked(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://10.255.255.1/secret", http.StatusFound)
	}))
	defer srv.Close()

	// guard 只拦 10.255.255.1：httptest 只能监听回环地址，无法在 allowPrivate=false
	// 下既放行首跳又拦截第二跳，故注入替身（生产路径固定用 IsBlockedProbeIP）。
	guard := func(ip net.IP) bool { return ip.String() == "10.255.255.1" }
	_, err := runHTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, false, guard)
	if err == nil || !strings.Contains(err.Error(), "安全策略拦截") {
		t.Fatalf("跳转到私有地址应被拦截，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "10.255.255.1") {
		t.Fatalf("拦截文案应带上被拦地址: %v", err)
	}
}

// TestHTTPProbeV2BlocksResolvedPrivateIP 覆盖「解析后的 IP 也要拦截」：
// 域名经系统解析器解析到回环地址时，拨号前必须拦下（不是只看 URL 字面量）。
func TestHTTPProbeV2BlocksResolvedPrivateIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	target := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	_, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: target, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, false)
	if err == nil || !strings.Contains(err.Error(), "安全策略拦截") {
		t.Fatalf("解析到回环地址应被拦截，实际: %v", err)
	}
}

// TestHTTPProbeV2NoFollowKeepsStatus 覆盖 follow_redirect=false：保留 3xx 状态，redirects=0。
func TestHTTPProbeV2NoFollowKeepsStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/never", http.StatusFound)
	}))
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{FollowRedirect: boolPtr(false)},
	}, true)
	if err != nil {
		t.Fatalf("不跟随跳转不应报错: %v", err)
	}
	if report.Status != http.StatusFound || report.Redirects != 0 {
		t.Fatalf("应保留 302 且 redirects=0: %+v", report)
	}
	if report.FinalURL != report.URL || report.Timings.Redirect != 0 {
		t.Fatalf("未跳转时 final_url 应等于初始 URL 且 redirect=0: %+v", report)
	}
}

// TestHTTPProbeV2MaxRedirects 覆盖跳转次数限制（缺省 5、最多 10）。
func TestHTTPProbeV2MaxRedirects(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/again", http.StatusFound)
	}))
	defer srv.Close()

	_, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{MaxRedirects: 3},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "重定向次数过多") {
		t.Fatalf("超过 max_redirects 应报错，实际: %v", err)
	}
}

// TestHTTPProbeV2HeadAndPost 覆盖 HEAD（无正文）与 POST（空 body）。
func TestHTTPProbeV2HeadAndPost(t *testing.T) {
	var sawMethod atomic.Value
	var sawLength atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawMethod.Store(r.Method)
		sawLength.Store(r.ContentLength)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("body"))
	}))
	defer srv.Close()

	head, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{Method: "HEAD"},
	}, true)
	if err != nil {
		t.Fatalf("HEAD 失败: %v", err)
	}
	if got, _ := sawMethod.Load().(string); got != http.MethodHead {
		t.Fatalf("服务端收到方法 %q，期望 HEAD", got)
	}
	if head.Method != http.MethodHead || head.Download.Bytes != 0 || head.Download.Truncated {
		t.Fatalf("HEAD 结果异常: %+v", head)
	}

	post, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{Method: "post"},
	}, true)
	if err != nil {
		t.Fatalf("POST 失败: %v", err)
	}
	if got, _ := sawMethod.Load().(string); got != http.MethodPost {
		t.Fatalf("服务端收到方法 %q，期望 POST", got)
	}
	if length, _ := sawLength.Load().(int64); length > 0 {
		t.Fatalf("POST 应为空 body，实际 Content-Length=%d", length)
	}
	if post.Download.Bytes != int64(len("body")) {
		t.Fatalf("POST 结果异常: %+v", post)
	}

	if _, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{Method: "DELETE"},
	}, true); err == nil || !strings.Contains(err.Error(), "不支持的 HTTP 方法") {
		t.Fatalf("非法方法应被拒绝，实际: %v", err)
	}
}

// TestHTTPProbeV2RequestHeadersApplied 覆盖自定义请求头、Cookie 与 User-Agent 覆盖。
func TestHTTPProbeV2RequestHeadersApplied(t *testing.T) {
	var sawAccept atomic.Value
	var sawCookie atomic.Value
	var sawUA atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAccept.Store(r.Header.Get("Accept"))
		sawCookie.Store(r.Header.Get("Cookie"))
		sawUA.Store(r.Header.Get("User-Agent"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	_, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{
			Headers: map[string]string{"Accept": "application/json", "User-Agent": "probe-test/1"},
			Cookie:  "sid=abc; theme=dark",
		},
	}, true)
	if err != nil {
		t.Fatalf("自定义请求头失败: %v", err)
	}
	if got, _ := sawAccept.Load().(string); got != "application/json" {
		t.Fatalf("Accept = %q", got)
	}
	if got, _ := sawCookie.Load().(string); got != "sid=abc; theme=dark" {
		t.Fatalf("Cookie = %q", got)
	}
	if got, _ := sawUA.Load().(string); got != "probe-test/1" {
		t.Fatalf("User-Agent = %q", got)
	}
}

// TestHTTPProbeV2RejectsUnsafeHeaders 覆盖请求头注入/逐跳头禁止与条数/长度限制。
func TestHTTPProbeV2RejectsUnsafeHeaders(t *testing.T) {
	tooMany := make(map[string]string, httpV2MaxHeaders+1)
	for i := 0; i <= httpV2MaxHeaders; i++ {
		tooMany[fmt.Sprintf("X-Test-%d", i)] = "v"
	}
	tooLong := map[string]string{"X-Big": strings.Repeat("a", httpV2MaxHeadersBytes)}

	cases := []struct {
		name    string
		opts    model.HTTPOptions
		wantSub string
	}{
		{"host", model.HTTPOptions{Headers: map[string]string{"Host": "evil.example"}}, "不允许覆盖请求头 Host"},
		{"content-length", model.HTTPOptions{Headers: map[string]string{"Content-Length": "10"}}, "不允许覆盖请求头 Content-Length"},
		{"transfer-encoding", model.HTTPOptions{Headers: map[string]string{"Transfer-Encoding": "chunked"}}, "不允许覆盖请求头"},
		{"connection", model.HTTPOptions{Headers: map[string]string{"Connection": "close"}}, "不允许覆盖请求头"},
		{"upgrade", model.HTTPOptions{Headers: map[string]string{"Upgrade": "h2c"}}, "不允许覆盖请求头"},
		{"expect", model.HTTPOptions{Headers: map[string]string{"Expect": "100-continue"}}, "不允许覆盖请求头"},
		{"cookie-dup", model.HTTPOptions{Headers: map[string]string{"Cookie": "a=b"}}, "Cookie 请用任务参数"},
		{"header-injection", model.HTTPOptions{Headers: map[string]string{"X-Test": "a\r\nEvil: 1"}}, "值非法"},
		{"bad-name", model.HTTPOptions{Headers: map[string]string{"Bad Name": "v"}}, "名称非法"},
		{"dup-name", model.HTTPOptions{Headers: map[string]string{"X-Dup": "a", "x-dup": "b"}}, "请求头重复"},
		{"name-injection", model.HTTPOptions{Headers: map[string]string{"X-Test\r\nEvil": "v"}}, "名称非法"},
		{"too-many", model.HTTPOptions{Headers: tooMany}, "请求头过多"},
		{"too-long", model.HTTPOptions{Headers: tooLong}, "请求头过长"},
		{"cookie-injection", model.HTTPOptions{Cookie: "a=b\r\nEvil: 1"}, "Cookie 值非法"},
		{"bad-dns-server", model.HTTPOptions{DNSServer: "dns.example.com"}, "必须是 IP 地址"},
		{"bad-expect", model.HTTPOptions{ExpectStatus: []int{999}}, "expect_status 状态码非法"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := HTTPProbeV2(context.Background(), model.Job{
				Kind: KindHTTP, Target: "http://127.0.0.1:1/", TimeoutMS: 1000, HTTP: &tc.opts,
			}, true)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("期望错误包含 %q，实际: %v", tc.wantSub, err)
			}
		})
	}
}

// TestNormalizeHTTPV2OptionsClamps 覆盖参数夹取：max_redirects 最多 10、download_bytes 最多 10MB。
func TestNormalizeHTTPV2OptionsClamps(t *testing.T) {
	opts, err := normalizeHTTPV2Options(model.HTTPOptions{})
	if err != nil {
		t.Fatalf("默认参数不应报错: %v", err)
	}
	if opts.method != http.MethodGet || !opts.followRedirect ||
		opts.maxRedirects != httpV2DefaultMaxRedirects || opts.downloadBytes != httpV2DefaultDownloadBytes {
		t.Fatalf("默认值异常: %+v", opts)
	}

	opts, err = normalizeHTTPV2Options(model.HTTPOptions{MaxRedirects: 99, DownloadBytes: 99 << 20})
	if err != nil {
		t.Fatalf("超限参数应被夹取而非报错: %v", err)
	}
	if opts.maxRedirects != httpV2MaxMaxRedirects {
		t.Fatalf("max_redirects 应夹到 %d，实际 %d", httpV2MaxMaxRedirects, opts.maxRedirects)
	}
	if opts.downloadBytes != httpV2MaxDownloadBytes {
		t.Fatalf("download_bytes 应夹到 %d，实际 %d", httpV2MaxDownloadBytes, opts.downloadBytes)
	}

	opts, err = normalizeHTTPV2Options(model.HTTPOptions{FollowRedirect: boolPtr(false)})
	if err != nil {
		t.Fatalf("显式 false 不应报错: %v", err)
	}
	if opts.followRedirect {
		t.Fatal("显式 follow_redirect=false 时必须不跟随跳转")
	}
}

// TestHTTPProbeV2SlowBody 覆盖慢速正文：ttfb（首字节）与 download（正文）分开计时。
func TestHTTPProbeV2SlowBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		time.Sleep(80 * time.Millisecond)
		_, _ = w.Write([]byte("slow body"))
	}))
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err != nil {
		t.Fatalf("慢速正文失败: %v", err)
	}
	if report.Timings.Download < 50 {
		t.Fatalf("download 阶段应包含慢速正文耗时（≥50ms），实际 %+v", report.Timings)
	}
	if report.Timings.TTFB >= report.Timings.Download {
		t.Fatalf("ttfb 与 download 不应混在一起: %+v", report.Timings)
	}
	if report.Download.Bytes != int64(len("slow body")) {
		t.Fatalf("下载字节 = %d", report.Download.Bytes)
	}
	assertPhasesExclusive(t, report.Timings)
}

// TestHTTPProbeV2GzipWireBytes 覆盖压缩响应：关闭自动解压，bytes/bps 反映线上字节。
func TestHTTPProbeV2GzipWireBytes(t *testing.T) {
	payload := bytes.Repeat([]byte("mnagent-gzip-"), 512)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := gz.Bytes()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{IncludeHeaders: true},
	}, true)
	if err != nil {
		t.Fatalf("gzip 响应失败: %v", err)
	}
	if report.Download.Bytes != int64(len(raw)) {
		t.Fatalf("下载字节应为压缩后的线上字节 %d，实际 %d", len(raw), report.Download.Bytes)
	}
	if report.BodySnippet != "" {
		t.Fatalf("压缩响应不应产出正文摘要: %q", report.BodySnippet)
	}
	found := false
	for _, h := range report.Headers {
		if h.Name == "content-encoding" && h.Value == "gzip" {
			found = true
		}
	}
	if !found {
		t.Fatalf("全量响应头缺少 content-encoding: %+v", report.Headers)
	}
}

// TestHTTPProbeV2DownloadTruncated 覆盖 download_bytes 截断：读够即停并标记 truncated。
func TestHTTPProbeV2DownloadTruncated(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 10000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{DownloadBytes: 4096},
	}, true)
	if err != nil {
		t.Fatalf("截断下载失败: %v", err)
	}
	if report.Download.Bytes != 4096 || !report.Download.Truncated {
		t.Fatalf("应下载 4096 字节并标记截断，实际 %+v", report.Download)
	}

	exact := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body[:4096])
	}))
	defer exact.Close()

	report, err = HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: exact.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{DownloadBytes: 4096},
	}, true)
	if err != nil {
		t.Fatalf("等长下载失败: %v", err)
	}
	if report.Download.Bytes != 4096 || report.Download.Truncated {
		t.Fatalf("正文恰好等于上限时不应标记截断，实际 %+v", report.Download)
	}
}

// TestHTTPProbeV2IncludeHeadersMasksSetCookie 覆盖全量响应头与 set-cookie 脱敏。
func TestHTTPProbeV2IncludeHeadersMasksSetCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "s3cr3t-token"})
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
		w.Header().Set("X-Custom", "abc")
		w.Header().Add("X-Multi", "one")
		w.Header().Add("X-Multi", "two")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{IncludeHeaders: true},
	}, true)
	if err != nil {
		t.Fatalf("响应头采集失败: %v", err)
	}
	raw, _ := json.Marshal(report)
	for _, leak := range []string{"s3cr3t-token", "session=", "theme=dark"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("set-cookie 值泄漏到结果里: %q（%s）", leak, raw)
		}
	}
	cookieEntries := 0
	multi := 0
	custom := false
	for _, h := range report.Headers {
		switch h.Name {
		case "set-cookie":
			cookieEntries++
			if h.Value != "***" {
				t.Fatalf("set-cookie 应只保留存在性，实际 %+v", h)
			}
		case "x-multi":
			multi++
		case "x-custom":
			custom = h.Value == "abc"
		}
	}
	if cookieEntries != 2 || multi != 2 || !custom {
		t.Fatalf("全量响应头异常: cookies=%d multi=%d custom=%v（%+v）", cookieEntries, multi, custom, report.Headers)
	}

	// include_headers=false 时不产生 headers 字段（老服务端不需要全量头）。
	plain, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err != nil {
		t.Fatalf("不采集响应头失败: %v", err)
	}
	if plain.Headers != nil {
		t.Fatalf("未开启 include_headers 时不应返回全量响应头: %+v", plain.Headers)
	}
	encoded, _ := json.Marshal(plain)
	if strings.Contains(string(encoded), `"headers"`) {
		t.Fatalf("未开启 include_headers 时不应出现 headers 键: %s", encoded)
	}
}

// TestHTTPProbeV2ExpectStatus 覆盖 expect_status 判定。
func TestHTTPProbeV2ExpectStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	match, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{ExpectStatus: []int{200, 201}},
	}, true)
	if err != nil {
		t.Fatalf("expect_status 命中失败: %v", err)
	}
	if match.StatusMatch == nil || !*match.StatusMatch {
		t.Fatalf("201 应命中 expect_status: %+v", match)
	}

	miss, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{ExpectStatus: []int{200}},
	}, true)
	if err != nil {
		t.Fatalf("expect_status 未命中失败: %v", err)
	}
	if miss.StatusMatch == nil || *miss.StatusMatch {
		t.Fatalf("201 不应命中 expect_status=[200]: %+v", miss)
	}

	none, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err != nil {
		t.Fatalf("无 expect_status 失败: %v", err)
	}
	if none.StatusMatch != nil {
		t.Fatalf("未下发 expect_status 时不应出现 status_match: %+v", none.StatusMatch)
	}
	encoded, _ := json.Marshal(none)
	if strings.Contains(string(encoded), "status_match") {
		t.Fatalf("未下发 expect_status 时不应出现 status_match 键: %s", encoded)
	}
}

// TestHTTPProbeV2DNSServer 覆盖 dns_server：指定 IP 字面量 DNS 服务器解析目标主机，
// 复用 dnsclient（含应答身份校验）。
func TestHTTPProbeV2DNSServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("via-custom-dns"))
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("解析 httptest 地址失败: %v", err)
	}

	dns := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
			aAnswer(t, "v2.test.", "127.0.0.1", 60),
		})
		return resp, resp
	})

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://v2.test:" + port + "/", TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{DNSServer: dns.addr},
	}, true)
	if err != nil {
		t.Fatalf("自定义 DNS 解析失败: %v", err)
	}
	if dns.udpHits.Load() == 0 {
		t.Fatal("应通过指定的 DNS 服务器解析目标主机")
	}
	if report.Download.Bytes != int64(len("via-custom-dns")) || report.ServerIP != "127.0.0.1" {
		t.Fatalf("自定义 DNS 结果异常: %+v", report)
	}
	if report.Timings.DNS <= 0 {
		t.Fatalf("指定 DNS 服务器时 dns 阶段应大于 0: %+v", report.Timings)
	}
	assertPhasesExclusive(t, report.Timings)

	// 私有 DNS 服务器被拦截。
	_, err = HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://example.com/", TimeoutMS: 1000,
		HTTP: &model.HTTPOptions{DNSServer: "10.0.0.1:53"},
	}, false)
	if err == nil || !strings.Contains(err.Error(), "安全策略拦截") {
		t.Fatalf("私有 DNS 服务器应被拦截，实际: %v", err)
	}

	// 非 IP 字面量的 DNS 服务器被拒绝（避免走未校验的系统解析路径）。
	_, err = HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://example.com/", TimeoutMS: 1000,
		HTTP: &model.HTTPOptions{DNSServer: "dns.example.com:53"},
	}, true)
	if err == nil || !strings.Contains(err.Error(), "必须是 IP 地址") {
		t.Fatalf("域名形式的 DNS 服务器应被拒绝，实际: %v", err)
	}
}

// TestHTTPProbeV2InsecureTLS 覆盖 self-signed 证书：默认失败，insecure 时放行并采集证书信息。
func TestHTTPProbeV2InsecureTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tls-ok"))
	}))
	defer srv.Close()

	if _, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true); err == nil {
		t.Fatal("自签证书默认应校验失败")
	}

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{Insecure: true},
	}, true)
	if err != nil {
		t.Fatalf("insecure 应放行自签证书: %v", err)
	}
	if !report.TLS || report.TLSVersion == "" || report.CertExpiry == "" || report.CertDaysRemaining == nil {
		t.Fatalf("TLS 信息采集异常: %+v", report)
	}
	if report.Timings.TLS <= 0 {
		t.Fatalf("HTTPS 请求应有 tls 阶段: %+v", report.Timings)
	}
	assertPhasesExclusive(t, report.Timings)
	if report.Download.Bytes != int64(len("tls-ok")) {
		t.Fatalf("下载字节异常: %+v", report.Download)
	}
}

// TestHTTPProbeV2IgnoresEnvironmentProxy 验证 v2 同样禁用环境代理（否则代理会自行解析
// 目标并连接，绕过按解析 IP 做的 SSRF 校验）。
func TestHTTPProbeV2IgnoresEnvironmentProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")

	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Skipf("无法监听 0.0.0.0: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err != nil {
		t.Fatalf("应直连目标而不走环境代理: %v", err)
	}
	if report.Status != http.StatusOK || proxyHits.Load() != 0 {
		t.Fatalf("v2 探针不得使用环境代理：status=%d proxyHits=%d", report.Status, proxyHits.Load())
	}
}

// TestHTTPProbeV2ConnectionFailure 验证连接失败时不回传零值 Data。
func TestHTTPProbeV2ConnectionFailure(t *testing.T) {
	outcome, err := RunProbe(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://192.0.2.1:1", TimeoutMS: 500,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err == nil {
		t.Fatal("不可达目标应返回错误")
	}
	if len(outcome.Data) != 0 {
		t.Fatalf("连接失败时不应返回零值 Data，实际：%s", string(outcome.Data))
	}
}

// TestHTTPV2TraceSumMatchesTotal 直接覆盖计时器：多跳、无 TLS、无 DNS 等组合下
// 各阶段之和都等于 total（互斥、不重不漏）。
func TestHTTPV2TraceSumMatchesTotal(t *testing.T) {
	start := time.Now()
	trace := newHTTPV2Trace()
	trace.markStart(start)

	base := start
	dnsStart := base.Add(1 * time.Millisecond)
	dnsDone := dnsStart.Add(3 * time.Millisecond)
	trace.observeDNS(dnsStart, dnsDone)

	// 建连耗时由 Dialer 记录（不与 httptrace 的 ConnectStart/Done 混用）。
	trace.observeConnect(base.Add(4*time.Millisecond), base.Add(19*time.Millisecond))

	trace.mu.Lock()
	trace.tlsSet = true
	trace.tlsStart = base.Add(20 * time.Millisecond)
	trace.tlsDone = base.Add(40 * time.Millisecond)
	trace.mu.Unlock()

	// 两跳：首跳首个字节 + 最终响应首个字节。
	trace.mu.Lock()
	trace.hopFirstByte = []time.Time{base.Add(60 * time.Millisecond), base.Add(90 * time.Millisecond)}
	trace.mu.Unlock()

	timings := trace.finalize(start, base.Add(120*time.Millisecond))
	// 口径见 httpV2Trace.finalize（各段以上一段的结束时刻为起点）：
	//   dns     = 4 - 0            = 4    // 从请求起点算到解析结束
	//   connect = 19 - 4           = 15
	//   tls     = 40 - 19          = 21
	//   ttfb    = 60 - 40          = 20
	//   redirect= 90 - 60          = 30
	//   download= 120 - 90         = 30
	// 各段首尾相接，总和 120 == total。
	want := HTTPV2Timings{DNS: 4, Connect: 15, TLS: 21, TTFB: 20, Redirect: 30, Download: 30, Total: 120}
	got := timings
	compare := func(name string, a, b float64) {
		if math.Abs(a-b) > 0.5 {
			t.Fatalf("%s = %.3f，期望 %.3f（全部：%+v）", name, a, b, got)
		}
	}
	compare("dns", got.DNS, want.DNS)
	compare("connect", got.Connect, want.Connect)
	compare("tls", got.TLS, want.TLS)
	compare("ttfb", got.TTFB, want.TTFB)
	compare("redirect", got.Redirect, want.Redirect)
	compare("download", got.Download, want.Download)
	compare("total", got.Total, want.Total)
	assertPhasesExclusive(t, got)
}

// TestReadHTTPV2BodyLimits 覆盖正文读取的上限/截断语义（不经过网络）。
func TestReadHTTPV2BodyLimits(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		limit     int64
		wantBytes int64
		truncated bool
	}{
		{"short", "hello", 1024, 5, false},
		{"exact", strings.Repeat("a", 1024), 1024, 1024, false},
		{"over", strings.Repeat("a", 5000), 1024, 1024, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{
				Header: http.Header{},
				Body:   io.NopCloser(strings.NewReader(tc.body)),
			}
			download, _ := readHTTPV2Body(resp, tc.limit)
			if download.Bytes != tc.wantBytes || download.Truncated != tc.truncated {
				t.Fatalf("结果 %+v，期望 bytes=%d truncated=%v", download, tc.wantBytes, tc.truncated)
			}
		})
	}
}

// TestHTTPV2TraceDoesNotHookDNSOrConnect 守护计时器的回调选择：
// httptrace 是挂在 context 上的，我们自己的 DNS 查询用同一个 ctx 拨 UDP/TCP，
// net.Dialer 会为这些内部拨号也触发 ConnectStart/ConnectDone。若在 httptrace 里注册
// 这两个回调（v1 的口径），UDP 拨号的完成时刻会被当成 TCP 建连完成，connect 被算成
// 0、耗时挤进 tls。因此 v2 只由 Dialer 记录 dns/connect，httptrace 只负责 TLS 与首字节。
func TestHTTPV2TraceDoesNotHookDNSOrConnect(t *testing.T) {
	trace := newHTTPV2Trace()
	ct := trace.clientTrace()
	if ct.DNSStart != nil || ct.DNSDone != nil {
		t.Fatal("不得在 httptrace 里记录 DNS（会与 Dialer 的记录双计）")
	}
	if ct.ConnectStart != nil || ct.ConnectDone != nil {
		t.Fatal("不得在 httptrace 里记录建连（DNS 查询自身的拨号也会触发这两个回调）")
	}
	if ct.TLSHandshakeStart == nil || ct.TLSHandshakeDone == nil ||
		ct.GotConn == nil || ct.GotFirstResponseByte == nil {
		t.Fatal("TLS / GotConn / 首字节回调必须注册")
	}
}

// TestHTTPProbeV2SlowDNSServerPhases 覆盖慢速 DNS：解析耗时计入 dns 段，
// 建连时间由 Dialer 单独记录，不会被 DNS 吞掉或算成 0。
func TestHTTPProbeV2SlowDNSServerPhases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("解析 httptest 地址失败: %v", err)
	}

	const dnsDelay = 60 * time.Millisecond
	dns := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		time.Sleep(dnsDelay)
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
			aAnswer(t, "slow-dns.test.", "127.0.0.1", 60),
		})
		return resp, resp
	})

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://slow-dns.test:" + port + "/", TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{DNSServer: dns.addr},
	}, true)
	if err != nil {
		t.Fatalf("慢速 DNS 解析失败: %v", err)
	}
	if report.Timings.DNS < 50 {
		t.Fatalf("dns 段应包含 DNS 服务器延迟（≥50ms），实际 %+v", report.Timings)
	}
	if report.Timings.Connect < 0 || report.Timings.TTFB <= 0 {
		t.Fatalf("建连/首字节阶段异常: %+v", report.Timings)
	}
	assertPhasesExclusive(t, report.Timings)
	if report.Download.Bytes != int64(len("ok")) {
		t.Fatalf("下载字节异常: %+v", report.Download)
	}
}

// TestHTTPProbeV2HTTPSAlwaysHTTP11 覆盖「v2 统一只用 HTTP/1.1 计时」：
// 服务器即使声明了 ALPN h2（httptest.EnableHTTP2），探测也必须按 HTTP/1.1 完成，
// 结果里的 protocol 如实为 HTTP/1.1，且 tls 段单独计时大于 0。
//
// 为什么强制 1.1：h2 的流控、多路复用与连接复用会让「一次探测 = 一次握手 + 一次
// 响应」的阶段互斥计时失真（首字节回调与连接建立不再一一对应）。
func TestHTTPProbeV2HTTPSAlwaysHTTP11(t *testing.T) {
	var serverProto atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serverProto.Store(r.Proto)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("tls-h11"))
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	// 服务器只声明 h2：下面的 HTTP/1.1 必然是客户端主动降级的结果。
	if got := srv.TLS.NextProtos; len(got) != 1 || got[0] != "h2" {
		t.Fatalf("httptest 服务器 ALPN 期望 [h2]，实际 %v", got)
	}

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{Insecure: true},
	}, true)
	if err != nil {
		t.Fatalf("HTTPS 探测失败: %v", err)
	}
	if report.Protocol != "HTTP/1.1" {
		t.Fatalf("v2 必须按 HTTP/1.1 测量，protocol = %q", report.Protocol)
	}
	if got, _ := serverProto.Load().(string); got != "HTTP/1.1" {
		t.Fatalf("服务端看到的协议 = %q，期望 HTTP/1.1", got)
	}
	if !report.TLS || report.TLSVersion != "TLS 1.3" && report.TLSVersion != "TLS 1.2" {
		t.Fatalf("TLS 信息异常: %+v", report)
	}
	if report.Timings.TLS <= 0 {
		t.Fatalf("HTTPS 请求必须有大于 0 的 tls 段: %+v", report.Timings)
	}
	if report.Timings.Connect <= 0 || report.Timings.TTFB <= 0 {
		t.Fatalf("connect/ttfb 段应大于 0: %+v", report.Timings)
	}
	assertPhasesExclusive(t, report.Timings)
	if report.Download.Bytes != int64(len("tls-h11")) {
		t.Fatalf("下载字节异常: %+v", report.Download)
	}
}

// TestNewHTTPV2TransportDisablesH2 守护传输层配置：v2 必须显式关闭 h2
// （TLSNextProto 非 nil 空 map）、ALPN 只声明 http/1.1、响应头上限 256KB。
func TestNewHTTPV2TransportDisablesH2(t *testing.T) {
	transport := newHTTPV2Transport(false, &httpV2Dialer{dialer: &net.Dialer{}})
	if transport.ForceAttemptHTTP2 {
		t.Fatal("v2 不得开启 ForceAttemptHTTP2")
	}
	if transport.TLSNextProto == nil || len(transport.TLSNextProto) != 0 {
		t.Fatalf("TLSNextProto 必须是非 nil 空 map（net/http 文档化的关闭 h2 方式），实际 %v", transport.TLSNextProto)
	}
	if transport.TLSClientConfig == nil {
		t.Fatal("TLSClientConfig 必须存在（用于固定 ALPN）")
	}
	if got := transport.TLSClientConfig.NextProtos; len(got) != 1 || got[0] != "http/1.1" {
		t.Fatalf("ALPN 必须只声明 http/1.1，实际 %v", got)
	}
	if transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("未开启 insecure 时不得跳过证书校验")
	}
	if transport.MaxResponseHeaderBytes != 256<<10 {
		t.Fatalf("响应头上限应为 256KB，实际 %d", transport.MaxResponseHeaderBytes)
	}

	insecure := newHTTPV2Transport(true, &httpV2Dialer{dialer: &net.Dialer{}})
	if !insecure.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("insecure 时 TLSClientConfig 必须跳过证书校验")
	}
	if got := insecure.TLSClientConfig.NextProtos; len(got) != 1 || got[0] != "http/1.1" {
		t.Fatalf("insecure 时 ALPN 同样只能声明 http/1.1，实际 %v", got)
	}
}

// TestHTTPProbeV2RejectsOversizedResponseHeader 覆盖响应头上限 256KB：
// 超大响应头（异常/恶意服务端）必须直接报错，而不是把内存吃满或静默截断。
func TestHTTPProbeV2RejectsOversizedResponseHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("a", 300<<10))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("never"))
	}))
	defer srv.Close()

	_, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err == nil {
		t.Fatal("超大响应头必须报错，而不是把内存吃满")
	}
	// 错误文案会被 shortHTTPError 截到 100 字，这里两种写法都接受（取决于截断位置）。
	if msg := err.Error(); !strings.Contains(msg, "exceeded") && !strings.Contains(msg, "transport connection broken") {
		t.Fatalf("超大响应头应报 headers exceeded，实际: %v", err)
	}
	// 正常大小的响应头不受影响（上限不是 0）。
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("a", 64<<10))
		_, _ = w.Write([]byte("ok"))
	}))
	defer ok.Close()
	if _, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: ok.URL, TimeoutMS: 5000, HTTP: &model.HTTPOptions{},
	}, true); err != nil {
		t.Fatalf("64KB 响应头应正常放行: %v", err)
	}
}

// TestHTTPProbeRoutingRequiresV2 守护 v1/v2 路由：只有当 HTTP 参数确实需要 v2 能力
// （与服务端 httpOptionsRequireV2 同口径）或任务显式声明 probe.http.v2 时才走 v2。
//
// 目的：新服务端可能给所有 http 任务都带上空的 http 对象。若这类任务走 v2，
// 结果会变成新结构，老服务端解析会失败——所以空参数/全默认参数必须继续走 v1。
func TestHTTPProbeRoutingRequiresV2(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	cases := []struct {
		name   string
		opts   *model.HTTPOptions
		feats  []string
		wantV2 bool
	}{
		{"nil", nil, nil, false},
		{"empty", &model.HTTPOptions{}, nil, false},
		{"default-method", &model.HTTPOptions{Method: "GET"}, nil, false},
		{"follow-true", &model.HTTPOptions{FollowRedirect: boolPtr(true)}, nil, false},
		{"feature-declared", &model.HTTPOptions{}, []string{FeatureHTTPv2}, true},
		{"post", &model.HTTPOptions{Method: "POST"}, nil, true},
		{"headers", &model.HTTPOptions{Headers: map[string]string{"Accept": "*/*"}}, nil, true},
		{"cookie", &model.HTTPOptions{Cookie: "a=b"}, nil, true},
		{"insecure", &model.HTTPOptions{Insecure: true}, nil, true},
		{"follow-false", &model.HTTPOptions{FollowRedirect: boolPtr(false)}, nil, true},
		{"max-redirects", &model.HTTPOptions{MaxRedirects: 2}, nil, true},
		{"download-bytes", &model.HTTPOptions{DownloadBytes: 1024}, nil, true},
		{"include-headers", &model.HTTPOptions{IncludeHeaders: true}, nil, true},
		{"expect-status", &model.HTTPOptions{ExpectStatus: []int{200}}, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := httpProbeUsesV2(model.Job{Kind: KindHTTP, Target: srv.URL, HTTP: tc.opts, Features: tc.feats}); got != tc.wantV2 {
				t.Fatalf("httpProbeUsesV2 = %v，期望 %v", got, tc.wantV2)
			}
			outcome, err := RunProbe(context.Background(), model.Job{
				Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000, HTTP: tc.opts, Features: tc.feats,
			}, true)
			if err != nil {
				t.Fatalf("探测失败: %v", err)
			}
			hasTimings := strings.Contains(string(outcome.Data), `"timings"`)
			if hasTimings != tc.wantV2 {
				t.Fatalf("结果是否含 v2 字段 timings = %v，期望 %v：%s", hasTimings, tc.wantV2, outcome.Data)
			}
			hasKind := strings.Contains(string(outcome.Data), `"kind"`)
			if hasKind != tc.wantV2 {
				t.Fatalf("结果是否含 v2 字段 kind = %v，期望 %v：%s", hasKind, tc.wantV2, outcome.Data)
			}
		})
	}
}

// TestHTTPProbeBareTargetRejected 覆盖空 http 对象 + 裸域名目标：v1 与 v2 入口都要
// 给出与 v1 完全一致的 URL 形态错误，不能变成别的参数错误或「看起来成功」。
func TestHTTPProbeBareTargetRejected(t *testing.T) {
	const want = "无效的 URL：example.com（需要 http:// 或 https:// 开头）"
	jobs := map[string]model.Job{
		"v1":            {Kind: KindHTTP, Target: "example.com", TimeoutMS: 1000},
		"v2-empty-http": {Kind: KindHTTP, Target: "example.com", TimeoutMS: 1000, HTTP: &model.HTTPOptions{}},
		"v2-feature":    {Kind: KindHTTP, Target: "example.com", TimeoutMS: 1000, HTTP: &model.HTTPOptions{}, Features: []string{FeatureHTTPv2}},
	}
	for name, job := range jobs {
		t.Run(name, func(t *testing.T) {
			if _, err := RunProbe(context.Background(), job, true); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("错误文案应与 v1 逐字一致（%q），实际: %v", want, err)
			}
		})
	}

	// 其余形态（纯路径、非 http(s) 协议、空目标）同样报 URL 形态错误，
	// 而不是变成其他参数错误。
	for _, target := range []string{"/just/a/path", "ftp://example.com/", "  "} {
		if _, err := RunProbe(context.Background(), model.Job{
			Kind: KindHTTP, Target: target, TimeoutMS: 1000, HTTP: &model.HTTPOptions{},
		}, true); err == nil || !strings.Contains(err.Error(), "无效的 URL") || !strings.Contains(err.Error(), "需要 http:// 或 https:// 开头") {
			t.Fatalf("目标 %q 应报 URL 形态错误，实际: %v", target, err)
		}
	}

	// 直接调 v2 入口同样一致（URL 形态校验先于参数校验）。
	if _, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "example.com", TimeoutMS: 1000,
		HTTP: &model.HTTPOptions{Method: "DELETE"},
	}, true); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("URL 形态错误应优先于参数错误，实际: %v", err)
	}
}

// TestHTTPProbeV2RedirectLimitRequests 用请求计数断言跳转上限的边界：
// max_redirects=N 恰好允许 N 次跳转（共 N+1 个请求），第 N+1 次跳转在发出请求
// 之前就被拒绝，不会产生额外请求。
func TestHTTPProbeV2RedirectLimitRequests(t *testing.T) {
	newChain := func(t *testing.T) (*httptest.Server, *atomic.Int32) {
		t.Helper()
		var hits atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			var n int
			if _, err := fmt.Sscanf(r.URL.Path, "/%d", &n); err != nil {
				t.Errorf("非预期路径: %s", r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/%d", n+1), http.StatusFound)
		}))
		return srv, &hits
	}

	// 无限跳转链：max=N 时必须失败，且只发出 N+1 个请求。
	for _, max := range []int{1, 2} {
		srv, hits := newChain(t)
		_, err := HTTPProbeV2(context.Background(), model.Job{
			Kind: KindHTTP, Target: srv.URL + "/0", TimeoutMS: 5000,
			HTTP: &model.HTTPOptions{MaxRedirects: max},
		}, true)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "重定向次数过多") {
			t.Fatalf("max=%d：超过上限应报错，实际: %v", max, err)
		}
		if got := hits.Load(); got != int32(max+1) {
			t.Fatalf("max=%d：应恰好发出 %d 个请求（初始 + %d 次跳转），实际 %d", max, max+1, max, got)
		}
	}

	// max=0 视为未设置（omitempty），走缺省 5：第 6 次跳转前拒绝，共 6 个请求。
	srv, hits := newChain(t)
	_, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL + "/0", TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{MaxRedirects: 0},
	}, true)
	srv.Close()
	if err == nil || !strings.Contains(err.Error(), "超过 5 次") {
		t.Fatalf("max=0 应按缺省 5 次拒绝，实际: %v", err)
	}
	if got := hits.Load(); got != 6 {
		t.Fatalf("max=0：应发出 6 个请求，实际 %d", got)
	}

	// 恰好用完 N 次跳转时必须成功，且 redirects 如实计数。
	for _, n := range []int{1, 2} {
		var hits atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			var step int
			if _, err := fmt.Sscanf(r.URL.Path, "/%d", &step); err != nil {
				t.Errorf("非预期路径: %s", r.URL.Path)
				return
			}
			if step == n {
				_, _ = w.Write([]byte("done"))
				return
			}
			http.Redirect(w, r, fmt.Sprintf("/%d", step+1), http.StatusFound)
		}))
		report, err := HTTPProbeV2(context.Background(), model.Job{
			Kind: KindHTTP, Target: srv.URL + "/0", TimeoutMS: 5000,
			HTTP: &model.HTTPOptions{MaxRedirects: n},
		}, true)
		srv.Close()
		if err != nil {
			t.Fatalf("max=%d：恰好用完跳转次数不应报错: %v", n, err)
		}
		if report.Redirects != n || report.Status != http.StatusOK {
			t.Fatalf("max=%d：redirects=%d status=%d", n, report.Redirects, report.Status)
		}
		if got := hits.Load(); got != int32(n+1) {
			t.Fatalf("max=%d：应发出 %d 个请求，实际 %d", n, n+1, got)
		}
	}
}

// TestHTTPProbeV2RejectsUserinfo 覆盖带用户名/密码的地址：初始 URL 与重定向目标
// 都必须拒绝，且错误文案固定（不能把凭据回显到错误里）。
func TestHTTPProbeV2RejectsUserinfo(t *testing.T) {
	const want = "安全策略拦截：地址不能包含用户名或密码"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var hit atomic.Int32
		hit.Add(1)
		_, _ = w.Write([]byte("should-not-run"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	_, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://user:s3cr3t@" + host + "/", TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{},
	}, true)
	if err == nil || err.Error() != want {
		t.Fatalf("初始 URL 带 userinfo 应返回固定文案 %q，实际: %v", want, err)
	}

	// 重定向目标带 userinfo：同样是安全拦截，且不发出第二跳请求。
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://user:s3cr3t@"+strings.TrimPrefix(target.URL, "http://")+"/next", http.StatusFound)
	}))
	defer redirector.Close()

	_, err = HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: redirector.URL, TimeoutMS: 5000, HTTP: &model.HTTPOptions{},
	}, true)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("跳转目标带 userinfo 应被拦截（%q），实际: %v", want, err)
	}
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("错误文案不得回显密码: %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("被拦截的跳转目标不应收到请求，实际 %d 次", targetHits.Load())
	}

	// url/final_url 输出前一律去掉 userinfo（防御性：即使上游漏拦也不泄露）。
	parsed, parseErr := url.Parse("https://user:s3cr3t@example.com/path?q=1#frag")
	if parseErr != nil {
		t.Fatalf("解析测试 URL 失败: %v", parseErr)
	}
	if got := httpV2URLString(parsed); got != "https://example.com/path?q=1#frag" {
		t.Fatalf("httpV2URLString 应去掉 userinfo，实际 %q", got)
	}
	if parsed.User == nil {
		t.Fatal("httpV2URLString 不得修改入参")
	}
	if got := httpV2URLString(nil); got != "" {
		t.Fatalf("nil URL 应返回空串，实际 %q", got)
	}
	plain, _ := url.Parse("http://example.com/x")
	if got := httpV2URLString(plain); got != "http://example.com/x" {
		t.Fatalf("无 userinfo 时不应改写 URL，实际 %q", got)
	}
}

// TestCollectHTTPV2HeadersMasksSecrets 覆盖响应头脱敏扩展：除 set-cookie 外，
// 鉴权/令牌/密钥类头以及名称含 token/secret/session 的头都只保留存在性。
func TestCollectHTTPV2HeadersMasksSecrets(t *testing.T) {
	header := http.Header{
		"Set-Cookie":          {"sid=1; HttpOnly"},
		"Authorization":       {"Bearer abc123"},
		"Proxy-Authorization": {"Basic dXNlcjpwYXNz"},
		"Www-Authenticate":    {`Basic realm="corp"`},
		"X-Api-Key":           {"k-123456"},
		"X-Auth-Token":        {"t-abcdef"},
		"X-Csrf-Token":        {"c-1"},
		"X-Session-Id":        {"sess-9"},
		"X-Secret-Blob":       {"shhh"},
		"Server":              {"nginx"},
		"Content-Type":        {"text/plain"},
	}
	out := collectHTTPV2Headers(header)
	if len(out) != len(header) {
		t.Fatalf("每条响应头都应保留存在性：%d != %d", len(out), len(header))
	}

	// 名称必须已转小写且按名称排序（保证结果可比对）。
	names := make([]string, 0, len(out))
	masked := make(map[string]string, len(out))
	for _, h := range out {
		if h.Name != strings.ToLower(h.Name) {
			t.Fatalf("响应头名称应小写: %+v", h)
		}
		names = append(names, h.Name)
		masked[h.Name] = h.Value
	}
	if !sort.StringsAreSorted(names) {
		t.Fatalf("响应头应按名称排序: %v", names)
	}

	for _, name := range []string{
		"set-cookie", "authorization", "proxy-authorization", "www-authenticate",
		"x-api-key", "x-auth-token", "x-csrf-token", "x-session-id", "x-secret-blob",
	} {
		if got, ok := masked[name]; !ok || got != "***" {
			t.Fatalf("响应头 %s 必须脱敏为 ***（存在性保留），实际 %q（存在 %v）", name, got, ok)
		}
	}
	for name, want := range map[string]string{"server": "nginx", "content-type": "text/plain"} {
		if got := masked[name]; got != want {
			t.Fatalf("普通响应头 %s 不应被脱敏：%q != %q", name, got, want)
		}
	}
	if !httpV2HeaderNeedsMask("x-Amz-Security-Token") || httpV2HeaderNeedsMask("content-length") {
		t.Fatal("httpV2HeaderNeedsMask 判定异常（应不区分大小写地覆盖凭据类头）")
	}
}

// TestHTTPProbeV2IncludeHeadersMasksAuth 端到端验证脱敏：服务端下发的凭据类响应头
// 不得出现在结果 JSON 里。
func TestHTTPProbeV2IncludeHeadersMasksAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Authorization", "Bearer leaked-access-token")
		w.Header().Set("X-Api-Key", "leaked-api-key")
		w.Header().Set("Www-Authenticate", `Bearer realm="x"`)
		w.Header().Set("X-Session-Id", "leaked-session")
		w.Header().Set("Server", "test-server")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{IncludeHeaders: true},
	}, true)
	if err != nil {
		t.Fatalf("响应头采集失败: %v", err)
	}
	raw, _ := json.Marshal(report)
	for _, leak := range []string{"leaked-access-token", "leaked-api-key", "leaked-session", `realm="x"`} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("凭据类响应头泄漏到结果里: %q（%s）", leak, raw)
		}
	}
	if !strings.Contains(string(raw), "test-server") {
		t.Fatalf("普通响应头应正常输出: %s", raw)
	}
}

// TestHTTPProbeV2RelativeRedirect 覆盖相对跳转（Location 是 "/b"）：
// 解析后仍是同一主机，应正常跟随并如实记录 final_url/redirects。
func TestHTTPProbeV2RelativeRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b?x=1", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("relative-ok"))
	}))
	defer srv.Close()

	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: srv.URL + "/a", TimeoutMS: 5000, HTTP: &model.HTTPOptions{},
	}, true)
	if err != nil {
		t.Fatalf("相对跳转失败: %v", err)
	}
	if report.Status != http.StatusOK || report.Redirects != 1 {
		t.Fatalf("相对跳转结果异常: %+v", report)
	}
	if report.FinalURL != srv.URL+"/b?x=1" {
		t.Fatalf("final_url = %q，期望 %q", report.FinalURL, srv.URL+"/b?x=1")
	}
	if report.Download.Bytes != int64(len("relative-ok")) {
		t.Fatalf("下载字节异常: %+v", report.Download)
	}
	assertPhasesExclusive(t, report.Timings)
}

// TestHTTPProbeV2RedirectHTTPSDowngrade 覆盖 https→http 降级跳转：允许跟随，
// 且首跳的 tls 段照常计时（不被跳转吞掉或算成 0）。
func TestHTTPProbeV2RedirectHTTPSDowngrade(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("downgraded"))
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/after", http.StatusFound)
	}))
	defer secure.Close()

	// 自签证书需要 insecure；allowPrivate=true 让回环首跳与目标都放行。
	report, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: secure.URL, TimeoutMS: 5000,
		HTTP: &model.HTTPOptions{Insecure: true},
	}, true)
	if err != nil {
		t.Fatalf("https→http 降级跳转应允许: %v", err)
	}
	if report.Status != http.StatusOK || report.Redirects != 1 {
		t.Fatalf("降级跳转结果异常: %+v", report)
	}
	if !strings.HasPrefix(report.FinalURL, "http://") || !strings.HasSuffix(report.FinalURL, "/after") {
		t.Fatalf("final_url 应为降级后的 http 地址，实际 %q", report.FinalURL)
	}
	if !report.TLS || report.Timings.TLS <= 0 {
		t.Fatalf("首跳 HTTPS 的 tls 段应大于 0: %+v", report)
	}
	if report.Timings.Redirect <= 0 {
		t.Fatalf("发生跳转时 redirect 段应大于 0: %+v", report.Timings)
	}
	if report.Download.Bytes != int64(len("downgraded")) {
		t.Fatalf("下载字节异常: %+v", report.Download)
	}
	assertPhasesExclusive(t, report.Timings)
}

// allowLoopbackV4Only 是 SSRF 回归测试用的 guard：放行 IPv4 回环（httptest 只能监听
// 回环地址）、拦截其余全部地址。生产路径固定使用 IsBlockedProbeIP。
func allowLoopbackV4Only(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 127 {
		return false
	}
	return true
}

// TestHTTPProbeV2BlocksSensitiveRedirectTargets 覆盖跳转目标 SSRF 回归：
// 云元数据、IPv4-mapped 私网、IPv6 回环都必须被拦，且是在发请求之前拦下。
func TestHTTPProbeV2BlocksSensitiveRedirectTargets(t *testing.T) {
	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://[::ffff:10.0.0.1]/",
		"http://[::1]/",
		"http://10.0.0.5/",
	} {
		t.Run(target, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target, http.StatusFound)
			}))
			defer srv.Close()

			_, err := runHTTPProbeV2(context.Background(), model.Job{
				Kind: KindHTTP, Target: srv.URL, TimeoutMS: 5000, HTTP: &model.HTTPOptions{},
			}, false, allowLoopbackV4Only)
			if err == nil || !strings.Contains(err.Error(), "安全策略拦截") {
				t.Fatalf("跳转到 %s 应被拦截，实际: %v", target, err)
			}
		})
	}

	// 首跳本身是敏感地址：生产 guard 必须拦下，且不发出任何连接。
	if _, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://169.254.169.254/latest/meta-data/", TimeoutMS: 1000,
		HTTP: &model.HTTPOptions{},
	}, false); err == nil || !strings.Contains(err.Error(), "安全策略拦截") {
		t.Fatalf("云元数据首跳应被拦截，实际: %v", err)
	}
	if _, err := HTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://[::ffff:10.0.0.1]/", TimeoutMS: 1000,
		HTTP: &model.HTTPOptions{},
	}, false); err == nil || !strings.Contains(err.Error(), "安全策略拦截") {
		t.Fatalf("IPv4-mapped 私网首跳应被拦截，实际: %v", err)
	}
}

// TestHTTPProbeV2DNSRebindingFailsClosed 覆盖 DNS 重绑定/投毒：
//
//  1. 解析结果里只要混进一条私网地址就整次拒绝——不能「先试第一条」；
//  2. 每跳只解析一次并立即校验全部应答，第二次查询改答私网地址也没有可乘之机。
func TestHTTPProbeV2DNSRebindingFailsClosed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("should-not-run"))
	}))
	defer srv.Close()
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("解析 httptest 地址失败: %v", err)
	}

	// 同一应答里同时给一条可达的回环地址和一条私网地址。
	dns := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
			aAnswer(t, "rebind.test.", "127.0.0.1", 1),
			aAnswer(t, "rebind.test.", "10.11.12.13", 1),
		})
		return resp, resp
	})
	_, err = runHTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://rebind.test:" + port + "/", TimeoutMS: 3000,
		HTTP: &model.HTTPOptions{DNSServer: dns.addr},
	}, false, allowLoopbackV4Only)
	if err == nil || !strings.Contains(err.Error(), "安全策略拦截") || !strings.Contains(err.Error(), "10.11.12.13") {
		t.Fatalf("应答里含私网地址时必须拦截并指出地址，实际: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("解析出私网地址时不得发出任何请求，实际 %d 次", hits.Load())
	}

	// 首次答公网、再次改答私网（典型重绑定）：解析只发生一次，没有第二次机会。
	var queries atomic.Int32
	dns2 := startFakeDNS(t, func(query []byte) ([]byte, []byte) {
		n := queries.Add(1)
		addr := "93.184.216.34"
		if n > 1 {
			addr = "10.11.12.13"
		}
		resp := buildDNSResponse(t, query, false, dnsmessage.RCodeSuccess, []dnsmessage.Resource{
			aAnswer(t, "flip.test.", addr, 1),
		})
		return resp, resp
	})
	_, _ = runHTTPProbeV2(context.Background(), model.Job{
		Kind: KindHTTP, Target: "http://flip.test:" + port + "/", TimeoutMS: 400,
		HTTP: &model.HTTPOptions{DNSServer: dns2.addr},
	}, false, allowLoopbackV4Only)
	if got := queries.Load(); got != 1 {
		t.Fatalf("每跳只应解析一次（重绑定没有第二次机会），实际 %d 次", got)
	}
	if hits.Load() != 0 {
		t.Fatalf("解析到公网地址但目标未连通时不应打通本地服务器，实际 %d 次", hits.Load())
	}
}

// TestHTTPV2FinalizeClampsAbnormalTimestamps 是属性式测试：在随机/异常时间戳组合下
// （乱序、早于起点、晚于结束、缺段、多跳），各段都必须 >= 0 且 sum 严格等于 total。
func TestHTTPV2FinalizeClampsAbnormalTimestamps(t *testing.T) {
	rng := rand.New(rand.NewSource(20251208))
	base := time.Now()
	pickOffset := func() time.Duration {
		// 覆盖负值（时钟回拨/早于起点）与跨越结束时刻的正值。
		return time.Duration(rng.Intn(41)-20) * time.Millisecond
	}

	assert := func(t *testing.T, timings HTTPV2Timings) {
		t.Helper()
		for name, v := range map[string]float64{
			"dns": timings.DNS, "connect": timings.Connect, "tls": timings.TLS,
			"ttfb": timings.TTFB, "redirect": timings.Redirect, "download": timings.Download,
			"total": timings.Total,
		} {
			if v < 0 {
				t.Fatalf("阶段 %s 为负值: %+v", name, timings)
			}
		}
		sum := timings.DNS + timings.Connect + timings.TLS +
			timings.TTFB + timings.Redirect + timings.Download
		if sum != timings.Total {
			t.Fatalf("sum(%v) = %.6f 与 total %.6f 不严格相等: %+v", sum, sum, timings.Total, timings)
		}
	}

	for i := 0; i < 500; i++ {
		trace := newHTTPV2Trace()
		start := base.Add(pickOffset())
		trace.markStart(start)

		trace.mu.Lock()
		if rng.Intn(2) == 0 {
			trace.dnsSet = true
			trace.dnsDone = start.Add(pickOffset())
		}
		if rng.Intn(2) == 0 {
			trace.connSet = true
			trace.connDone = start.Add(pickOffset())
		}
		if rng.Intn(2) == 0 {
			trace.tlsSet = true
			trace.tlsDone = start.Add(pickOffset())
		}
		hops := rng.Intn(4) // 0 表示没有任何首字节回调（例如请求失败）
		for h := 0; h < hops; h++ {
			trace.hopFirstByte = append(trace.hopFirstByte, start.Add(pickOffset()))
		}
		trace.mu.Unlock()

		end := start.Add(pickOffset())
		timings := trace.finalize(start, end)
		assert(t, timings)

		// total 不应超过真实经过的时间（各段按微秒截断，只会更小）。
		if elapsed := durationMs(end.Sub(start)); timings.Total > elapsed+1e-9 && elapsed > 0 {
			t.Fatalf("total %.6f 超过了经过时间 %.6f: %+v", timings.Total, elapsed, timings)
		}
	}

	// 极端组合：所有边界都晚于结束时刻 / 都早于起点。
	trace := newHTTPV2Trace()
	trace.markStart(base)
	trace.mu.Lock()
	trace.dnsSet, trace.dnsDone = true, base.Add(time.Hour)
	trace.connSet, trace.connDone = true, base.Add(2*time.Hour)
	trace.tlsSet, trace.tlsDone = true, base.Add(3*time.Hour)
	trace.hopFirstByte = []time.Time{base.Add(4 * time.Hour), base.Add(5 * time.Hour)}
	trace.mu.Unlock()
	assert(t, trace.finalize(base, base.Add(time.Minute)))

	trace = newHTTPV2Trace()
	trace.markStart(base)
	trace.mu.Lock()
	trace.dnsSet, trace.dnsDone = true, base.Add(-time.Hour)
	trace.connSet, trace.connDone = true, base.Add(-time.Minute)
	trace.tlsSet, trace.tlsDone = true, base.Add(-time.Second)
	trace.hopFirstByte = []time.Time{base.Add(-time.Millisecond), base.Add(-time.Nanosecond)}
	trace.mu.Unlock()
	assert(t, trace.finalize(base, base.Add(time.Minute)))

	// end 早于 start（时钟回拨到过去）：total 钳到 0，仍然非负且 sum == total。
	trace = newHTTPV2Trace()
	trace.markStart(base)
	assert(t, trace.finalize(base, base.Add(-time.Second)))
}
