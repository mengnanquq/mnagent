package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestJobLegacyJSONUnchanged 守护老字段的 JSON 名与编码结果不受 v2 增量字段影响：
// 老服务端下发的任务与回传的结果必须逐字节保持原样。
func TestJobLegacyJSONUnchanged(t *testing.T) {
	raw := `{"id":"j1","kind":"ping","target":"1.1.1.1","hops":20,"port":443,"protocol":"tcp","count":4,"query":"A","timeout_ms":15000}`
	var job Job
	if err := json.Unmarshal([]byte(raw), &job); err != nil {
		t.Fatalf("解析老任务失败: %v", err)
	}
	if job.DNS != nil || job.HTTP != nil || job.MTR != nil || job.Features != nil {
		t.Fatalf("老任务不应带回 v2 字段: %+v", job)
	}
	out, err := json.Marshal(job)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	if string(out) != raw {
		t.Fatalf("老字段 JSON 应逐字节不变:\n期望 %s\n实际 %s", raw, out)
	}
}

// TestJobV2OptionsJSON 覆盖 v2 参数结构的 JSON 名（必须与机器人侧契约一致）。
func TestJobV2OptionsJSON(t *testing.T) {
	raw := `{"id":"j2","kind":"dns","target":"example.com","timeout_ms":15000,` +
		`"dns":{"record_type":"ANY","server":"8.8.8.8:53","tcp":true,"timeout_ms":3000},` +
		`"http":{"method":"POST","headers":{"Accept":"*/*"},"cookie":"a=b","dns_server":"1.1.1.1:53",` +
		`"insecure":true,"follow_redirect":true,"max_redirects":5,"download_bytes":1024,` +
		`"include_headers":true,"expect_status":[200,204]},` +
		`"mtr":{"rounds":10,"interval_ms":200,"max_ttl":30,"protocol":"icmp"},` +
		`"features":["probe.dns.v2"]}`
	var job Job
	if err := json.Unmarshal([]byte(raw), &job); err != nil {
		t.Fatalf("解析 v2 任务失败: %v", err)
	}
	if job.DNS == nil || job.DNS.RecordType != "ANY" || job.DNS.Server != "8.8.8.8:53" || !job.DNS.TCP || job.DNS.TimeoutMS != 3000 {
		t.Fatalf("dns 参数解析异常: %+v", job.DNS)
	}
	if job.HTTP == nil || job.HTTP.Method != "POST" || job.HTTP.Headers["Accept"] != "*/*" ||
		job.HTTP.Cookie != "a=b" || job.HTTP.DNSServer != "1.1.1.1:53" || !job.HTTP.Insecure ||
		job.HTTP.FollowRedirect == nil || !*job.HTTP.FollowRedirect || job.HTTP.MaxRedirects != 5 ||
		job.HTTP.DownloadBytes != 1024 ||
		!job.HTTP.IncludeHeaders || len(job.HTTP.ExpectStatus) != 2 || job.HTTP.ExpectStatus[1] != 204 {
		t.Fatalf("http 参数解析异常: %+v", job.HTTP)
	}
	if job.MTR == nil || job.MTR.Rounds != 10 || job.MTR.IntervalMS != 200 || job.MTR.MaxTTL != 30 || job.MTR.Protocol != "icmp" {
		t.Fatalf("mtr 参数解析异常: %+v", job.MTR)
	}
	if len(job.Features) != 1 || job.Features[0] != "probe.dns.v2" {
		t.Fatalf("features 解析异常: %+v", job.Features)
	}

	round, err := json.Marshal(job)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	var again Job
	if err := json.Unmarshal(round, &again); err != nil {
		t.Fatalf("往返解析失败: %v", err)
	}
	if again.DNS == nil || again.DNS.Server != "8.8.8.8:53" || again.MTR == nil || again.MTR.Protocol != "icmp" {
		t.Fatalf("往返后 v2 字段丢失: %+v", again)
	}
}

// TestJobHTTPFollowRedirectTriState 守护 http.follow_redirect 的三态语义：
// 没下发（nil）= 默认跟随跳转；显式 false = 不跟随。
// 用 bool + omitempty 时 false 与「未下发」在 JSON 上不可区分，探针无从判断，
// 因此契约用指针表示。
func TestJobHTTPFollowRedirectTriState(t *testing.T) {
	var absent HTTPOptions
	if err := json.Unmarshal([]byte(`{}`), &absent); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if absent.FollowRedirect != nil {
		t.Fatalf("未下发时应为 nil（默认跟随），实际 %v", *absent.FollowRedirect)
	}

	disabled := false
	var off HTTPOptions
	if err := json.Unmarshal([]byte(`{"follow_redirect":false}`), &off); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if off.FollowRedirect == nil || *off.FollowRedirect {
		t.Fatalf("显式 false 应保留指针语义，实际 %+v", off.FollowRedirect)
	}
	raw, err := json.Marshal(HTTPOptions{FollowRedirect: &disabled})
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	if string(raw) != `{"follow_redirect":false}` {
		t.Fatalf("显式 false 必须能表达出来，实际 %s", raw)
	}
}

// TestResultFeaturesOmitEmpty 验证 Result 新增的 features 字段不影响老回传报文。
func TestResultFeaturesOmitEmpty(t *testing.T) {
	out, err := json.Marshal(Result{ID: "j1", ExitCode: 0})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "features") {
		t.Fatalf("无特性时不应输出 features 字段: %s", out)
	}
	out, err = json.Marshal(Result{ID: "j1", Features: []string{"probe.ping.v2"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"features":["probe.ping.v2"]`) {
		t.Fatalf("features 序列化异常: %s", out)
	}
}
