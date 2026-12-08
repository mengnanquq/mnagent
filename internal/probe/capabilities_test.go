package probe

import (
	"strings"
	"testing"

	"github.com/mengnanquq/mnagent/internal/model"
)

// TestCapabilitiesReturnsCopy 验证能力列表对外只读：调用方修改返回值不能影响上报内容。
func TestCapabilitiesReturnsCopy(t *testing.T) {
	got := Capabilities()
	if len(got) == 0 {
		t.Fatal("应至少上报一个已实现能力")
	}
	got[0] = "tampered"
	if Capabilities()[0] == "tampered" {
		t.Fatal("Capabilities() 必须返回副本")
	}
}

// TestCapabilitiesHeaderMatchesList 验证 HTTP 头取值与列表一致（服务端两种通道比对用）。
func TestCapabilitiesHeaderMatchesList(t *testing.T) {
	if want, got := strings.Join(Capabilities(), ","), CapabilitiesHeader(); want != got {
		t.Fatalf("能力头 = %q，期望 %q", got, want)
	}
}

// TestImplementedCapabilities 守护「只有实现完成的能力才允许上报」。
// 新增能力时同步更新本用例，避免把未实现的 v2 参数暴露给服务端（会导致静默按默认值执行）。
func TestImplementedCapabilities(t *testing.T) {
	for _, name := range []string{FeatureDNSv2, FeaturePingv2, FeatureHTTPv2} {
		if !supportsFeature(name) {
			t.Fatalf("已实现的能力 %s 未上报", name)
		}
	}
	// probe.mtr.v1 还取决于平台与本机权限：不可用时不得上报（见 TestMTRCapabilityMatchesSupport）。
	if !MTRSupported() && supportsFeature(FeatureMTRv1) {
		t.Fatalf("MTR 不可用时不得上报 %s", FeatureMTRv1)
	}
}

// TestJobFeatures 验证结果里的 features 只反映任务实际用到的能力。
func TestJobFeatures(t *testing.T) {
	if feats := JobFeatures(model.Job{Kind: KindPing, Target: "1.1.1.1"}); len(feats) != 1 || feats[0] != FeaturePingv2 {
		t.Fatalf("ping 任务应带 %s，实际 %+v", FeaturePingv2, feats)
	}
	if feats := JobFeatures(model.Job{Kind: KindTCPing, Target: "1.1.1.1:443"}); len(feats) != 0 {
		t.Fatalf("tcping 任务不应带 v2 特性，实际 %+v", feats)
	}
	job := model.Job{Kind: KindDNS, Target: "example.com", DNS: &model.DNSOptions{Server: "8.8.8.8"}}
	if feats := JobFeatures(job); len(feats) != 1 || feats[0] != FeatureDNSv2 {
		t.Fatalf("指定 DNS 服务器的任务应带 %s，实际 %+v", FeatureDNSv2, feats)
	}
	job.DNS.Server = ""
	if feats := JobFeatures(job); len(feats) != 0 {
		t.Fatalf("走系统解析器的 dns 任务不应带 v2 特性，实际 %+v", feats)
	}

	httpJob := model.Job{Kind: KindHTTP, Target: "https://example.com/", HTTP: &model.HTTPOptions{Method: "POST"}}
	if feats := JobFeatures(httpJob); len(feats) != 1 || feats[0] != FeatureHTTPv2 {
		t.Fatalf("需要 v2 能力的 http 任务应带 %s，实际 %+v", FeatureHTTPv2, feats)
	}
	// 只下发空 http 对象（或全是默认值）时不走 v2，也不得声明 probe.http.v2：
	// 结果仍是老结构，声明 v2 会让服务端误以为拿到了新字段。
	for _, h := range []*model.HTTPOptions{{}, {Method: "GET"}, {FollowRedirect: boolPtr(true)}} {
		if feats := JobFeatures(model.Job{Kind: KindHTTP, Target: "https://example.com/", HTTP: h}); len(feats) != 0 {
			t.Fatalf("无 v2 参数的 http 任务不应带特性（%+v），实际 %+v", h, feats)
		}
	}
	if feats := JobFeatures(model.Job{Kind: KindHTTP, Target: "https://example.com/"}); len(feats) != 0 {
		t.Fatalf("老 http 任务不应带 v2 特性，实际 %+v", feats)
	}
}
