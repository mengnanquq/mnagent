package probe

import (
	"slices"
	"strings"

	"github.com/mengnanquq/mnagent/internal/model"
)

// 探针能力（特性）名。服务端据此判断能否下发 v2 参数：老探针不认识新字段会静默
// 忽略，把 v2 参数当默认值执行（例如把 DNS 服务器参数忽略成系统解析器），
// 结果语义错误但表面上「成功」，所以能力上报是强制的兼容闸门。
//
// 命名与机器人侧 backend-plan §3.3 的特性表一致。
const (
	// FeatureDNSv2：可指定 DNS 服务器、支持 ANY 与非系统解析器记录类型。
	FeatureDNSv2 = "probe.dns.v2"
	// FeaturePingv2：ping 逐包明细（seq/rtt/ttl）与标准差。
	FeaturePingv2 = "probe.ping.v2"
	// FeatureHTTPv2：可指定 method/headers/cookie/dns_server/insecure/跳转控制/
	// 下载字节/全量响应头，并输出阶段互斥计时。
	FeatureHTTPv2 = "probe.http.v2"
	// FeatureMTRv1：MTR（ICMP 逐跳统计）。
	FeatureMTRv1 = "probe.mtr.v1"
)

// capabilities 是本二进制实际实现并可安全使用的特性列表。
//
// 只有真正实现且测试覆盖的能力才能出现在这里：一旦上报，服务端就会把对应 v2
// 参数下发给该探针，漏做或半成品会导致「静默按默认参数执行」的错误结果。
// probe.dns.v2 / probe.ping.v2 / probe.http.v2 在本分支（feat/boce-*）内实现；
// probe.mtr.v1 还多一层限制：只有平台实现且本机能创建 ICMP 套接字时才上报
// （启动时探测一次），否则服务端会下发跑不起来或结果失真的 mtr 任务。
var capabilities = buildCapabilities()

// buildCapabilities 按「已实现 + 本机可用」计算上报列表，顺序固定。
func buildCapabilities() []string {
	feats := []string{FeatureDNSv2, FeaturePingv2, FeatureHTTPv2}
	if MTRSupported() {
		feats = append(feats, FeatureMTRv1)
	}
	return feats
}

// Capabilities 返回本探针已实现的能力列表（只读副本，调用方可随意修改）。
// 结果顺序固定，便于服务端与日志比对。
func Capabilities() []string {
	return slices.Clone(capabilities)
}

// CapabilitiesHeader 返回用于 HTTP 请求头 X-Agent-Features 的逗号分隔串。
func CapabilitiesHeader() string {
	return strings.Join(capabilities, ",")
}

// supportsFeature 判断本探针是否具备某个特性。
func supportsFeature(name string) bool {
	return slices.Contains(capabilities, name)
}

// JobFeatures 返回执行该任务时实际生效的特性名，供结果回传（便于服务端排障）。
// 只按任务实际用到的 v2 参数判定，普通任务返回空（omitempty 不产生额外字段）。
func JobFeatures(job model.Job) []string {
	var feats []string
	if job.DNS != nil && strings.TrimSpace(job.DNS.Server) != "" && supportsFeature(FeatureDNSv2) {
		feats = append(feats, FeatureDNSv2)
	}
	if supportsFeature(FeaturePingv2) && ProbeKind(job) == KindPing {
		feats = append(feats, FeaturePingv2)
	}
	if supportsFeature(FeatureMTRv1) && ProbeKind(job) == KindMTR {
		feats = append(feats, FeatureMTRv1)
	}
	if ProbeKind(job) == KindHTTP && supportsFeature(FeatureHTTPv2) && httpProbeUsesV2(job) {
		feats = append(feats, FeatureHTTPv2)
	}
	return feats
}
