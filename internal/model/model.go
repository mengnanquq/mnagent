package model

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	// ErrUnauthorized 表示机器人拒绝了令牌，通常意味着配置错误或令牌已轮换。
	ErrUnauthorized = errors.New("接入令牌被拒绝（请检查 /host 配置与本机令牌是否一致）")

	// ErrUpdating 表示正在应用自动更新，暂停轮询。
	ErrUpdating = errors.New("正在应用更新")
)

// Job 是机器人下发的探测任务，字段与机器人侧 internal/agent 的 Job 保持一致。
//
// Kind 决定执行方式：空/"trace" 走 nexttrace；"miaospeed" 走 miaospeed 代理测速；
// "ping"/"tcping"/"http"/"dns" 由本进程内的探针实现（不依赖外部二进制）。
//
// DNS/HTTP/MTR/Features 是对标阿里云拨测新增的 v2 增量字段，全部 omitempty：
// 老服务端不下发这些字段时保持既有行为；老探针（不认识这些字段）会静默忽略，
// 因此服务端必须靠能力协商（capabilities）决定是否下发，不能只看请求参数。
type Job struct {
	ID        string `json:"id"`
	Kind      string `json:"kind,omitempty"`
	Target    string `json:"target"`
	Hops      int    `json:"hops,omitempty"`
	Port      int    `json:"port,omitempty"`
	Protocol  string `json:"protocol,omitempty"`
	Count     int    `json:"count,omitempty"`
	Query     string `json:"query,omitempty"`
	TimeoutMS int64  `json:"timeout_ms"`

	DNS      *DNSOptions  `json:"dns,omitempty"`      // dns 探针 v2 参数（未设置或 server 为空时走旧解析路径）
	HTTP     *HTTPOptions `json:"http,omitempty"`     // http 探针 v2 参数（为 nil 时走旧路径）
	MTR      *MTROptions  `json:"mtr,omitempty"`      // mtr 探针参数（v1 仅 ICMP 逐跳统计）
	Features []string     `json:"features,omitempty"` // 服务端要求的特性名，仅供日志与兼容判定，agent 可忽略
}

// DNSOptions 是 dns 探针 v2 参数（服务端 backend-plan §3.1）。
// Server 为空时完全沿用旧的系统解析器路径；非空时直连该 DNS 服务器。
type DNSOptions struct {
	RecordType string `json:"record_type,omitempty"` // A/AAAA/CNAME/MX/NS/TXT/PTR/ANY
	Server     string `json:"server,omitempty"`      // 如 8.8.8.8、8.8.8.8:53、[2001:4860:4860::8888]:53
	TCP        bool   `json:"tcp,omitempty"`         // 强制走 TCP（默认 UDP，响应被截断时自动转 TCP）
	TimeoutMS  int64  `json:"timeout_ms,omitempty"`  // 单次查询超时，缺省沿用任务超时
}

// HTTPOptions 是 http 探针 v2 参数。任务带该结构体（非 nil）时探针走 v2 路径，
// 为 nil 时严格沿用旧的 HTTPProbe（结果 JSON 逐字节不变）。
type HTTPOptions struct {
	Method    string            `json:"method,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Cookie    string            `json:"cookie,omitempty"`
	DNSServer string            `json:"dns_server,omitempty"`
	Insecure  bool              `json:"insecure,omitempty"`
	// FollowRedirect 默认跟随重定向；用指针区分「没下发」与「显式下发 false」。
	// 显式 false 时探针不跟随跳转，结果里的 status 保留 3xx 且 redirects=0。
	FollowRedirect *bool `json:"follow_redirect,omitempty"`
	MaxRedirects   int   `json:"max_redirects,omitempty"`
	DownloadBytes  int64 `json:"download_bytes,omitempty"`
	IncludeHeaders bool  `json:"include_headers,omitempty"`
	ExpectStatus   []int `json:"expect_status,omitempty"`
}

// MTROptions 是 mtr 探针参数（服务端 backend-plan §3.1）。
// 数值缺省为 10 轮 / 1000ms / 30 跳，探针侧会再夹一次区间；
// v1 只支持 ICMP，Protocol 非空且不是 icmp 时直接报错，不会静默降级。
// 探针只有平台与权限都可用时才上报 probe.mtr.v1。
type MTROptions struct {
	Rounds     int    `json:"rounds,omitempty"`
	IntervalMS int64  `json:"interval_ms,omitempty"`
	MaxTTL     int    `json:"max_ttl,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
}

// 任务超时的夹取区间。
var (
	JobMinTimeout          = 5 * time.Second
	JobMaxTimeout          = 10 * time.Minute
	JobMiaospeedMaxTimeout = 3 * time.Hour
)

// NormalizedKind 返回归一化后的任务类型：去除首尾空白并转小写，空值按 trace 处理。
func (j Job) NormalizedKind() string {
	kind := strings.ToLower(strings.TrimSpace(j.Kind))
	if kind == "" {
		return "trace"
	}
	return kind
}

// Timeout 返回任务执行超时，并夹在合理区间内，避免异常值让进程挂死或秒退。
func (j Job) Timeout() time.Duration {
	timeout := time.Duration(j.TimeoutMS) * time.Millisecond
	if timeout < JobMinTimeout {
		timeout = JobMinTimeout
	}
	maxTimeout := JobMaxTimeout
	if j.NormalizedKind() == "miaospeed" {
		maxTimeout = JobMiaospeedMaxTimeout
	}
	if timeout > maxTimeout {
		timeout = maxTimeout
	}
	return timeout
}

// Result 是回传给机器人的执行结果，字段与机器人侧 internal/agent 的 Result 保持一致。
// Data 携带结构化探针结果（ping/tcping/http/dns），由机器人负责排版展示。
type Result struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind,omitempty"`
	Output   string          `json:"output"`
	ExitCode int             `json:"exit_code"`
	Error    string          `json:"error,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
	// Features 是本次结果实际生效的探针特性名，便于服务端排障（老服务端忽略该字段）。
	Features []string `json:"features,omitempty"`
}

// Progress 表示长时间任务（如 miaospeed 节点测速）的实时执行进度。
type Progress struct {
	ID       string          `json:"id"`
	Current  int             `json:"current"`
	Total    int             `json:"total"`
	NodeName string          `json:"node_name,omitempty"`
	Stage    string          `json:"stage,omitempty"`
	NodeData json.RawMessage `json:"node_data,omitempty"`
}

// ProgressResponse 是服务端对进度上报的响应。
type ProgressResponse struct {
	Cancel bool `json:"cancel,omitempty"`
}
