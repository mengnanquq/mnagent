package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/mengnanquq/mnagent/internal/config"
	"github.com/mengnanquq/mnagent/internal/model"
	"github.com/mengnanquq/mnagent/internal/probe"
)

// Version 是当前客户端版本。
var Version = "dev"

// maxResponseBytes 限制解析响应体时读取的字节数（16MB），支持超大代理配置与多节点订阅的整体下发。
const maxResponseBytes = 16 << 20

// maxResultAttempts 是回传结果的最大尝试次数（结果按任务 ID 幂等，重试安全）。
const maxResultAttempts = 3

// 长轮询为空时的防热循环退避：服务端若立刻返回 204（长轮询未真正挂起），
// 客户端必须自行退避，否则会形成每秒数百次请求的热循环。
const (
	emptyPollFastThreshold = time.Second
	emptyPollMinBackoff    = 200 * time.Millisecond
	emptyPollMaxBackoff    = 500 * time.Millisecond
)

// Client 负责与机器人的 agent 端点通信。
type Client struct {
	baseURL string
	host    string
	version string
	// 能力列表不在这里冗余保存：ws.go 的 meta 与 X-Agent-Features 头统一取
	// probe.Capabilities()，单一事实来源，避免两处各自维护导致不一致。
	tokens *config.TokenSource
	http   *http.Client
	// results 使用独立客户端：/results 可能上传 16MB，慢速网络下不能沿用长轮询的短超时。
	resultsHTTP        *http.Client
	resultTimeout      time.Duration // 单次上传超时
	resultTotalTimeout time.Duration // 一次 SendResult（含重试）的整体预算

	paused atomic.Bool // 更新期间暂停轮询，避免新旧版本交替领取任务。

	// WebSocket 长连接（可用时优先使用，否则回退 HTTP）
	wsDisabled bool
	wsHTTP     *http.Client
	wsOnce     sync.Once
	ws         atomic.Pointer[websocket.Conn]
	wsJobs     chan *model.Job
	wsCancel   chan *model.Job   // 取消指令独立队列，读循环永不为它阻塞
	wsReject   chan model.Result // 队列满时的失败结果，由独立协程回传，避免阻塞读循环
	wsAck      atomic.Bool       // 当前连接的机器人是否会确认结果（hello 声明）
	// wsAckTimeout 是等待机器人确认结果的上限。放实例字段避免测试改全局变量时
	// 与上一用例泄漏的 wsLoop/wsRejectLoop 发生数据竞争。
	wsAckTimeout time.Duration

	// wsRejectMu/wsRejectStop/wsRejectWG 用于退出时与失败回传协程同步：
	// FailPending 先通知 wsRejectLoop 停止取新条目，再等待其在途 SendResult
	// 结束，避免进程退出时截断最后一条结果。wsRejectHalt 阻止退出阶段
	// 重新建立连接时再启动新的回传协程。
	wsRejectMu   sync.Mutex
	wsRejectStop chan struct{}
	wsRejectWG   sync.WaitGroup
	wsRejectHalt bool
	wsRejectBusy atomic.Int32 // 正在回传的残留结果数（用于退出告警计数）

	// wsCancelOverflow 承接 wsCancel 满后的取消指令，并配合 wsCancelNotify
	// 唤醒 Poll；普通任务再多也不能挤掉取消指令。wsCancelOverflow 达到硬上限
	// 后丢弃最旧条目，wsCancelDropped 记录累计丢弃数用于节流告警。
	wsCancelMu       sync.Mutex
	wsCancelOverflow []*model.Job
	wsCancelDropped  int
	wsCancelNotify   chan struct{}

	ackMu sync.Mutex
	// acks 记录每个结果 ID 的 ack 等待者（同一 ID 可能因重试/重发出现多个并发等待者）。
	acks map[string][]chan struct{}
}

// New 构建通信客户端；轮询超时略大于机器人侧的长轮询保持时间。
func New(cfg *config.Config) *Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 15 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	resultTimeout := cfg.ResultTimeout
	if resultTimeout <= 0 {
		resultTimeout = config.DefaultResultTimeout
	}
	// 整体预算默认 6 分钟；用户显式把单次超时调得更大时，整体预算跟随放大，
	// 避免自定义配置被静默截断。
	resultTotalTimeout := config.DefaultResultTotalTimeout
	if resultTimeout > resultTotalTimeout {
		resultTotalTimeout = resultTimeout
	}
	return &Client{
		baseURL:      cfg.BotURL,
		version:      Version,
		tokens:       cfg.Tokens,
		wsAckTimeout: 10 * time.Second,
		http: &http.Client{
			Transport: transport,
			Timeout:   cfg.PollTimeout,
		},
		resultsHTTP: &http.Client{
			Transport: transport,
			Timeout:   resultTimeout,
		},
		resultTimeout:      resultTimeout,
		resultTotalTimeout: resultTotalTimeout,
		wsDisabled:         wsDisabledByEnv(),
		wsHTTP:             newWSHTTPClient(),
		wsJobs:             make(chan *model.Job, wsJobsCapacity),
		wsCancel:           make(chan *model.Job, wsCancelCapacity),
		wsCancelNotify:     make(chan struct{}, 1),
		wsReject:           make(chan model.Result, 64),
	}
}

// SetPaused 设置更新暂停状态；暂停时断开长连接，避免机器人继续推送任务。
func (c *Client) SetPaused(paused bool) {
	c.paused.Store(paused)
	if paused {
		if conn := c.ws.Load(); conn != nil {
			_ = conn.Close(websocket.StatusGoingAway, "agent updating")
		}
	}
}

// Poll 领取一个任务；无任务时返回 (nil, nil)。
func (c *Client) Poll(ctx context.Context) (*model.Job, error) {
	if c.paused.Load() {
		return nil, model.ErrUpdating
	}
	c.startWS(ctx)
	// 取消指令优先于普通任务，避免排队取消被前面的长任务拖住。
	if job := c.takeWSCancel(); job != nil {
		return job, nil
	}
	// 先取走长连接已推送的任务（含断线前缓冲的）
	select {
	case job := <-c.wsJobs:
		return job, nil
	default:
	}
	if c.WSConnected() {
		return c.pollWS(ctx)
	}
	pollStart := time.Now()
	resp, err := c.do(ctx, http.MethodPost, "/jobs", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent:
		if err := c.waitEmptyPoll(ctx, time.Since(pollStart)); err != nil {
			return nil, err
		}
		return nil, nil
	case http.StatusOK:
		var job model.Job
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(&job); err != nil {
			return nil, fmt.Errorf("解析任务失败: %w", err)
		}
		if err := validateJob(&job); err != nil {
			return nil, err
		}
		return &job, nil
	case http.StatusUnauthorized:
		return nil, model.ErrUnauthorized
	default:
		return nil, fmt.Errorf("领取任务失败：%s %s", resp.Status, readSnippet(resp.Body))
	}
}

// waitEmptyPoll 在服务端“立即返回空任务”时加入 200-500ms 抖动退避，避免热循环。
// 真正的长轮询（请求本身已等待 ≥1s）不需要额外等待。
func (c *Client) waitEmptyPoll(ctx context.Context, elapsed time.Duration) error {
	if elapsed >= emptyPollFastThreshold {
		return nil
	}
	wait := emptyPollMinBackoff + time.Duration(rand.Int64N(int64(emptyPollMaxBackoff-emptyPollMinBackoff)+1))
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// validateJob 校验任务必需字段。
func validateJob(job *model.Job) error {
	if strings.TrimSpace(job.ID) == "" {
		return errors.New("任务缺少必需字段 ID")
	}
	if job.NormalizedKind() != "cancel" && strings.TrimSpace(job.Target) == "" {
		return errors.New("任务缺少必需字段 Target")
	}
	return nil
}

// SendResult 回传执行结果，失败时按退避重试。
func (c *Client) SendResult(ctx context.Context, res model.Result) error {
	// 大结果不走 WebSocket：15s 写超时在慢速上行链路上很容易触发，随后只能
	// CloseNow 整条长连接，并拖累同一连接上的进度/取消消息。直接走 HTTP 上传，
	// 使用 /results 的独立超时与重试更稳妥。
	if resultSizeApprox(res) <= wsMaxInlineResultBytes && c.WSConnected() && c.sendResultWS(ctx, res) {
		return nil
	}
	payload, err := json.Marshal(res)
	if err != nil {
		return err
	}
	// 整体 deadline：最多 maxResultAttempts 次，但总耗时不超过 resultTotalTimeout，
	// 避免“3 次 × 单次 4 分钟”在慢速网络下把任务回传拖到十几分钟。
	totalCtx, cancelTotal := context.WithTimeout(ctx, c.resultTotalTimeout)
	defer cancelTotal()
	var lastErr error
	for attempt := 1; attempt <= maxResultAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-totalCtx.Done():
				return totalCtx.Err()
			case <-time.After(time.Duration(attempt-1) * time.Second):
			}
		}
		// 每次上传单独限时：结果体可达 16MB，慢速网络需要远长于长轮询的时限。
		// 单次超时同时受整体 deadline 约束。
		attemptCtx, cancel := context.WithTimeout(totalCtx, c.resultTimeout)
		resp, err := c.doWith(c.resultsHTTP, attemptCtx, http.MethodPost, "/results", payload)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		status := resp.StatusCode
		snippet := readSnippet(resp.Body)
		resp.Body.Close()
		cancel()
		if status == http.StatusNoContent || status == http.StatusOK {
			return nil
		}
		if status == http.StatusRequestEntityTooLarge {
			// 结果体超过机器人上限：重试只会再被拒一次，直接给出可诊断的明确错误。
			return fmt.Errorf("回传结果被机器人拒绝：结果体积超过上限（413 %s），请减少测速节点数或升级机器人", snippet)
		}
		lastErr = fmt.Errorf("回传结果失败：%s %s", resp.Status, snippet)
		if status == http.StatusUnauthorized || status == http.StatusBadRequest {
			return lastErr // 鉴权/请求本身有问题，重试无意义。
		}
	}
	return lastErr
}

// resultSizeApprox 粗略估算结果的 JSON 体积，用于 WS/HTTP 分流。
// 只统计主要字符串字段，避免为判断阈值而先完整 marshal 一份大结果
// （真正的 payload 在 HTTP 分支才 marshal）。
func resultSizeApprox(res model.Result) int {
	return len(res.Output) + len(res.Data) + len(res.Error) + len(res.ID) + len(res.Kind)
}

// SendProgress 上报实时进度，返回机器人是否要求取消该任务（单次网络错误不阻塞主流程）。
// 长连接模式下取消指令由机器人主动推送，这里固定返回 false。
func (c *Client) SendProgress(ctx context.Context, p model.Progress) (bool, error) {
	if c.wsSend(ctx, wsMessage{Type: "progress", Progress: &p}) == nil {
		return false, nil
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return false, err
	}
	resp, err := c.do(ctx, http.MethodPost, "/progress", payload)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		var pr model.ProgressResponse
		if err := json.NewDecoder(resp.Body).Decode(&pr); err == nil && pr.Cancel {
			return true, nil
		}
	}
	return false, nil
}

// Heartbeat 发送轻量保活心跳，更新服务端的 lastSeen 时间戳。
// 长连接在线时无需心跳（连接本身即在线状态），直接返回。
func (c *Client) Heartbeat(ctx context.Context) error {
	if c.WSConnected() {
		return nil
	}
	resp, err := c.do(ctx, http.MethodPost, "/heartbeat", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return model.ErrUnauthorized
	}
	return fmt.Errorf("心跳失败：%s %s", resp.Status, readSnippet(resp.Body))
}

// featuresHeader 返回 X-Agent-Features 头的值（逗号分隔的能力列表）。
// 拼接逻辑统一由 probe.CapabilitiesHeader 提供，避免两处手写出现顺序/分隔符不一致。
func (c *Client) featuresHeader() string {
	return probe.CapabilitiesHeader()
}

// do 发送一次带鉴权头的请求（长轮询等短请求共用默认客户端）。
func (c *Client) do(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	return c.doWith(c.http, ctx, method, path, body)
}

// doWith 使用指定 HTTP 客户端发送一次带鉴权头的请求。
func (c *Client) doWith(cli *http.Client, ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	token, err := c.tokens.Get()
	if err != nil {
		return nil, err
	}
	endpoint := c.baseURL + path
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "mnagent/"+c.version)
	req.Header.Set("X-Agent-Version", c.version)
	if feats := c.featuresHeader(); feats != "" {
		req.Header.Set("X-Agent-Features", feats)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return cli.Do(req)
}

// readSnippet 读取响应片段用于错误提示（不打印可能很长的正文）。
// 机器人的错误响应可能回显请求头或令牌，因此统一脱敏后再拼进错误/日志，
// 避免凭据被写进 journalctl / 上报给上游。
func readSnippet(body io.Reader) string {
	data, _ := io.ReadAll(io.LimitReader(body, 512))
	// 错误响应通常很小，但读完片段后仍要排空剩余响应体（有上限），否则 HTTP
	// 连接无法复用，/jobs、/results 每次重试都要重新握手。
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 64<<10))
	return redactSnippet(strings.TrimSpace(string(data)))
}

// snippetTokenPattern 匹配响应里常见的凭据形态：
// "Bearer <token>"，以及 token/secret/password/authorization 的 key=value / "key":"value" 写法。
var snippetTokenPattern = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{4,}|("?(?:token|secret|password|authorization)"?\s*[:=]\s*"?)[^\s",;}]{4,}`)

// redactSnippet 把响应片段中的凭据替换为 ***，只保留可诊断的结构信息。
func redactSnippet(s string) string {
	if s == "" {
		return ""
	}
	if len(s) > 512 {
		// 按 UTF-8 rune 边界截断，避免把多字节字符切成半个导致日志出现乱码。
		cut := 512
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return snippetTokenPattern.ReplaceAllString(s, "${1}${2}***")
}
