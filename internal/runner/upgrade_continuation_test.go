package runner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mengnanquq/mnagent/internal/client"
	"github.com/mengnanquq/mnagent/internal/config"
	"github.com/mengnanquq/mnagent/internal/model"
)

// injectUpgradeRetryDelays 注入后台续传的重试间隔，避免测试真的等 1m/5m/15m。
func injectUpgradeRetryDelays(t *testing.T, delays ...time.Duration) {
	t.Helper()
	old := upgradeBackgroundRetryDelays
	upgradeBackgroundRetryDelays = delays
	t.Cleanup(func() { upgradeBackgroundRetryDelays = old })
}

// injectUpgradeMinWorkBudget 注入升级自身更新的最小预算（默认 1s），
// 让“预算耗尽”类用例不必真的等 1 秒。
func injectUpgradeMinWorkBudget(t *testing.T, d time.Duration) {
	t.Helper()
	old := upgradeMinWorkBudget
	upgradeMinWorkBudget = d
	t.Cleanup(func() { upgradeMinWorkBudget = old })
}

// upgradeTestPayload 返回一个能被 -version 自检识别的脚本二进制（>1KB）。
func upgradeTestPayload(version string) []byte {
	payload := []byte(fmt.Sprintf("#!/bin/sh\necho \"mnagent %s (linux/amd64, go1.26.0)\"\n", version))
	for len(payload) < 2048 {
		payload = append(payload, '#', '\n')
	}
	return payload
}

// collectingLogger 记录日志行（后台协程会并发写），便于断言 INFO/WARN 内容。
type collectingLogger struct {
	mu   sync.Mutex
	msgs []string
}

func (l *collectingLogger) log(level, msg string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.msgs = append(l.msgs, fmt.Sprintf("%s %s %v", level, msg, args))
}

func (l *collectingLogger) Info(msg string, args ...any)  { l.log("INFO", msg, args...) }
func (l *collectingLogger) Warn(msg string, args ...any)  { l.log("WARN", msg, args...) }
func (l *collectingLogger) Debug(msg string, args ...any) { l.log("DEBUG", msg, args...) }

// find 返回第一条包含 substr 的日志行（没有则空串）。
func (l *collectingLogger) find(substr string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range l.msgs {
		if strings.Contains(m, substr) {
			return m
		}
	}
	return ""
}

// count 统计包含 substr 的日志行数。
func (l *collectingLogger) count(substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, m := range l.msgs {
		if strings.Contains(m, substr) {
			n++
		}
	}
	return n
}

// upgradeDownloadHandler 是远程升级下载路径的假服务端：
// 首次下载请求挂起直到请求 ctx 结束（模拟预算被下载耗尽），其后的请求按配置返回。
type upgradeDownloadHandler struct {
	payload []byte
	sum     string
	results chan<- model.Result
	// fail 为 true 时所有下载都返回 404（模拟后台也下载不下来）。
	fail bool
	// release 关闭后，挂起的首次下载立即返回，避免用例挂死。
	release chan struct{}
	once    sync.Once
	hits    atomic.Int32
}

func (h *upgradeDownloadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, ".sha256"):
		fmt.Fprintf(w, "%s  mnagent_linux_amd64\n", h.sum)
	case strings.HasPrefix(r.URL.Path, "/dl/"):
		if h.hits.Add(1) == 1 {
			select {
			case <-r.Context().Done():
			case <-h.release:
			}
		}
		if h.fail {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(h.payload)
	case r.URL.Path == "/results":
		var res model.Result
		_ = json.NewDecoder(r.Body).Decode(&res)
		w.WriteHeader(http.StatusNoContent)
		select {
		case h.results <- res:
		default:
		}
	default:
		http.NotFound(w, r)
	}
}

// unblock 放行挂起的下载请求（幂等）。
func (h *upgradeDownloadHandler) unblock() { h.once.Do(func() { close(h.release) }) }

// newBackgroundRetryAgent 构造一个只访问本地 httptest 的 Agent，
// 返回结果回传通道、“重启已发生”信号通道与服务端。
func newBackgroundRetryAgent(t *testing.T, payload []byte, fail bool, log Logger) (*Agent, <-chan model.Result, <-chan struct{}, *upgradeDownloadHandler) {
	t.Helper()
	results := make(chan model.Result, 4)
	handler := &upgradeDownloadHandler{
		payload: payload,
		sum:     fmt.Sprintf("%x", sha256.Sum256(payload)),
		results: results,
		fail:    fail,
		release: make(chan struct{}),
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	t.Cleanup(handler.unblock) // LIFO：先放行挂起请求，再关闭服务端

	cfg := &config.Config{
		BotURL:      srv.URL,
		Tokens:      &config.TokenSource{Value: "tok"},
		PollTimeout: time.Second,
	}
	exePath := filepath.Join(t.TempDir(), "mnagent")
	if err := os.WriteFile(exePath, []byte("old-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	u := newUpdater(cfg, log)
	u.Executable = exePath
	u.DownloadClient = srv.Client()
	u.URLForFunc = func(version string) string { return srv.URL + "/dl/" + version + "/" + u.AssetName() }
	u.ChecksumURLFunc = func(version string) string {
		return srv.URL + "/dl/" + version + "/" + u.AssetName() + ".sha256"
	}
	u.ChecksumAPIURLFunc = func(version string) string { return srv.URL + "/releases/tags/" + version }
	restarted := make(chan struct{}, 1)
	u.RestartFunc = func() error {
		select {
		case restarted <- struct{}{}:
		default:
		}
		return nil
	}

	a := &Agent{
		cfg:    cfg,
		logger: log,
		client: client.New(cfg),
		update: u,
	}
	skipDependencyCheck(a)
	return a, results, restarted, handler
}

// waitTasksDone 等待后台任务全部收尾，超时（≥10s）则失败。
func waitTasksDone(t *testing.T, a *Agent) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		a.tasksWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("后台协程未在预期时间内结束")
	}
}

// TestUpgradeJobDownloadTimeoutContinuesInBackground 验证远程升级因下载未完成
// （预算耗尽）失败时：回执文案与简短 errText 正确且退出码仍非 0；后台续传随后按
// 注入的间隔重新下载同一目标版本，成功后调用重启回调。
func TestUpgradeJobDownloadTimeoutContinuesInBackground(t *testing.T) {
	injectUpgradeRetryDelays(t, time.Millisecond)
	injectUpgradeMinWorkBudget(t, 50*time.Millisecond)

	origVersion := Version
	Version = "v1.0.0"
	t.Cleanup(func() { Version = origVersion })

	a, results, restarted, handler := newBackgroundRetryAgent(t, upgradeTestPayload("v1.1.0"), false, testLogger{t})

	a.handleUpgradeJob(context.Background(), model.Job{ID: "dl-timeout", Kind: "upgrade", Target: "v1.1.0", TimeoutMS: 5000})

	var first model.Result
	select {
	case first = <-results:
	case <-time.After(10 * time.Second):
		t.Fatal("未回传升级结果")
	}
	if first.ExitCode == 0 {
		t.Fatalf("下载未完成的回执退出码必须非 0（服务端按失败告警），实际 %+v", first)
	}
	if !strings.Contains(first.Output, upgradeDownloadIncompleteMessage) {
		t.Fatalf("回执文案应说明已转入后台继续下载，实际 %q", first.Output)
	}
	if first.Error != "background download continuation scheduled" {
		t.Fatalf("转后台分支的 errText 应保持简短，实际 %q", first.Error)
	}

	// 兜底：若远程阶段没来得及发起下载请求，放行后台的首次请求。
	handler.unblock()

	select {
	case <-restarted:
	case <-time.After(10 * time.Second):
		t.Fatal("后台续传下载成功后应调用重启回调")
	}
	waitTasksDone(t, a)
}

// TestUpgradeBackgroundRetryStopsOnContextCancel 验证后台续传在进程退出/ctx 取消时
// 立刻停止，不会等满注入的 1 分钟再退。
func TestUpgradeBackgroundRetryStopsOnContextCancel(t *testing.T) {
	injectUpgradeRetryDelays(t, time.Minute) // 只能靠 ctx 取消退出
	injectUpgradeMinWorkBudget(t, 50*time.Millisecond)

	origVersion := Version
	Version = "v1.0.0"
	t.Cleanup(func() { Version = origVersion })

	a, results, restarted, handler := newBackgroundRetryAgent(t, upgradeTestPayload("v1.1.0"), false, testLogger{t})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.handleUpgradeJob(ctx, model.Job{ID: "dl-timeout-cancel", Kind: "upgrade", Target: "v1.1.0", TimeoutMS: 5000})
		close(done)
	}()

	select {
	case res := <-results:
		if res.ExitCode == 0 || !strings.Contains(res.Output, upgradeDownloadIncompleteMessage) {
			t.Fatalf("回执应说明转入后台继续下载且退出码非 0，实际 %+v", res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("未回传升级结果")
	}
	handler.unblock()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("预算耗尽后升级任务应及时返回")
	}

	// 取消主循环 ctx：后台续传应立即退出，而不是等满注入的 1 分钟。
	cancel()
	waitTasksDone(t, a)
	if len(restarted) != 0 {
		t.Fatal("取消后不得重启服务")
	}
}

// TestUpgradeBackgroundRetryAllAttemptsFail 验证后台 3 次续传全部失败时：
// 写入“最终失败”WARN 日志（含目标与最后错误）、updateBusy 复位、不重启。
func TestUpgradeBackgroundRetryAllAttemptsFail(t *testing.T) {
	injectUpgradeRetryDelays(t, time.Millisecond, time.Millisecond, time.Millisecond)
	injectUpgradeMinWorkBudget(t, 50*time.Millisecond)

	origVersion := Version
	Version = "v1.0.0"
	t.Cleanup(func() { Version = origVersion })

	log := &collectingLogger{}
	a, results, restarted, handler := newBackgroundRetryAgent(t, upgradeTestPayload("v1.1.0"), true, log)

	a.handleUpgradeJob(context.Background(), model.Job{ID: "dl-fail", Kind: "upgrade", Target: "v1.1.0", TimeoutMS: 5000})

	select {
	case res := <-results:
		if res.ExitCode == 0 || !strings.Contains(res.Output, upgradeDownloadIncompleteMessage) {
			t.Fatalf("回执应说明转入后台继续下载且退出码非 0，实际 %+v", res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("未回传升级结果")
	}
	handler.unblock()

	waitTasksDone(t, a)
	if a.updateBusy.Load() {
		t.Fatal("后台续传结束后 updateBusy 应复位，否则自动更新会被永久跳过")
	}
	if len(restarted) != 0 {
		t.Fatal("后台全部失败时不得重启服务")
	}
	if got := log.count("后台续传下载失败"); got != len(upgradeBackgroundRetryDelays) {
		t.Fatalf("应尝试 %d 次后台续传，实际记录 %d 次失败", len(upgradeBackgroundRetryDelays), got)
	}
	final := log.find("后台续传升级最终失败")
	if final == "" {
		t.Fatal("全部失败后应写一条“后台续传升级最终失败”日志")
	}
	if !strings.Contains(final, "v1.1.0") || !strings.Contains(final, "404") {
		t.Fatalf("最终失败日志应包含目标与最后错误，实际 %q", final)
	}
}

// TestUpgradeJobSkipsBackgroundWhenUpdateBusy 验证 updateBusy 已被占用（自动更新正在跑）
// 时不再调度后台续传，回执回退到通用的预算文案。
func TestUpgradeJobSkipsBackgroundWhenUpdateBusy(t *testing.T) {
	injectUpgradeRetryDelays(t, time.Millisecond)
	injectUpgradeMinWorkBudget(t, 50*time.Millisecond)

	origVersion := Version
	Version = "v1.0.0"
	t.Cleanup(func() { Version = origVersion })

	log := &collectingLogger{}
	a, results, restarted, handler := newBackgroundRetryAgent(t, upgradeTestPayload("v1.1.0"), false, log)

	// 模拟自动更新正持有“更新中”标志。
	a.updateBusy.Store(true)
	t.Cleanup(func() { a.updateBusy.Store(false) })

	a.handleUpgradeJob(context.Background(), model.Job{ID: "busy-bg", Kind: "upgrade", Target: "v1.1.0", TimeoutMS: 5000})

	select {
	case res := <-results:
		if res.ExitCode == 0 {
			t.Fatalf("失败回执的退出码必须非 0，实际 %+v", res)
		}
		if strings.Contains(res.Output, upgradeDownloadIncompleteMessage) {
			t.Fatalf("updateBusy 被占用时不应宣称已转入后台续传，实际 %q", res.Output)
		}
		if !strings.Contains(res.Output, "超过预算") {
			t.Fatalf("应回退到通用预算文案，实际 %q", res.Output)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("未回传升级结果")
	}
	handler.unblock()
	waitTasksDone(t, a)

	if !a.updateBusy.Load() {
		t.Fatal("未调度后台续传时不应改动由自动更新持有的 updateBusy")
	}
	if log.find("跳过后台续传") == "" {
		t.Fatal("应记录跳过后台续传的原因")
	}
	if len(restarted) != 0 {
		t.Fatal("未调度后台续传时不得重启服务")
	}
}
