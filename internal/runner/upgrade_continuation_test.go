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

// upgradeTestPayload 返回一个能被 -version 自检识别的脚本二进制（>1KB）。
func upgradeTestPayload(version string) []byte {
	payload := []byte(fmt.Sprintf("#!/bin/sh\necho \"mnagent %s (linux/amd64, go1.26.0)\"\n", version))
	for len(payload) < 2048 {
		payload = append(payload, '#', '\n')
	}
	return payload
}

// upgradeDownloadHandler 是远程升级下载路径的假服务端：
// 首次下载请求挂起直到请求 ctx 结束（模拟预算被下载耗尽），其后的请求正常返回完整载荷。
type upgradeDownloadHandler struct {
	payload []byte
	sum     string
	results chan<- model.Result
	hits    atomic.Int32
}

func (h *upgradeDownloadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, ".sha256"):
		fmt.Fprintf(w, "%s  mnagent_linux_amd64\n", h.sum)
	case strings.HasPrefix(r.URL.Path, "/dl/"):
		if h.hits.Add(1) == 1 {
			<-r.Context().Done()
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

// newBackgroundRetryAgent 构造一个只访问本地 httptest 的 Agent，
// 并返回结果回传通道与“重启已发生”信号通道。
func newBackgroundRetryAgent(t *testing.T, payload []byte) (*Agent, <-chan model.Result, <-chan struct{}) {
	t.Helper()
	results := make(chan model.Result, 4)
	srv := httptest.NewServer(&upgradeDownloadHandler{
		payload: payload,
		sum:     fmt.Sprintf("%x", sha256.Sum256(payload)),
		results: results,
	})
	t.Cleanup(srv.Close)

	cfg := &config.Config{
		BotURL:      srv.URL,
		Tokens:      &config.TokenSource{Value: "tok"},
		PollTimeout: time.Second,
	}
	exePath := filepath.Join(t.TempDir(), "mnagent")
	if err := os.WriteFile(exePath, []byte("old-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	u := newUpdater(cfg, testLogger{t})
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
		logger: testLogger{t},
		client: client.New(cfg),
		update: u,
	}
	skipDependencyCheck(a)
	return a, results, restarted
}

// TestUpgradeJobDownloadTimeoutContinuesInBackground 验证远程升级因下载超时/预算耗尽
// 失败时：回执文案改为“已转入后台继续下载”且退出码仍非 0；后台续传随后按注入的
// 间隔重新下载同一目标版本，成功后调用重启回调。
func TestUpgradeJobDownloadTimeoutContinuesInBackground(t *testing.T) {
	injectUpgradeRetryDelays(t, time.Millisecond)

	origVersion := Version
	Version = "v1.0.0"
	t.Cleanup(func() { Version = origVersion })

	a, results, restarted := newBackgroundRetryAgent(t, upgradeTestPayload("v1.1.0"))

	// TimeoutMS=5s 会被夹取为 1s 工作预算：首次下载挂住直到预算耗尽。
	a.handleUpgradeJob(context.Background(), model.Job{ID: "dl-timeout", Kind: "upgrade", Target: "v1.1.0", TimeoutMS: 5000})

	var first model.Result
	select {
	case first = <-results:
	case <-time.After(3 * time.Second):
		t.Fatal("未回传升级结果")
	}
	if first.ExitCode == 0 {
		t.Fatalf("下载超时的回执退出码必须非 0（服务端按失败告警），实际 %+v", first)
	}
	if !strings.Contains(first.Output, upgradeDownloadTimeoutMessage) {
		t.Fatalf("回执文案应说明已转入后台继续下载，实际 %q", first.Output)
	}

	// 后台续传应重新下载并应用同一目标版本（重启回调 = 已应用）。
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Fatal("后台续传下载成功后应调用重启回调")
	}
	// 后台协程必须正常收尾，不留悬挂任务。
	a.tasksWG.Wait()
}

// TestUpgradeBackgroundRetryStopsOnContextCancel 验证后台续传在进程退出/ctx 取消时
// 立刻停止，不会等满注入的 1 分钟再退。
func TestUpgradeBackgroundRetryStopsOnContextCancel(t *testing.T) {
	injectUpgradeRetryDelays(t, time.Minute)

	origVersion := Version
	Version = "v1.0.0"
	t.Cleanup(func() { Version = origVersion })

	a, results, restarted := newBackgroundRetryAgent(t, upgradeTestPayload("v1.1.0"))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		a.handleUpgradeJob(ctx, model.Job{ID: "dl-timeout-cancel", Kind: "upgrade", Target: "v1.1.0", TimeoutMS: 5000})
		close(done)
	}()

	select {
	case res := <-results:
		if res.ExitCode == 0 || !strings.Contains(res.Output, upgradeDownloadTimeoutMessage) {
			t.Fatalf("回执应说明转入后台继续下载且退出码非 0，实际 %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未回传升级结果")
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("预算耗尽后升级任务应及时返回")
	}

	// 取消主循环 ctx：后台续传应立即退出，而不是等满注入的 1 分钟。
	cancel()
	waited := make(chan struct{})
	go func() {
		a.tasksWG.Wait()
		close(waited)
	}()
	select {
	case <-waited:
	case <-time.After(3 * time.Second):
		t.Fatal("ctx 取消后后台续传未退出")
	}
	if len(restarted) != 0 {
		t.Fatal("取消后不得重启服务")
	}
}
