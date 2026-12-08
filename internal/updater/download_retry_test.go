package updater

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// newRetryTestUpdater 构造一个只在本机 httptest 服务器上工作的 Updater：
// 校验值、下载地址都指向本地，自检被替换为空实现，避免访问真实网络与执行二进制。
func newRetryTestUpdater(t *testing.T, baseURL string) (*Updater, string) {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "mnagent")
	if err := os.WriteFile(exe, []byte("old-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	u := New(Config{
		CurrentVersion: "v0.1.7",
		Repo:           "owner/repo",
		Platform:       "linux",
		Arch:           "amd64",
		DownloadClient: &http.Client{Timeout: 5 * time.Second},
		Executable:     exe,
	})
	u.URLForFunc = func(version string) string { return baseURL + "/dl/" + version + "/" + u.AssetName() }
	u.ChecksumURLFunc = func(version string) string {
		return baseURL + "/dl/" + version + "/" + u.AssetName() + ".sha256"
	}
	u.ChecksumAPIURLFunc = func(version string) string { return baseURL + "/api/releases/tags/" + version }
	u.verifyBinary = func(context.Context, string, string) error { return nil }
	return u, exe
}

// shortenDownloadRetry 缩短重试退避，测试不依赖真实等待。
func shortenDownloadRetry(t *testing.T) {
	t.Helper()
	old := downloadRetryBackoff
	downloadRetryBackoff = time.Millisecond
	t.Cleanup(func() { downloadRetryBackoff = old })
}

// dropConnection 写出一段声明了完整 Content-Length 但只发出前 half 字节的响应后断开连接，
// 让客户端读到 io.ErrUnexpectedEOF（模拟弱网/中间设备中断下载）。
func dropConnection(t *testing.T, w http.ResponseWriter, body []byte, half int) {
	t.Helper()
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		t.Fatal("测试服务器不支持 Hijack")
	}
	conn, buf, err := hijacker.Hijack()
	if err != nil {
		t.Fatalf("Hijack 失败：%v", err)
	}
	defer conn.Close()
	fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(body))
	if _, err := buf.Write(body[:half]); err != nil {
		t.Fatalf("写入半包失败：%v", err)
	}
	if err := buf.Flush(); err != nil {
		t.Fatalf("刷新半包失败：%v", err)
	}
}

// rangeStart 解析请求头里的 "bytes=<start>-"。
func rangeStart(t *testing.T, r *http.Request) int {
	t.Helper()
	v := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
	v = strings.TrimSuffix(v, "-")
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("无法解析 Range 头 %q：%v", r.Header.Get("Range"), err)
	}
	return n
}

// serveRange 返回 [start, len(body)) 的分段响应。
func serveRange(w http.ResponseWriter, body []byte, start int) {
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(body)-1, len(body)))
	w.Header().Set("Content-Length", strconv.Itoa(len(body)-start))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = w.Write(body[start:])
}

// testBinary 返回 2KB 以上的可辨识内容作为下载载荷。
func testBinary() []byte {
	bin := make([]byte, 0, 2176)
	for i := 0; len(bin) < 2048; i++ {
		bin = append(bin, []byte(fmt.Sprintf("line-%03d\n", i))...)
	}
	return bin
}

// TestDownloadRetryResumesAfterConnectionDrop 验证首次下载中途断开后，
// 重试请求带 Range 续传，最终内容完整且 SHA-256 校验通过。
func TestDownloadRetryResumesAfterConnectionDrop(t *testing.T) {
	shortenDownloadRetry(t)
	bin := testBinary()
	sum := fmt.Sprintf("%x", sha256.Sum256(bin))
	half := len(bin) / 2
	var hits, rangeHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			fmt.Fprintf(w, "%s  mnagent_linux_amd64\n", sum)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/dl/") {
			if hits.Add(1) == 1 {
				dropConnection(t, w, bin, half)
				return
			}
			if r.Header.Get("Range") == "" {
				http.Error(w, "应带 Range 续传", http.StatusBadRequest)
				return
			}
			start := rangeStart(t, r)
			rangeHits.Add(1)
			serveRange(w, bin, start)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	u, exe := newRetryTestUpdater(t, srv.URL)
	if _, err := u.DownloadAndReplace(context.Background(), "v0.1.8"); err != nil {
		t.Fatalf("续传下载应成功：%v", err)
	}
	if hits.Load() != 2 || rangeHits.Load() != 1 {
		t.Fatalf("下载请求次数 = %d（续传 %d），期望 2/1", hits.Load(), rangeHits.Load())
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(bin) {
		t.Fatalf("替换后的内容与载荷不一致（长度 %d/%d）", len(got), len(bin))
	}
}

// TestDownloadRetryRestartsWhenRangeUnsupported 验证服务端不支持 Range（重试返回 200）时，
// 丢弃已写入内容与 hasher 从头重下，而不是把新内容拼在旧内容后面。
func TestDownloadRetryRestartsWhenRangeUnsupported(t *testing.T) {
	shortenDownloadRetry(t)
	bin := testBinary()
	sum := fmt.Sprintf("%x", sha256.Sum256(bin))
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sha256"):
			fmt.Fprintf(w, "%s  mnagent_linux_amd64\n", sum)
		case strings.HasPrefix(r.URL.Path, "/dl/"):
			if hits.Add(1) == 1 {
				dropConnection(t, w, bin, len(bin)/2)
				return
			}
			// 故意忽略 Range：完整返回 200，模拟不支持分段下载的服务端/CDN。
			w.Header().Set("Content-Length", strconv.Itoa(len(bin)))
			_, _ = w.Write(bin)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, exe := newRetryTestUpdater(t, srv.URL)
	if _, err := u.DownloadAndReplace(context.Background(), "v0.1.8"); err != nil {
		t.Fatalf("服务端不支持 Range 时应从头重下并成功：%v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("下载请求次数 = %d，期望 2", hits.Load())
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(bin) {
		t.Fatalf("从头重下后内容不一致（长度 %d/%d）", len(got), len(bin))
	}
}

// TestDownloadRetryRedownloadsOnChecksumMismatch 验证续传“错位”（服务端声明了正确的
// Content-Range 起点却返回了别的内容）导致 SHA-256 不一致时，会丢弃全部内容从头
// 完整重下一次并校验通过，而不是直接放弃。
func TestDownloadRetryRedownloadsOnChecksumMismatch(t *testing.T) {
	shortenDownloadRetry(t)
	bin := testBinary()
	sum := fmt.Sprintf("%x", sha256.Sum256(bin))
	// 续传时返回“长度一致但内容不同”的数据，模拟服务端/CDN 续传错位。
	corrupt := make([]byte, len(bin))
	copy(corrupt, bin)
	corrupt[len(bin)/2] ^= 0xff
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sha256"):
			fmt.Fprintf(w, "%s  mnagent_linux_amd64\n", sum)
		case strings.HasPrefix(r.URL.Path, "/dl/"):
			switch hits.Add(1) {
			case 1:
				dropConnection(t, w, bin, len(bin)/2)
			case 2:
				// 续传：起点声明正确，但内容错位（换掉了首字节），校验必然失败。
				start := rangeStart(t, r)
				if start != len(bin)/2 {
					t.Errorf("续传起点 = %d，期望 %d", start, len(bin)/2)
				}
				serveRange(w, corrupt, start)
			case 3:
				if r.Header.Get("Range") != "" {
					t.Errorf("校验失败后从头重下不应再带 Range，实际 %q", r.Header.Get("Range"))
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(bin)))
				_, _ = w.Write(bin)
			default:
				t.Errorf("不应有第 %d 次下载请求", hits.Load())
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, exe := newRetryTestUpdater(t, srv.URL)
	if _, err := u.DownloadAndReplace(context.Background(), "v0.1.8"); err != nil {
		t.Fatalf("续传校验失败后应从头重下并成功：%v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("下载请求次数 = %d，期望 3（中断 + 错位续传 + 从头重下）", hits.Load())
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(bin) {
		t.Fatalf("从头重下后内容不一致（长度 %d/%d）", len(got), len(bin))
	}
}

// TestDownloadRetryGivesUpOnPersistentHTTPError 验证 HTTP 5xx/429 会重试到上限后报错，
// 而 4xx（如 404）不重试；失败时不替换二进制。
func TestDownloadRetryGivesUpOnPersistentHTTPError(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		wantHits    int32
		wantErrText string
	}{
		{"503 重试到上限", http.StatusServiceUnavailable, int32(downloadMaxAttempts), "503"},
		{"429 重试到上限", http.StatusTooManyRequests, int32(downloadMaxAttempts), "429"},
		{"404 不重试", http.StatusNotFound, 1, "404"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shortenDownloadRetry(t)
			var hits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, ".sha256") {
					fmt.Fprintf(w, "%x  mnagent_linux_amd64\n", sha256.Sum256(testBinary()))
					return
				}
				hits.Add(1)
				w.WriteHeader(tc.status)
			}))
			defer srv.Close()

			u, exe := newRetryTestUpdater(t, srv.URL)
			_, err := u.DownloadAndReplace(context.Background(), "v0.1.8")
			if err == nil {
				t.Fatal("持续失败时不应成功")
			}
			if !strings.Contains(err.Error(), tc.wantErrText) {
				t.Fatalf("错误应包含 %q，实际 %v", tc.wantErrText, err)
			}
			if hits.Load() != tc.wantHits {
				t.Fatalf("下载请求次数 = %d，期望 %d", hits.Load(), tc.wantHits)
			}
			if got, readErr := os.ReadFile(exe); readErr != nil || string(got) != "old-bin" {
				t.Fatalf("失败时不得替换二进制：content=%q err=%v", string(got), readErr)
			}
		})
	}
}

// TestDownloadRetryStopsOnContextCancel 验证重试与退避都受 ctx 约束：
// ctx 结束后立即返回，不再发起新的请求。
func TestDownloadRetryStopsOnContextCancel(t *testing.T) {
	shortenDownloadRetry(t)
	old := downloadRetryBackoff
	downloadRetryBackoff = time.Minute // 退避中取消应在毫秒级返回
	t.Cleanup(func() { downloadRetryBackoff = old })

	var hits atomic.Int32
	firstHit := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha256") {
			fmt.Fprintf(w, "%x  mnagent_linux_amd64\n", sha256.Sum256(testBinary()))
			return
		}
		if hits.Add(1) == 1 {
			close(firstHit)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		<-r.Context().Done() // 后续请求挂住，直到调用方取消
	}))
	defer srv.Close()

	u, _ := newRetryTestUpdater(t, srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-firstHit // 首次 503 后取消，此时下载器正处于退避等待
		cancel()
	}()
	start := time.Now()
	_, err := u.DownloadAndReplace(ctx, "v0.1.8")
	if err == nil {
		t.Fatal("ctx 取消后不应成功")
	}
	if err != context.Canceled && !strings.Contains(err.Error(), "取消") && !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("错误应反映取消，实际 %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("退避期间取消应立即返回，实际耗时 %s", elapsed)
	}
	if got := hits.Load(); got > 2 {
		t.Fatalf("取消后不应继续请求，实际请求 %d 次", got)
	}
}

// TestDownloadRetryOnContentRangeTotalMismatch 验证续传响应声明的总长度与实际读到的
// 字节数不符时视为可重试错误（短读），随后从头重下成功。
func TestDownloadRetryOnContentRangeTotalMismatch(t *testing.T) {
	shortenDownloadRetry(t)
	bin := testBinary()
	sum := fmt.Sprintf("%x", sha256.Sum256(bin))
	var hits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ".sha256"):
			fmt.Fprintf(w, "%s  mnagent_linux_amd64\n", sum)
		case strings.HasPrefix(r.URL.Path, "/dl/"):
			switch hits.Add(1) {
			case 1:
				dropConnection(t, w, bin, len(bin)/2)
			case 2:
				// 声明比实际正文更长的总长度：读到的字节数 < total，应判为短读并重试。
				start := rangeStart(t, r)
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(bin)-1, len(bin)+8))
				w.Header().Set("Content-Length", strconv.Itoa(len(bin)-start))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(bin[start:])
			default:
				w.Header().Set("Content-Length", strconv.Itoa(len(bin)))
				_, _ = w.Write(bin)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, exe := newRetryTestUpdater(t, srv.URL)
	if _, err := u.DownloadAndReplace(context.Background(), "v0.1.8"); err != nil {
		t.Fatalf("短读后应重试并成功：%v", err)
	}
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(bin) {
		t.Fatalf("短读恢复后内容不一致（长度 %d/%d）", len(got), len(bin))
	}
}
