package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"packetlab/internal/analysis"
	"packetlab/internal/fixture"
	"packetlab/internal/gate"
	"packetlab/internal/index"
	"packetlab/internal/task"
)

// 在分析已启动、尚未返回时观察调度器；只检查返回后的值会漏掉临时改写。
type ecoProbe struct{ seen int }

func (p *ecoProbe) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte("eco，1 个工作线程")) {
		p.seen = runtime.GOMAXPROCS(0)
	}
	return len(b), nil
}

// 通过单独的可执行文件验证 CLI、字段探测、分片编号、清理、缓存、回查和门禁的实际衔接。
func TestOfflineWorkflow(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	path := func(file string) string { return filepath.Join(root, file) }
	mock := path("mockshark.exe")
	build := exec.CommandContext(ctx, "go", "build", "-o", mock, "./cmd/mockshark")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("构建 mock：%v %s", err, out)
	}
	for _, v := range []string{"TSHARK_PATH", "CAPINFOS_PATH", "EDITCAP_PATH"} {
		t.Setenv(v, mock)
	}
	for _, v := range []string{"PACKETLAB_WPA", "PACKETLAB_MODEL", "PACKETLAB_API_KEY", "PACKETLAB_BASE_URL", "SSLKEYLOGFILE"} {
		t.Setenv(v, "")
	}
	t.Setenv("PACKETLAB_CACHE", path("tasks"))
	if err := fixture.Generate(path("sample")); err != nil {
		t.Fatal(err)
	}
	lan, ap := path("sample/lan.pcap"), path("sample/ap.pcap")
	before, err := os.ReadFile(lan)
	if err != nil {
		t.Fatal(err)
	}
	cmd := func(want int, args ...string) {
		t.Helper()
		if code := run(ctx, args); code != want {
			t.Fatalf("%v：退出码 %d，预期 %d", args, code, want)
		}
	}
	cmd(0, "analyze", "--roles", "lan,ap", "--chunk-seconds", "32", "--out", path("reports"), lan, ap)
	report := path("reports/report.json")
	j, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	r, err := gate.ParseReport(j)
	if err != nil {
		t.Fatal(err)
	}
	if r.Metrics["packets"] != 3121 || len(r.Sources) != 2 || math.Abs(r.Sources[1].OffsetMS+120) > 0.01 || r.Sources[1].Confidence != "high" || len(r.Sources[0].Chunks) != 3 {
		t.Fatalf("时钟或数量错误：%+v", r.Sources)
	}
	for _, id := range []string{"mesh.steering", "wifi.deauth", "tcp.rst", "dns.timeout", "expert.error"} {
		if r.Counts[id] == 0 {
			t.Errorf("缺少 %s", id)
		}
	}
	if !strings.Contains(string(j), "identity") || bytes.Contains(j, []byte(root)) {
		t.Fatal("缺少跨层关联或泄漏本机路径")
	}
	for _, ext := range []string{"html", "md"} {
		data, err := os.ReadFile(path("reports/report." + ext))
		if err != nil || !bytes.Contains(data, []byte("wifi.deauth")) || len(data) > 10<<20 {
			t.Fatalf("报告输出 %s：%v", ext, err)
		}
	}
	chunks, err := filepath.Glob(path("tasks/" + r.ID + "/chunks-*"))
	if err != nil || len(chunks) != 0 {
		t.Fatalf("未清理分片：%v", chunks)
	}
	cmd(0, "check", "--rules", "tcp", "--baseline", report, report)
	cmd(1, "check", "--junit", path("result.xml"), report)
	cmd(2, "check", path("missing.json"))
	cmd(0, "ask", r.ID, "/frame 1 3 1")
	cmd(2, "ask", r.ID, "/frame 1 3 2")
	cmd(2, "ask", r.ID, "/filter 1 -w output")
	tools, err := analysis.Probe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	a := app{cache: task.New(path("tasks")), tools: tools}
	t.Cleanup(a.clearUploads)
	events, err := a.Events(r.ID, index.Query{File: 2, RuleID: "wifi.deauth", Limit: 1})
	if err != nil || len(events) != 1 || events[0].Chunk != 2 {
		t.Fatalf("索引分页 %v: %v", events, err)
	}
	hits, err := a.Query(ctx, r.ID, "/stats wifi.deauth", 0, 0, 0)
	if err != nil || !strings.Contains(hits, "file=2 chunk=2 frame=176") {
		t.Fatalf("任务索引追问：%s %v", hits, err)
	}
	frame, err := a.Query(ctx, r.ID, "", 2, 2, events[0].Frame)
	if err != nil || !strings.Contains(frame, "wlan.fixed.reason_code") {
		t.Fatalf("分片删除后原帧回查失败：%v %s", err, frame)
	}
	upload(t, ctx, &a, before)
	cmd(0, "analyze", "--keep-chunks", "--chunk-seconds", "32", "--out", path("kept"), lan, ap)
	t.Run("保留分片", func(t *testing.T) {
		b, err := os.ReadFile(path("kept/report.json"))
		if err != nil {
			t.Fatal(err)
		}
		kept, err := gate.ParseReport(b)
		if err != nil || bytes.Contains(b, []byte("chunks-")) || bytes.Contains(b, []byte(root)) {
			t.Fatal("分片路径不应写入分享报告", err)
		}
		id := kept.ID
		saved, err := a.cache.Load(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(saved.Chunks) != 2 || len(saved.Chunks[0]) != 3 || len(saved.Chunks[1]) != 3 {
			t.Fatal("缺少清单分片记录")
		}
		part := saved.Chunks[1][1]
		if stat, err := task.SourceFile(part.Path); err != nil || stat != part {
			t.Fatal("分片元数据不匹配", err)
		}
		frame, err := a.Query(ctx, id, "", 2, 2, 176)
		if err != nil || !strings.Contains(frame, "wlan.fixed.reason_code: 15") || !strings.Contains(frame, "原始帧 #176") {
			t.Errorf("分片内帧号换算错误：%s %v", frame, err)
		}
		filtered, err := a.Query(ctx, id, "/filter 2 2 wlan.fixed.reason_code == 15", 0, 0, 0)
		if err != nil || !strings.Contains(filtered, "\n176\t") {
			t.Errorf("分片过滤未返回原文件帧号：%s %v", filtered, err)
		}
		first := kept.Sources[1].Chunks[1].First
		filtered, err = a.Query(ctx, id, "/filter 2 2 frame.number == 1", 0, 0, 0)
		if err != nil || !strings.Contains(filtered, fmt.Sprintf("\n%d\t", first)) {
			t.Errorf("片内首帧与报告不一致：%s %v", filtered, err)
		}
		if _, err := a.Query(ctx, id, "/filter 2 4 wlan", 0, 0, 0); err == nil {
			t.Fatal("越界分片过滤未被拒绝")
		}
		// 只改变测试生成的分片时间，不改动输入抓包。相同大小、不同时间也要拒绝。
		if err := os.Chtimes(part.Path, time.Unix(100, 0), time.Unix(100, 0)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Query(ctx, id, "/frame 2 176 2", 0, 0, 0); err == nil {
			t.Fatal("读取了被修改的分片")
		}
		if raw, err := a.Query(ctx, id, "/frame 2 176", 0, 0, 0); err != nil || !strings.Contains(raw, "frame.number: 176") {
			t.Fatal("无分片查询应继续使用原包", err)
		}
	})
	if after, err := os.ReadFile(lan); err != nil || !bytes.Equal(before, after) {
		t.Fatal("原始抓包被修改")
	}
}
func upload(t *testing.T, ctx context.Context, a *app, data []byte) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	p, err := w.CreateFormFile("files", "lan.pcap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Write(data); err != nil {
		t.Fatal(err)
	}
	w.WriteField("roles", "controller")
	w.WriteField("offsets", "50")
	w.WriteField("lang", "en")
	w.WriteField("profile", "eco")
	w.WriteField("summary", "true")
	w.Close()
	f, err := multipart.NewReader(&buf, w.Boundary()).ReadForm(1024)
	if err != nil {
		t.Fatal(err)
	}
	defer f.RemoveAll()
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if bytes.Contains(b, []byte("192.0.2.42")) || bytes.Contains(b, []byte("edge.example")) || bytes.Contains(b, []byte("lan.pcap")) {
			t.Error("隐私值泄漏")
		}
		io.WriteString(w, `{"choices":[{"message":{"content":"AI-only-result"}}]}`)
	}))
	defer service.Close()
	a.ai.Model = "test"
	a.ai.BaseURL = service.URL + "/v1"
	previous, probe, sched := log.Writer(), new(ecoProbe), runtime.GOMAXPROCS(0)
	log.SetOutput(probe)
	result, err := a.Analyze(ctx, f)
	log.SetOutput(previous)
	if err != nil {
		t.Fatal(err)
	}
	if probe.seen != sched {
		t.Errorf("eco 改写了进程调度：原 %d，分析时 %d", sched, probe.seen)
	}
	s := result.Report.Sources[0]
	if result.Summary != "AI-only-result" || s.Confidence != "manual" || s.OffsetMS != 50 || s.Role != "controller" {
		t.Fatal("网页参数或摘要未生效")
	}
	out, err := a.Download(result.Report.ID, "json")
	if err != nil || !json.Valid(out) || bytes.Contains(out, []byte("AI-only-result")) {
		t.Fatal("摘要改变报告事实")
	}
	text, err := a.Download(result.Report.ID, "md")
	if err != nil || !bytes.Contains(text, []byte("Capture analysis")) {
		t.Fatal("英文报告不可用")
	}
	f.Value["rules"] = []string{"../outside.yaml"}
	if _, err := a.Analyze(ctx, f); err == nil {
		t.Fatal("接受了客户端提供的本机路径")
	}
	a.clearUploads()
	if _, err := a.Query(ctx, result.Report.ID, "", 1, 1, 3); err == nil {
		t.Fatal("退出后仍能读取上传副本")
	}
	if _, err := a.Load(result.Report.ID); err != nil {
		t.Fatal("退出后不能打开报告", err)
	}
}

func TestUploadJSONCase(t *testing.T) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	if _, err := w.CreateFormFile("files", "test.pcap"); err != nil {
		t.Fatal(err)
	}
	p, err := w.CreateFormFile("rule_file", "profile.JsOn")
	if err != nil {
		t.Fatal(err)
	}
	// YAML 有效但不是 JSON，错误的后缀判断会绕过 JSON 校验。
	io.WriteString(p, "extends: dns")
	w.Close()
	form, err := multipart.NewReader(&buf, w.Boundary()).ReadForm(1024)
	if err != nil {
		t.Fatal(err)
	}
	defer form.RemoveAll()
	a := app{cache: task.New(t.TempDir())}
	if _, err = a.Analyze(t.Context(), form); err == nil || !strings.Contains(err.Error(), "JSON 规则文件无效") {
		t.Fatalf("混合大小写后缀未走 JSON 校验：%v", err)
	}
}
