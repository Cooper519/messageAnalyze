package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"packetlab/internal/index"
	"packetlab/internal/model"
)

type fakeApp struct {
	analyze            func(context.Context, *multipart.Form) (Result, error)
	q                  index.Query
	question           string
	file, chunk, frame int
}

func (*fakeApp) Status() Status { return Status{Engine: "mock"} }
func (app *fakeApp) Analyze(ctx context.Context, m *multipart.Form) (Result, error) {
	return app.analyze(ctx, m)
}
func (*fakeApp) Load(id string) (Result, error) {
	if id != "demo" {
		return Result{}, os.ErrNotExist
	}
	return Result{Report: &model.Report{ID: id, Schema: "1.0", Metrics: map[string]float64{"packets": 42, "expert.error": 1}}}, nil
}
func (app *fakeApp) Events(_ string, q index.Query) ([]model.Event, error) {
	app.q = q
	return nil, nil
}
func (app *fakeApp) Query(_ context.Context, _ string, question string, file, chunk, frame int) (string, error) {
	app.question, app.file, app.chunk, app.frame = question, file, chunk, frame
	return "结果", nil
}
func (*fakeApp) Download(_ string, format string) ([]byte, error) { return []byte(format), nil }

func testHandler(t *testing.T, app *fakeApp, locked bool) (http.Handler, context.Context) {
	ctx, cancel := context.WithCancel(t.Context())
	a := newActivity(cancel, locked)
	t.Cleanup(func() { a.quit(true) })
	return handler(a, []byte("<html></html>"), app), ctx
}
func request(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:9090"+path, strings.NewReader(body))
	r.Header.Set("Origin", "http://127.0.0.1:9090")
	r.Header.Set("X-PacketLab", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, ctx := testHandler(t, &fakeApp{}, false)
		// 第二个标签仍在发送心跳时，原定退出时刻失效。
		time.Sleep(45 * time.Second)
		request(h, "POST", "/api/heartbeat", "")
		time.Sleep(30 * time.Second)
		if ctx.Err() != nil {
			t.Fatal("活跃标签页触发退出")
		}
		request(h, "POST", "/api/keep", `{"keep_alive":true}`)
		time.Sleep(time.Hour)
		if ctx.Err() != nil {
			t.Fatal("保持后台运行失效")
		}
		request(h, "POST", "/api/keep", `{"keep_alive":false}`)
		time.Sleep(grace - time.Second)
		if ctx.Err() != nil {
			t.Fatal("提前退出")
		}
		time.Sleep(2 * time.Second)
		if ctx.Err() == nil {
			t.Fatal("空闲后没有退出")
		}
	})
}

func TestThrottledHeartbeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h, ctx := testHandler(t, &fakeApp{}, false)
		// 后台标签页的定时器可能每分钟才运行一次。仅最近一次心跳决定退出时刻。
		for range 3 {
			time.Sleep(time.Minute)
			if ctx.Err() != nil {
				t.Fatal("后台心跳间隔 60 秒时服务提前退出")
			}
			if w := request(h, "POST", "/api/heartbeat", ""); w.Code != http.StatusOK {
				t.Fatalf("心跳失败：%d", w.Code)
			}
		}
		time.Sleep(104 * time.Second)
		if ctx.Err() != nil {
			t.Fatal("最后一次心跳后的宽限期应为 105 秒")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("心跳停止 105 秒后仍未退出")
		}
	})
}

func TestIdleDuringTask(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		a := newActivity(cancel, false)
		defer a.quit(true)
		if !a.begin(true) || a.begin(true) || !a.begin(false) {
			t.Fatal("并发控制错误")
		}
		time.Sleep(time.Hour)
		a.end(true)
		time.Sleep(time.Hour)
		if a.quit(false) || ctx.Err() != nil {
			t.Fatal("任务被中断")
		}
		a.end(false)
		time.Sleep(grace + time.Second)
		if ctx.Err() == nil {
			t.Fatal("未恢复计时")
		}
	})
}

func TestLockedServeAndQuit(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Serve(t.Context(), ln, nil, &fakeApp{}, true) }()
	client := &http.Client{Timeout: 3 * time.Second}
	for _, tc := range []struct {
		path, body string
		code       int
	}{
		{"keep", `{"keep_alive":false}`, 409},
		{"quit", "", 200},
	} {
		r, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+"/api/"+tc.path, strings.NewReader(tc.body))
		r.Header.Set("X-PacketLab", "1")
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || !json.Valid(body) || res.StatusCode != tc.code {
			t.Fatalf("%s: %v %s", tc.path, err, body)
		}
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("服务未退出")
	}
}

func TestBrowserBoundary(t *testing.T) {
	h, ctx := testHandler(t, &fakeApp{}, false)
	for _, tc := range []struct{ host, origin, site, header string }{
		{"other.test", "http://other.test", "same-origin", "1"},
		{"localhost", "http://localhost:1234", "", "1"},
		{"localhost", "", "cross-site", "1"},
		{"localhost", "null", "", "1"},
		{"localhost", "", "", ""},
	} {
		r := httptest.NewRequest("POST", "http://"+tc.host+"/api/quit", nil)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		r.Header.Set("X-PacketLab", tc.header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 || ctx.Err() != nil {
			t.Fatalf("未拦截 %+v", tc)
		}
	}
}

func TestTaskAPI(t *testing.T) {
	app := &fakeApp{}
	h, _ := testHandler(t, app, false)
	const path = "/api/task/demo"
	for _, tc := range []struct {
		method, path, body string
		code               int
		match              string
	}{
		{"GET", "/", "", 200, "<html>"},
		{"GET", "/api/status", "", 200, `"tasks":[]`},
		{"GET", path, "", 200, `"id":"demo"`},
		{"GET", "/api/task/missing", "", 404, "error"},
		{"GET", "/api/task/%2E%2E%2Ffoo", "", 400, "error"},
		{"GET", path + "/events?limit=999&from=0.5&to=2&offset=10&protocol=DNS&severity=warn&file=1&rule_id=dns.timeout&conversation=a%20b", "", 200, "[]"},
		{"POST", path + "/ask", `{"question":"/stats"}`, 200, "结果"},
		{"POST", path + "/frame", `{"file":2,"chunk":1,"frame":7}`, 200, "结果"},
		{"POST", path + "/frame", `{"file":2,"frame":8,"path":"x.pcap"}`, 400, "error"},
		{"POST", path + "/frame", `{"file":0,"frame":8}`, 400, "error"},
		{"POST", path + "/ask", `{"question":" "}`, 400, "error"},
		{"POST", path + "/ask", `{"question":"oops"}{}`, 400, "error"},
		{"POST", path + "/diff", `{"schema":"1.0","metrics":{"packets":40,"expert.error":0},"counts":{}}`, 200, `"regression":true`},
		{"POST", path + "/diff", `{"schema":"1.0","metrics":{}}`, 400, "error"},
		{"GET", path + "/report.md", "", 200, "md"},
		{"GET", path + "/report.json", "", 200, "json"},
		{"GET", path + "/report.html", "", 200, "html"},
		{"GET", path + "/report.lua", "", 404, "error"},
		{"POST", "/api/analyze", "invalid", 400, "error"},
	} {
		w := request(h, tc.method, tc.path, tc.body)
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.match) {
			t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body)
		}
		if tc.path == path+"/ask" && tc.code == 200 && app.question != "/stats" {
			t.Fatal("未传递问句")
		}
	}
	if app.file != 2 || app.chunk != 1 || app.frame != 7 || app.question != "" {
		t.Fatal("原始帧查询参数错误")
	}
	if app.q != (index.Query{From: 0.5, To: 2, Limit: 200, Offset: 10, File: 1, Protocol: "DNS", Severity: "warn", RuleID: "dns.timeout", Conversation: "a b"}) {
		t.Fatalf("筛选参数错误: %+v", app.q)
	}
	for _, query := range []string{"from=NaN", "to=Inf", "to=1&from=2", "limit=-1", "file=x", "offset=1&offset=2", "severity=X", "invalid=1"} {
		if _, ok := eventQuery(query); ok {
			t.Errorf("误接受 %q", query)
		}
	}
}

func TestCanceledUpload(t *testing.T) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	file, err := form.CreateFormFile("files", "sample.pcap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.Write(make([]byte, 5<<20)); err != nil {
		t.Fatal(err)
	}
	if err = form.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var h http.Handler
	var path string
	h, _ = testHandler(t, &fakeApp{analyze: func(reqCtx context.Context, m *multipart.Form) (Result, error) {
		f, err := m.File["files"][0].Open()
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		path = f.(*os.File).Name()
		if w := request(h, "GET", "/api/status", ""); !strings.Contains(w.Body.String(), `"running":true`) {
			t.Fatal("状态未更新")
		}
		for _, endpoint := range []string{"/api/quit", "/api/analyze"} {
			if request(h, "POST", endpoint, "").Code != 409 {
				t.Fatalf("并发冲突未拦截 %s", endpoint)
			}
		}
		cancel()
		return Result{}, reqCtx.Err()
	}}, false)
	r := httptest.NewRequestWithContext(ctx, "POST", "http://localhost/api/analyze", &body)
	r.Header.Set("Content-Type", form.FormDataContentType())
	r.Header.Set("X-PacketLab", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if path == "" || !strings.Contains(w.Body.String(), context.Canceled.Error()) {
		t.Fatal(w.Body.String())
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("临时上传未删除：%v", err)
	}
	if request(h, "POST", "/api/quit", "").Code != 200 {
		t.Fatal("任务取消后仍在运行")
	}
}
