// Package server 为本地工作台提供同源 HTTP 接口，不接收客户端指定的本机路径。
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"

	"packetlab/internal/index"
	"packetlab/internal/model"
)

type Task struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Created string `json:"created"`
}

type Status struct {
	Engine   string   `json:"engine"`
	Warnings []string `json:"warnings"`
	AI       bool     `json:"ai"`
	Tasks    []Task   `json:"tasks"`
}

type Result struct {
	Report  *model.Report `json:"report"`
	Summary string        `json:"summary"`
}

// Backend 负责业务校验与索引访问。上传表单仅在 Analyze 返回前有效。
type Backend interface {
	Status() Status
	Analyze(context.Context, *multipart.Form) (Result, error)
	Load(id string) (Result, error)
	Events(id string, q index.Query) ([]model.Event, error)
	Query(ctx context.Context, id, question string, file, chunk, frame int) (string, error)
	Download(id, format string) ([]byte, error)
}

// Serve 使用调用者已绑定的端口。界面退出时先发送响应再停止监听，外部取消则通知正在执行的请求。
func Serve(ctx context.Context, ln net.Listener, html []byte, app Backend, keepLocked bool) error {
	lifetime, stop := context.WithCancel(ctx)
	a := newActivity(stop, keepLocked)
	defer a.quit(true)
	srv := &http.Server{
		Handler:           handler(a, html, app),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    64 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-lifetime.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			srv.Close()
			return err
		}
		return nil
	}
}

func handler(a *activity, html []byte, app Backend) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		a.heartbeat()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; font-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Write(html)
	})
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		status := app.Status()
		if status.Tasks == nil {
			status.Tasks = []Task{}
		}
		if status.Warnings == nil {
			status.Warnings = []string{}
		}
		var memory runtime.MemStats
		runtime.ReadMemStats(&memory)
		a.mu.Lock()
		keep, running := a.keep, a.running
		a.mu.Unlock()
		result(w, struct {
			Status
			Keep    bool    `json:"keep_alive"`
			Locked  bool    `json:"keep_locked"`
			Running bool    `json:"running"`
			Memory  float64 `json:"memory_mb"`
		}{status, keep, a.locked, running, float64(memory.Alloc) / (1 << 20)}, nil)
	})
	mux.HandleFunc("POST /api/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		a.heartbeat()
		result(w, ok, nil)
	})
	mux.HandleFunc("POST /api/keep", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Keep *bool `json:"keep_alive"`
		}
		if !decode(w, r, &req, 1024) || req.Keep == nil {
			fail(w, 400, "请指定 keep_alive")
			return
		}
		if !a.setKeep(*req.Keep) {
			fail(w, 409, "启动参数已指定保持后台运行")
			return
		}
		result(w, ok, nil)
	})
	mux.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) {
		if !a.quit(false) {
			fail(w, 409, "任务尚未结束，请稍后退出")
			return
		}
		log.Print("用户请求退出工作台")
		result(w, ok, nil)
	})
	mux.HandleFunc("POST /api/analyze", func(w http.ResponseWriter, r *http.Request) {
		if !a.begin(true) {
			fail(w, 409, "已有分析任务运行或服务正在退出")
			return
		}
		defer a.end(true)
		// 避免 ParseForm 将伪装成普通表单的大请求整段读入内存。
		kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || kind != "multipart/form-data" {
			fail(w, 400, "请使用 multipart/form-data 上传抓包")
			return
		}
		// 限制总上传量；大文件由 multipart 落到临时目录，不读入 Go 堆。
		r.Body = http.MaxBytesReader(w, r.Body, 64<<30)
		err = r.ParseMultipartForm(4 << 20)
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) || errors.Is(err, multipart.ErrMessageTooLarge) {
				fail(w, 413, "上传总量不能超过 64 GiB，请检查文件数和表单大小")
			} else {
				fail(w, 400, "无法读取上传表单")
			}
			return
		}
		log.Printf("工作台开始分析：%d 个输入文件", len(r.MultipartForm.File["files"]))
		res, err := app.Analyze(r.Context(), r.MultipartForm)
		result(w, res, err)
	})
	mux.HandleFunc("/api/task/{id}", taskHandler(a, app))
	mux.HandleFunc("/api/task/{id}/{action}", taskHandler(a, app))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fail(w, 404, "接口不存在") })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		if !localRequest(r) {
			fail(w, 403, "仅允许从本机工作台访问")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// 本机服务没有公网身份认证。只接受回环 Host，拒绝跨站请求和其他网页可直接提交的表单。
func localRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1", "[::1]":
	default:
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && o != "http://"+r.Host {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); r.URL.Path != "/" && site != "" && site != "same-origin" && site != "none" {
		return false
	}
	return r.Method != http.MethodPost || r.Header.Get("X-PacketLab") == "1"
}

var ok = map[string]bool{"ok": true}

func decode(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}

func fail(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func result(w http.ResponseWriter, v any, err error) {
	if errors.Is(err, fs.ErrNotExist) {
		fail(w, 404, "找不到任务或所需文件")
		return
	}
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(v)
}
