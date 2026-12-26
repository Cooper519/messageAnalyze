package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"packetlab/internal/analysis"
	"packetlab/internal/assistant"
	"packetlab/internal/capture"
	"packetlab/internal/gate"
	"packetlab/internal/index"
	"packetlab/internal/model"
	"packetlab/internal/render"
	"packetlab/internal/server"
	"packetlab/internal/task"
)

type app struct {
	tools        capture.Tools
	probeErr     error
	cache        *task.Cache
	ai           assistant.Config
	uploads      map[string]string
	uploadMu     sync.Mutex
	mu           sync.Mutex
	conversation *assistant.Session
}

func (a *app) Status() server.Status {
	s := server.Status{Tasks: []server.Task{}, Engine: a.tools.Version, Warnings: append([]string{}, a.tools.Warnings...), AI: a.ai.Model != "" && a.ai.BaseURL != ""}
	if a.probeErr != nil {
		s.Engine = ""
		s.Warnings = append(s.Warnings, a.probeErr.Error())
	}
	for _, m := range a.cache.List() {
		s.Tasks = append(s.Tasks, server.Task{ID: m.ID, Name: m.Name, Created: m.Created})
	}
	return s
}

func (a *app) session(t *task.Task) *assistant.Session {
	return &assistant.Session{Config: a.ai, Report: t.Report, Files: t.Files, KeptChunk: t.KeptChunk, TShark: a.tools.TShark,
		Lookup: func(ctx context.Context, rule string, limit int) ([]model.Event, error) {
			return a.events(ctx, t.ID, index.Query{RuleID: rule, Limit: limit})
		},
	}
}
func (a *app) Load(id string) (server.Result, error) {
	t, err := a.cache.Load(id)
	if err != nil {
		return server.Result{}, err
	}
	return server.Result{Report: t.Report, Summary: t.Summary}, nil
}
func (a *app) Download(id, format string) ([]byte, error) {
	t, err := a.cache.Load(id)
	if err != nil {
		return nil, err
	}
	return render.Format(page, t.Report, t.Summary, format)
}
func (a *app) Events(id string, q index.Query) ([]model.Event, error) {
	return a.events(context.Background(), id, q)
}
func (a *app) events(ctx context.Context, id string, q index.Query) ([]model.Event, error) {
	path, err := a.cache.IndexPath(id)
	if err != nil {
		return nil, err
	}
	db, err := index.Load(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return db.QueryContext(ctx, q)
}

func (a *app) Query(ctx context.Context, id, question string, file, chunk, frame int) (string, error) {
	t, err := a.cache.Load(id)
	if err != nil {
		return "", err
	}
	if question == "" {
		return a.session(t).Query(ctx, assistant.Query{Kind: "frame", File: file, Chunk: chunk, Frame: frame})
	}
	// 只保留最近的任务会话。切换任务时不把上一份抓包的问题和映射带过去。
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.conversation == nil || a.conversation.Report.ID != id {
		a.conversation = a.session(t)
	} else {
		a.conversation.Files = t.Files
		a.conversation.KeptChunk = t.KeptChunk
	}
	return a.conversation.Ask(ctx, question)
}

func saveUpload(ctx context.Context, h *multipart.FileHeader, path string) error {
	src, err := h.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	for ctx.Err() == nil {
		_, err = io.CopyN(f, src, 4<<20)
		if err == io.EOF {
			return f.Close()
		}
		if err != nil {
			f.Close()
			return err
		}
	}
	f.Close()
	return ctx.Err()
}

// 浏览器不能传入本机路径。按编号保存会话临时副本，服务退出时统一清理，原文件不会被打开写入。
func (a *app) Analyze(ctx context.Context, form *multipart.Form) (server.Result, error) {
	var zero server.Result
	if a.probeErr != nil {
		return zero, a.probeErr
	}
	files := form.File["files"]
	if len(files) < 1 || len(files) > 64 {
		return zero, errors.New("请选择 1–64 个文件")
	}
	value := func(key, def string) string {
		if ls := form.Value[key]; len(ls) > 0 && ls[0] != "" {
			return ls[0]
		}
		return def
	}
	o := analysis.Options{Lang: value("lang", "zh"), Profile: value("profile", "balanced")}
	o.Capture.ChunkMB = 512
	dir, err := os.MkdirTemp("", "packetlab-upload-")
	if err != nil {
		return zero, err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(dir)
		}
	}()
	rules := value("rules", "default")
	if custom := form.File["rule_file"]; len(custom) > 0 {
		if len(custom) != 1 || custom[0].Size > 1<<20 {
			return zero, errors.New("规则文件最大 1 MiB")
		}
		rules = filepath.Join(dir, "rules.yaml")
		if strings.EqualFold(filepath.Ext(custom[0].Filename), ".json") {
			rules = filepath.Join(dir, "rules.json")
		}
		if err = saveUpload(ctx, custom[0], rules); err != nil {
			return zero, err
		}
		defer os.Remove(rules)
	} else if !slices.Contains([]string{"default", "wifi", "mesh", "dns", "tcp"}, rules) {
		return zero, errors.New("未知内置规则集")
	}
	if o.Rules, err = gate.Load(rules); err != nil {
		return zero, err
	}
	var names, paths []string
	for i, h := range files {
		if !task.IsCapture(h.Filename) {
			return zero, errors.New("需要 .pcap 或 .pcapng 文件")
		}
		path := filepath.Join(dir, fmt.Sprintf("%d%s", i+1, filepath.Ext(h.Filename)))
		if err = saveUpload(ctx, h, path); err != nil {
			return zero, err
		}
		names = append(names, filepath.Base(h.Filename))
		paths = append(paths, path)
	}
	t, err := a.process(ctx, paths, names, form.Value["roles"], form.Value["offsets"], o, value("summary", "false") == "true")
	if err != nil {
		return zero, err
	}
	// 仅持有当前进程创建的目录。缓存淘汰时同步回收上传副本，绝不根据清单路径删除。
	a.uploadMu.Lock()
	defer a.uploadMu.Unlock()
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	if a.uploads == nil {
		a.uploads = map[string]string{}
	}
	a.uploads[t.ID] = dir
	keep = true
	live := a.cache.List()
	for id := range a.uploads {
		if !slices.ContainsFunc(live, func(m task.Meta) bool { return m.ID == id }) {
			a.removeUpload(id)
		}
	}
	return server.Result{Report: t.Report, Summary: t.Summary}, nil
}

func (a *app) removeUpload(id string) {
	if err := os.RemoveAll(a.uploads[id]); err != nil {
		log.Printf("清理临时上传失败：%v", err)
		return
	}
	delete(a.uploads, id)
}
func (a *app) clearUploads() {
	a.uploadMu.Lock()
	defer a.uploadMu.Unlock()
	for id := range a.uploads {
		a.removeUpload(id)
	}
}
