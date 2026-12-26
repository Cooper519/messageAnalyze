// Package render 从同一事实快照生成可分享报告。HTML 的组件和样式与工作台同源。
package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"packetlab/internal/model"
)

func Format(template []byte, r *model.Report, summary, format string) ([]byte, error) {
	switch format {
	case "json":
		return json.MarshalIndent(r, "", "  ")
	case "md":
		return markdown(r, summary), nil
	case "html":
		data, err := json.Marshal(struct {
			Report  *model.Report `json:"report"`
			Summary string        `json:"summary"`
		}{r, summary})
		if err != nil {
			return nil, err
		}
		// json.Marshal 默认转义 <、>、&，报文字段不能提前闭合 script 标签。
		marker := []byte("</head>")
		if !bytes.Contains(template, marker) {
			return nil, errors.New("报告模板缺少 head")
		}
		body := append([]byte(`<script id="report" type="application/json">`), data...)
		body = append(body, "</script></head>"...)
		return bytes.Replace(template, marker, body, 1), nil
	}
	return nil, errors.New("报告格式未知")
}

// Write 使用同目录临时文件和 rename，不跟随输出路径上的符号链接写入。
func Write(dir string, template []byte, r *model.Report, summary string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	for _, ext := range []string{"json", "md", "html"} {
		data, err := Format(template, r, summary, ext)
		if err != nil {
			return err
		}
		path := filepath.Join(dir, "report."+ext)
		f, err := os.CreateTemp(dir, ".report-")
		if err != nil {
			return err
		}
		if _, err = f.Write(data); err == nil {
			err = f.Close()
		} else {
			f.Close()
		}
		if err == nil {
			err = os.Rename(f.Name(), path)
		}
		if err != nil {
			os.Remove(f.Name())
			return err
		}
	}
	return nil
}

func plain(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ", "|", "&#124;", "`", "&#96;", "[", "&#91;", "]", "&#93;").Replace(html.EscapeString(s))
}
func clock(ts float64) string {
	t := time.Unix(int64(ts), int64((ts-float64(int64(ts)))*1e9))
	return t.UTC().Format("2006-01-02 15:04:05.000 UTC") + " / " + t.Local().Format("2006-01-02 15:04:05.000 -0700")
}

func markdown(r *model.Report, summary string) []byte {
	tr := func(zh, en string) string {
		if r.Lang == "en" {
			return en
		}
		return zh
	}
	var b bytes.Buffer
	print := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	print("# PacketLab · %s\n", tr("抓包分析", "Capture analysis"))
	print("%s · %s · %s\n", r.ID, r.Created, plain(r.Engine))
	print("**%.0f %s · %.0f B · %.3f s**\n", r.Metrics["packets"], tr("帧", "frames"), r.Metrics["bytes"], r.End-r.Start)
	for _, w := range r.Warnings {
		print("> %s\n", plain(w))
	}
	print("## %s\n", tr("采集点与时钟", "Sources and clocks"))
	print("| ID | %s | %s | %s | Δ ms | %s | %s |", tr("文件", "File"), tr("角色", "Role"), tr("帧", "Frames"), tr("置信度", "Confidence"), tr("锚点", "Anchors"))
	print("|---|---|---|---:|---:|---|---:|")
	for _, s := range r.Sources {
		print("| %d | %s | %s | %d | %+.3f | %s | %d |", s.ID, plain(s.Name), plain(s.Role), s.Frames, s.OffsetMS, s.Confidence, s.Anchors)
	}
	if len(r.Counts) > 0 {
		print("\n## %s\n", tr("规则命中", "Findings"))
		for _, k := range slices.Sorted(maps.Keys(r.Counts)) {
			print("- `%s` × %d", k, r.Counts[k])
		}
	}
	if len(r.Links) > 0 {
		print("\n## %s\n", tr("跨层共现（不推断因果）", "Cross-layer observations (not causation)"))
		for _, l := range r.Links[:min(12, len(r.Links))] {
			print("- %d:#%d %s ↔ %d:#%d %s · %.1f ms · %s / %s", l.A.File, l.A.Frame, l.A.RuleID, l.B.File, l.B.Frame, l.B.RuleID, 1000*(l.B.Aligned-l.A.Aligned), l.Kind, l.Confidence)
		}
	}
	if len(r.Events) > 0 {
		print("\n## %s\n", tr("关键帧", "Evidence"))
		for _, e := range r.Events[:min(40, len(r.Events))] {
			print("- **%s · %s** %s (%s) · %s", e.Severity, e.RuleID, plain(e.Title), e.Confidence, plain(e.Detail))
			print("  - %s %d / %s %d / #%d · %+.6f s · %s", tr("文件", "File"), e.File, tr("分片", "Chunk"), e.Chunk, e.Frame, e.Aligned-r.Start, clock(e.Time))
			print("  - `%s`", strings.ReplaceAll(e.Filter, "`", ""))
		}
	}
	print("\n## %s\n", tr("协议分布", "Protocols"))
	for _, p := range r.Protocols[:min(25, len(r.Protocols))] {
		print("- %s · %d / %d B", plain(p.Name), p.Packets, p.Bytes)
	}
	print("\n## %s\n", tr("测量值", "Metrics"))
	for _, k := range slices.Sorted(maps.Keys(r.Metrics)) {
		print("- `%s` = %.7g", k, r.Metrics[k])
	}
	if summary != "" {
		print("\n## %s\n", tr("AI 摘要与建议", "AI summary and suggestions"))
		for _, line := range strings.Split(summary, "\n") {
			print("%s", plain(line))
		}
	}
	return b.Bytes()
}
