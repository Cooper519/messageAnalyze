package server

import (
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"packetlab/internal/gate"
	"packetlab/internal/index"
	"packetlab/internal/model"
)

var taskID = regexp.MustCompile("^[a-zA-Z0-9_-]{1,128}$")

func taskHandler(a *activity, app Backend) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, action := r.PathValue("id"), r.PathValue("action")
		if !taskID.MatchString(id) {
			fail(w, 400, "任务编号无效")
			return
		}
		if !a.begin(false) {
			fail(w, 503, "服务正在退出")
			return
		}
		defer a.end(false)
		switch r.Method + " " + action {
		case "GET ":
			v, err := app.Load(id)
			result(w, v, err)
		case "GET events":
			q, valid := eventQuery(r.URL.RawQuery)
			if !valid {
				fail(w, 400, "时间范围、分页或筛选参数无效")
				return
			}
			v, err := app.Events(id, q)
			if v == nil {
				v = []model.Event{}
			}
			result(w, v, err)
		case "POST frame":
			var req struct{ File, Chunk, Frame int }
			if !decode(w, r, &req, 1024) || req.File < 1 || req.Chunk < 0 || req.Frame < 1 {
				fail(w, 400, "请指定抓包编号和原始帧号")
				return
			}
			text, err := app.Query(r.Context(), id, "", req.File, req.Chunk, req.Frame)
			result(w, map[string]string{"text": text}, err)
		case "POST ask":
			var req struct{ Question string }
			if !decode(w, r, &req, 64<<10) || strings.TrimSpace(req.Question) == "" {
				fail(w, 400, "请输入问题或查询指令")
				return
			}
			text, err := app.Query(r.Context(), id, req.Question, 0, 0, 0)
			result(w, map[string]string{"text": text}, err)
		case "POST diff":
			data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<20))
			if err != nil {
				fail(w, 400, "基线报告读取失败，大小不能超过 16 MiB")
				return
			}
			base, err := gate.ParseReport(data)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			cur, err := app.Load(id)
			if err != nil {
				result(w, nil, err)
				return
			}
			result(w, gate.Diff(base, cur.Report), nil)
		case "GET report.json", "GET report.md", "GET report.html":
			format := strings.TrimPrefix(action, "report.")
			body, err := app.Download(id, format)
			if err != nil {
				result(w, nil, err)
				return
			}
			mime := map[string]string{"html": "text/html", "md": "text/markdown", "json": "application/json"}
			w.Header().Set("Content-Type", mime[format]+"; charset=utf-8")
			w.Header().Set("Content-Disposition", "attachment; filename="+action)
			w.Write(body)
		default:
			fail(w, 404, "接口不存在")
		}
	}
}

// 不默默忽略无法解析的筛选项，以免错误地显示完整时间线。
func eventQuery(raw string) (index.Query, bool) {
	q := index.Query{Limit: 50}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return q, false
	}
	for k, items := range values {
		if len(items) != 1 {
			return q, false
		}
		v := items[0]
		switch k {
		case "from", "to":
			if v == "" {
				continue
			}
			n, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
				return q, false
			}
			if k == "from" {
				q.From = n
			} else {
				q.To = n
			}
		case "offset", "file", "limit":
			if v == "" {
				continue
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return q, false
			}
			switch k {
			case "file":
				q.File = n
			case "offset":
				q.Offset = n
			case "limit":
				q.Limit = min(n, 200)
			}
		case "protocol":
			q.Protocol = v
		case "conversation":
			q.Conversation = v
		case "rule_id":
			q.RuleID = v
		case "severity":
			if v != "" && v != "warn" && v != "error" && v != "note" {
				return q, false
			}
			q.Severity = v
		default:
			return q, false
		}
	}
	return q, q.From == 0 || q.To == 0 || q.From <= q.To
}
