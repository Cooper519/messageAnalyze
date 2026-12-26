package assistant

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"packetlab/internal/model"
)

// stats 只列出任务内的文件编号和分片范围，模型不需要知道本机路径。
func (s *Session) stats(m *mapper) string {
	var out strings.Builder
	for _, src := range s.Report.Sources {
		fmt.Fprintf(&out, "file=%d name=%q role=%q frames=%d bytes=%d offset_ms=%.3f confidence=%s\n",
			src.ID, m.alias("FILE", src.Name), m.enum(src.Role, "controller", "agent", "ap", "sta", "wan", "lan"), src.Frames, src.Size, src.OffsetMS, m.enum(src.Confidence, "high", "medium", "low", "none", "manual", "reference"))
		for _, chunk := range src.Chunks {
			fmt.Fprintf(&out, "  chunk=%d frames=%d..%d\n", chunk.ID, chunk.First, chunk.Last)
			if out.Len() > maxBytes {
				return limit(out.String(), true)
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(s.Report.Metrics)) {
		fmt.Fprintf(&out, "%s=%g\n", m.code(k), s.Report.Metrics[k])
		if out.Len() > maxBytes {
			return limit(out.String(), true)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(s.Report.Counts)) {
		fmt.Fprintf(&out, "events.%s=%d\n", m.code(k), s.Report.Counts[k])
		if out.Len() > maxBytes {
			return limit(out.String(), true)
		}
	}
	return limit(out.String(), false)
}

// 只发送结构化证据；禁传原始 filter、路径、日志、专家信息和不受信任的报文内容。
func (s *Session) facts(m *mapper) string {
	var out strings.Builder
	stats := s.stats(m)
	if len(stats) > maxBytes/2 {
		stats = stats[:maxBytes/2] + "\n[统计已截断]\n"
	}
	out.WriteString(stats)
	writeEvidence(&out, s.Report.Events[:min(80, len(s.Report.Events))], m)
	for _, l := range s.Report.Links[:min(20, len(s.Report.Links))] {
		fmt.Fprintf(&out, "link=%d:%d/%d:%d confidence=%s\n", l.A.File, l.A.Frame, l.B.File, l.B.Frame, m.enum(l.Confidence, "high", "medium", "low"))
	}
	return limit(out.String(), false)
}

// 索引下钻和报告摘录共用相同的隐私投影；不让路径或任意字段进入请求。
func writeEvidence(out *strings.Builder, events []model.Event, m *mapper) {
	for _, e := range events {
		var detail string
		if name, _, ok := strings.Cut(e.Detail, " · "); ok && m != nil && strings.HasPrefix(e.RuleID, "dns.") {
			detail = m.alias("DOMAIN", name)
		} else {
			detail = m.alias("PAYLOAD", e.Detail)
		}
		fmt.Fprintf(out, "file=%d chunk=%d frame=%d aligned=%.6f rule=%s severity=%s confidence=%s src=%q dst=%q detail=%q\n",
			e.File, e.Chunk, e.Frame, e.Aligned, m.code(e.RuleID), m.enum(e.Severity, "error", "warn", "note"), m.enum(e.Confidence, "high", "medium", "low"), m.endpoint(e.Src), m.endpoint(e.Dst), detail)
		if out.Len() > maxBytes {
			break
		}
	}
}

const help = "/stats [规则名] | /frame <文件ID> <原始帧号> [分片ID] | /filter <文件ID> [分片ID] <表达式> | /group <文件ID> <stream|txid|bssid|cmdu_mid> [值]"

func command(line string) (Query, error) {
	parts := strings.Fields(line)
	if len(parts) == 1 && parts[0] == "/stats" {
		return Query{Kind: "stats"}, nil
	}
	if len(parts) == 2 && parts[0] == "/stats" {
		return Query{Kind: "stats", RuleID: parts[1]}, nil
	}
	if len(parts) < 3 {
		return Query{}, errors.New(help)
	}
	file, err := strconv.Atoi(parts[1])
	if err != nil || file <= 0 {
		return Query{}, errors.New(help)
	}
	q := Query{File: file, Kind: strings.TrimPrefix(parts[0], "/")}
	switch q.Kind {
	case "filter":
		// 不用 Fields 重拼过滤器：SSID 中的连续空格有意义，换行也不能被转成空格。
		if strings.ContainsAny(line, "\r\n") {
			return Query{}, errors.New(help)
		}
		_, expr, _ := strings.Cut(line, parts[1])
		expr = strings.TrimSpace(expr)
		if chunk, err := strconv.Atoi(parts[2]); err == nil {
			if chunk < 1 || len(parts) < 4 {
				return Query{}, errors.New(help)
			}
			q.Chunk = chunk
			expr = strings.TrimSpace(expr[len(parts[2]):])
		}
		q.Filter = expr
	case "frame":
		q.Frame, err = strconv.Atoi(parts[2])
		if err != nil || q.Frame <= 0 || len(parts) > 4 {
			return Query{}, errors.New(help)
		}
		if len(parts) == 4 {
			q.Chunk, err = strconv.Atoi(parts[3])
			if err != nil || q.Chunk <= 0 {
				return Query{}, errors.New(help)
			}
		}
	case "group":
		if len(parts) > 4 {
			return Query{}, errors.New(help)
		}
		q.By = parts[2]
		if len(parts) == 4 {
			q.Value = parts[3]
		}
	default:
		return Query{}, errors.New(help)
	}
	return q, nil
}

func (s *Session) local(question string) string {
	var out strings.Builder
	q := strings.ToLower(question)
	for _, event := range s.Report.Events {
		row := fmt.Sprintf("%s %s %s %s → %s %s %s", event.RuleID, event.Protocol, event.Title, event.Src, event.Dst, event.Detail, event.Filter)
		if strings.Contains(strings.ToLower(row), q) || event.Protocol != "" && strings.Contains(q, strings.ToLower(event.Protocol)) {
			fmt.Fprintf(&out, "文件 %d #%d  %s\n", event.File, event.Frame, row)
			if out.Len() > maxBytes {
				return limit(out.String(), true)
			}
		}
	}
	if out.Len() == 0 {
		return limit("本地查询：输入协议、规则名、地址或以下指令。\n"+help+"\n"+s.stats(nil), false)
	}
	return out.String()
}

// Ask 的斜杠指令始终在本机执行，配置了模型也不会把本地查询记录并入对话。
func (s *Session) Ask(ctx context.Context, question string) (string, error) {
	question = strings.TrimSpace(question)
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if question == "" || len(question) > 4096 {
		return "", errors.New("请输入 1–4096 字节的问题")
	}
	if s.Report == nil {
		return "", errors.New("缺少任务报告")
	}
	if strings.HasPrefix(question, "/") {
		q, err := command(question)
		if err != nil {
			return "", err
		}
		return s.Query(ctx, q)
	}
	if s.Config.Model == "" && s.Config.BaseURL == "" {
		return s.local(question), nil
	}
	return s.chat(ctx, question, true)
}

// Summary 只消费报告，不向模型授予工具，不改变后续追问历史。
func (s *Session) Summary(ctx context.Context) (string, error) {
	if s.Report == nil {
		return "", errors.New("缺少任务报告")
	}
	return s.chat(ctx, "列出影响最大的异常、可复查的文件与帧号、证据缺口和下一步排查建议。", false)
}
