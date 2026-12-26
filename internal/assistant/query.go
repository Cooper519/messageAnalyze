// Package assistant 提供离线证据查询和可选的模型解释，不修改正式报告。
package assistant

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"packetlab/internal/model"
	"packetlab/internal/task"
)

const (
	maxFrames = 200
	maxBytes  = 64 << 10
	maxTime   = 15 * time.Second
	maxSteps  = 8
)

type Config struct {
	BaseURL, Model    string
	APIKey            string `json:"-"`
	NoRedact, Restore bool
}

// Session 的路径表只取自本机任务索引。会话内复用脱敏映射，避免同一设备在追问时改名。
type Session struct {
	Config    Config
	Report    *model.Report
	Files     map[int]task.File
	KeptChunk func(file, chunk int) (task.File, error)
	Lookup    func(context.Context, string, int) ([]model.Event, error)
	TShark    string
	mu        sync.Mutex
	mask      mapper
	history   []message
}

type Query struct {
	Kind   string `json:"kind"`
	RuleID string `json:"rule_id,omitempty"`
	File   int    `json:"file"`
	Chunk  int    `json:"chunk"`
	Frame  int    `json:"frame"`
	Filter string `json:"filter"`
	By     string `json:"by"`
	Value  string `json:"value"`
}

var groups = map[string]string{
	"stream": "tcp.stream", "txid": "dns.id", "bssid": "wlan.bssid", "cmdu_mid": "ieee1905.message_id",
}
var columns = []string{
	"frame.number", "frame.time_epoch", "frame.len", "frame.protocols", "eth.src", "eth.dst", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "tcp.stream", "dns.id", "dns.qry.name", "wlan.bssid", "wlan.ssid", "tls.handshake.extensions_server_name",
}

var (
	fieldName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)*$`)
	number    = regexp.MustCompile(`^(0[xX][0-9a-fA-F]+|[0-9]+(\.[0-9]+)?)$`)
	mac       = regexp.MustCompile(`(?i)^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
	literal   = regexp.MustCompile(`^"[a-zA-Z0-9_.-]{1,253}"$`)
	token     = regexp.MustCompile(`^(?:&&|\|\||==|!=|<=|>=|[()!<>]|"[\pL\pM\pN ._@#%+!&():,-]*"|[a-zA-Z0-9_.:]+)`)
)

// 仅接收字段存在性、字面量比较和布尔组合。禁用宏、路径、正则、函数和名称解析。
func validFilter(expr string) bool {
	if len(expr) > 1024 || strings.TrimSpace(expr) == "" {
		return false
	}
	state, depth := 0, 0
	var field string
	for len(expr) > 0 {
		expr = strings.TrimLeft(expr, " ")
		if expr == "" {
			break
		}
		t := token.FindString(expr)
		if t == "" {
			return false
		}
		expr = expr[len(t):]
		switch state {
		case 0:
			switch t {
			case "(":
				depth++
			case "!", "not":
			default:
				if !fieldName.MatchString(t) || strings.Contains(strings.ToLower(t), "lua") {
					return false
				}
				field = t
				state = 1
			}
		case 2:
			ip, err := netip.ParseAddr(t)
			quoted := (field == "dns.qry.name" || field == "tls.handshake.extensions_server_name" || field == "http.host") && literal.MatchString(t)
			if field == "wlan.ssid" && t[0] == '"' && len(t)-2 <= 32 {
				quoted = true
			}
			if !number.MatchString(t) && !(err == nil && ip.Zone() == "") && !mac.MatchString(t) && !quoted && t != "true" && t != "false" {
				return false
			}
			state = 3
		default:
			switch t {
			case "&&", "||", "and", "or":
				state = 0
			case ")":
				depth--
				if depth < 0 {
					return false
				}
				state = 3
			case "==", "!=", "<", ">", "<=", ">=", "eq", "ne", "gt", "lt", "ge", "le":
				if state != 1 {
					return false
				}
				state = 2
			default:
				return false
			}
		}
	}
	return depth == 0 && (state == 1 || state == 3)
}

func (q Query) args(src model.Source) ([]string, error) {
	args := []string{"-n", "-r", "-"}
	if q.Kind != "frame" && q.Frame != 0 ||
		q.Kind != "frame" && q.Kind != "filter" && q.Chunk != 0 ||
		q.Kind != "group" && (q.By != "" || q.Value != "") ||
		q.Kind != "filter" && q.Filter != "" {
		return nil, errors.New("查询参数与工具不匹配")
	}
	var fields []string
	switch q.Kind {
	case "frame":
		if q.Frame < 1 || q.Frame > src.Frames {
			return nil, errors.New("原始帧号越界")
		}
		n := strconv.Itoa(q.Frame)
		return append(args, "-Y", "frame.number == "+n, "-c", n, "-V"), nil
	case "group":
		field, ok := groups[q.By]
		if !ok {
			return nil, errors.New("分组仅支持 stream、txid、bssid 或 cmdu_mid")
		}
		q.Filter = field
		if q.Value != "" {
			if q.By == "bssid" {
				if !mac.MatchString(q.Value) {
					return nil, errors.New("BSSID 格式无效")
				}
			} else {
				base, bits := 10, 16
				if q.By == "stream" {
					bits = 32
				}
				value := q.Value
				if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
					base = 16
					value = value[2:]
				}
				v, err := strconv.ParseUint(value, base, bits)
				if err != nil {
					return nil, errors.New("分组值无效")
				}
				q.Value = strconv.FormatUint(v, 10)
			}
			q.Filter += " == " + q.Value
		}
		fields = []string{field}
	case "filter":
		if !validFilter(q.Filter) {
			return nil, errors.New("仅支持字段、常量比较及布尔组合，例如 tcp.stream == 2 && tcp.flags.reset == 1")
		}
		fields = columns
	default:
		return nil, errors.New("未知的只读工具")
	}
	args = append(args, "-Y", q.Filter, "-T", "fields", "-E", "occurrence=f", "-E", "separator=/t")
	for _, f := range fields {
		args = append(args, "-e", f)
	}
	return args, nil
}

// input 只从本机清单选取文件。返回分片在原文件中的帧号偏移，不改变报告中的证据。
func (s *Session) input(q Query, src model.Source) (task.File, int, error) {
	original, ok := s.Files[q.File]
	if !ok || original.Size != src.Size {
		return task.File{}, 0, errors.New("原始抓包与任务清单不符")
	}
	if q.Chunk == 0 {
		return original, 0, nil
	}
	if q.Chunk < 1 || q.Chunk > len(src.Chunks) {
		return task.File{}, 0, errors.New("分片编号越界")
	}
	c := src.Chunks[q.Chunk-1]
	if c.ID != q.Chunk || c.First < 1 || c.Last > src.Frames || c.Last < c.First || q.Kind == "frame" && (q.Frame < c.First || q.Frame > c.Last) {
		return task.File{}, 0, errors.New("该帧不在指定分片内")
	}
	if s.KeptChunk != nil {
		f, err := s.KeptChunk(q.File, q.Chunk)
		if err != nil {
			return task.File{}, 0, err
		}
		if f.Path != "" {
			return f, c.First - 1, nil
		}
	}
	if q.Kind == "filter" {
		return task.File{}, 0, errors.New("未保留该分片，请省略分片编号或用 --keep-chunks 重新分析")
	}
	return original, 0, nil
}

// 按索引中唯一授权的绝对路径打开，再按句柄核对元数据，不按文件名重新打开。
func openCapture(meta task.File) (*os.File, error) {
	denied := errors.New("抓包不存在、已变更或未获当前任务授权")
	path := meta.Path
	ext := strings.ToLower(filepath.Ext(path))
	if !filepath.IsAbs(path) || path != filepath.Clean(path) || (ext != ".pcap" && ext != ".pcapng") {
		return nil, denied
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return nil, denied
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, denied
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, denied
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Size() != meta.Size || opened.ModTime().UnixNano() != meta.Modified {
		f.Close()
		return nil, denied
	}
	return f, nil
}

func limit(s string, truncated bool) string {
	const note = "\n[已截断：查询上限 200 帧 / 64 KiB]"
	if !truncated && len(s) <= maxBytes {
		return s
	}
	n := min(len(s), maxBytes-len(note))
	for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + note
}

// 流式读取匹配结果。不能用 -c 200 限制 filter，否则会漏掉文件第 201 帧以后的命中。
func readOutput(stdout io.Reader, q Query, m *mapper, base int) (string, bool, error) {
	if q.Kind == "frame" {
		data, err := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
		if err != nil {
			return "", false, err
		}
		raw := strings.ToValidUTF8(string(data[:min(len(data), maxBytes)]), "?")
		if m != nil {
			raw = m.tree(raw)
		}
		if base > 0 {
			raw = fmt.Sprintf("原始帧 #%d · 分片 %d 内 #%d\n", q.Frame+base, q.Chunk, q.Frame) + raw
		}
		return raw, len(data) > maxBytes, nil
	}
	r := bufio.NewReaderSize(io.LimitReader(stdout, maxBytes+1), maxBytes+1)
	var result strings.Builder
	groupsSeen := map[string]int{}
	var order []string
	if q.Kind == "filter" {
		result.WriteString(strings.Join(columns, "\t") + "\n")
	}
	total, rows := 0, 0
	cut := false
	for {
		line, err := r.ReadString('\n')
		total += len(line)
		if total > maxBytes {
			cut = true
			break
		}
		if err != nil && err != io.EOF {
			return "", false, err
		}
		if line != "" {
			line = strings.TrimRight(strings.ToValidUTF8(line, "?"), "\r\n")
			if q.Kind == "group" {
				if m != nil {
					line = m.cell(groups[q.By], line)
				}
				if groupsSeen[line] == 0 {
					order = append(order, line)
				}
				groupsSeen[line]++
			} else {
				// 片内表达式由 tshark 原样执行，返回列仍对齐报告的原始帧号。
				if base > 0 {
					first, rest, ok := strings.Cut(line, "\t")
					n, err := strconv.Atoi(first)
					if !ok || err != nil || n < 1 {
						return "", false, errors.New("分片帧号无效")
					}
					line = strconv.Itoa(base+n) + "\t" + rest
				}
				if m != nil {
					parts := strings.Split(line, "\t")
					if len(parts) != len(columns) {
						line = m.alias("PAYLOAD", line)
					} else {
						for i, v := range parts {
							parts[i] = m.cell(columns[i], v)
						}
						line = strings.Join(parts, "\t")
					}
				}
				result.WriteString(line + "\n")
			}
			rows++
			if rows == maxFrames || result.Len() > maxBytes {
				cut = true
				break
			}
		}
		if err == io.EOF {
			break
		}
	}
	if q.Kind == "group" {
		fmt.Fprintf(&result, "%s\tframes\n", groups[q.By])
		for _, v := range order {
			fmt.Fprintf(&result, "%s\t%d\n", v, groupsSeen[v])
		}
	}
	return result.String(), cut, nil
}

// Query 为本地操作者保留原始字段；远端模型只能通过 query 接收已投影并脱敏的结果。
func (s *Session) Query(ctx context.Context, q Query) (string, error) { return s.query(ctx, q, nil) }

func (s *Session) query(ctx context.Context, q Query, m *mapper) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s.Report == nil {
		return "", errors.New("缺少任务报告")
	}
	if q.Kind == "stats" {
		if q != (Query{Kind: "stats", RuleID: q.RuleID}) {
			return "", errors.New("stats 只接受当前任务的规则名")
		}
		if q.RuleID != "" {
			n, ok := s.Report.Counts[q.RuleID]
			if !ok || s.Lookup == nil {
				return "", errors.New("未找到该规则的任务索引")
			}
			events, err := s.Lookup(ctx, q.RuleID, maxFrames)
			if err != nil {
				return "", err
			}
			var out strings.Builder
			fmt.Fprintf(&out, "events.%s=%d\n", m.code(q.RuleID), n)
			writeEvidence(&out, events[:min(len(events), maxFrames)], m)
			return limit(out.String(), n > maxFrames), nil
		}
		return s.stats(m), nil
	}
	if q.RuleID != "" {
		return "", errors.New("仅 stats 支持规则名")
	}
	var src *model.Source
	for i := range s.Report.Sources {
		if s.Report.Sources[i].ID == q.File {
			src = &s.Report.Sources[i]
			break
		}
	}
	if src == nil || q.File <= 0 {
		return "", errors.New("该任务没有此文件编号")
	}
	meta, base, err := s.input(q, *src)
	if err != nil {
		return "", err
	}
	if q.Kind == "frame" {
		q.Frame -= base
	}
	args, err := q.args(*src)
	if err != nil {
		return "", err
	}
	f, err := openCapture(meta)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if s.TShark == "" {
		return "", errors.New("请先配置 tshark")
	}
	log.Printf("只读查询：%s，文件 %d，分片 %d，帧号偏移 %d", q.Kind, q.File, q.Chunk, base)
	cmd := exec.CommandContext(ctx, s.TShark, args...)
	cmd.Stdin = f
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", errors.New("无法建立 tshark 管道")
	}
	if err = cmd.Start(); err != nil {
		return "", errors.New("无法启动 tshark")
	}
	out, cut, readErr := readOutput(stdout, q, m, base)
	if cut || readErr != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if readErr != nil || !cut && waitErr != nil {
		return "", errors.New("tshark 读取失败，请检查抓包及过滤条件")
	}
	return limit(out, cut), nil
}
