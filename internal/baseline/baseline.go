// Package baseline 汇总各层协议、帧统计和 Wireshark Expert Info，不保存逐帧内容。
package baseline

import (
	"cmp"
	"fmt"
	"log"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"packetlab/internal/model"
)

// Fields 和专项字段合并提取，缺失的字段由能力探测层报告。
var Fields = []string{
	"frame.protocols", "frame.cap_len", "_ws.expert.severity", "_ws.expert.message",
	"http.response.code", "icmp.type", "icmp.code", "icmpv6.type", "icmpv6.code",
	"tcp.flags.syn", "tcp.flags.ack", "tcp.srcport", "tcp.dstport", "tcp.seq_raw",
	"dns.id", "dns.flags.response", "dns.qry.name", "dns.qry.type",
	"arp.opcode", "arp.src.proto_ipv4", "arp.dst.proto_ipv4", "arp.src.hw_mac",
	"ieee1905.message_id", "ieee1905.message_type",
}

type Analyzer struct {
	rules             model.Rules
	en                bool
	emit              model.Emit
	stats             stats
	prev              float64
	seconds           map[int64]int64
	earliest          int64
	burst             int64
	protocols, stacks counters
	anchors           map[uint16]anchor
}

func New(r model.Rules, lang string, emit model.Emit) *Analyzer {
	return &Analyzer{
		rules: r, en: lang == "en", emit: emit,
		seconds: make(map[int64]int64), earliest: math.MinInt64,
		burst:     int64(r.Threshold("baseline.burst_pps", 10000)),
		protocols: make(counters), stacks: make(counters), anchors: make(map[uint16]anchor),
	}
}

type stats struct {
	packets, bytes, gaps, peak, bursts, reversed int64
	incompletePPS                                bool
	minLen, maxLen                               int
	minGap, maxGap, sumGap                       float64
	errors, warnings, notes, unknown, truncated  int64
}

// 只计算文件内部的相邻帧间隔；时间戳倒退单独计数，不把负数算作时延。
func (s *stats) merge(b stats) {
	if b.packets > 0 && (s.packets == 0 || b.minLen < s.minLen) {
		s.minLen = b.minLen
	}
	if b.gaps > 0 && (s.gaps == 0 || b.minGap < s.minGap) {
		s.minGap = b.minGap
	}
	s.maxLen = max(s.maxLen, b.maxLen)
	s.maxGap = max(s.maxGap, b.maxGap)
	s.packets += b.packets
	s.bytes += b.bytes
	s.gaps += b.gaps
	s.sumGap += b.sumGap
	s.peak = max(s.peak, b.peak)
	s.bursts += b.bursts
	s.incompletePPS = s.incompletePPS || b.incompletePPS
	s.reversed += b.reversed
	s.errors += b.errors
	s.warnings += b.warnings
	s.notes += b.notes
	s.unknown += b.unknown
	s.truncated += b.truncated
}

func (s *stats) write(m map[string]float64, duration float64) map[string]float64 {
	if m == nil {
		m = make(map[string]float64)
	}
	m["packets"], m["bytes"] = float64(s.packets), float64(s.bytes)
	m["duration_s"] = duration
	if duration > 0 {
		m["throughput_bps"] = float64(s.bytes) * 8 / duration
	}
	if s.incompletePPS {
		delete(m, "peak_pps")
		delete(m, "burst_seconds")
	} else {
		m["peak_pps"], m["burst_seconds"] = float64(s.peak), float64(s.bursts)
	}
	if s.packets > 0 {
		m["length_min_bytes"], m["length_max_bytes"] = float64(s.minLen), float64(s.maxLen)
		m["length_avg_bytes"] = float64(s.bytes) / float64(s.packets)
	}
	if s.gaps > 0 {
		m["gap_min_ms"], m["gap_max_ms"] = s.minGap*1000, s.maxGap*1000
		m["gap_avg_ms"] = 1000 * s.sumGap / float64(s.gaps)
	}
	m["timestamp_reversals"] = float64(s.reversed)
	m["expert.error"], m["expert.warn"], m["expert.note"] = float64(s.errors), float64(s.warnings), float64(s.notes)
	m["baseline.unknown"], m["baseline.truncated"] = float64(s.unknown), float64(s.truncated)
	return m
}

// dissector 名和组合数分别设上限。新名称复制一份，避免切片引用整行字段。
type counters map[string]*model.Counter

func (c counters) add(name string, n, size int64, limit int) {
	v := c[name]
	if v == nil {
		if len(c) >= limit || len(name) > 256 {
			name = "(other)"
			v = c[name]
		}
		if v == nil {
			name = strings.Clone(name)
			v = &model.Counter{Name: name}
			c[name] = v
		}
	}
	v.Packets += n
	v.Bytes += size
}

func (c counters) sorted() []model.Counter {
	out := make([]model.Counter, 0, len(c))
	for _, v := range c {
		out = append(out, *v)
	}
	slices.SortFunc(out, func(a, b model.Counter) int {
		if a.Packets != b.Packets {
			return cmp.Compare(b.Packets, a.Packets)
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

const (
	maxProtocols = 8192
	maxStacks    = 1024
	maxSeconds   = 4096
)

func (a *Analyzer) layers(f model.Frame) {
	stack := f.Get("frame.protocols")
	if stack == "" {
		stack = strings.ToLower(f.Protocol)
	}
	if stack == "" {
		stack = "unknown"
	}
	a.stacks.add(stack, 1, int64(f.Length), maxStacks)
	// 隧道可能重复封装同一层。按帧计数，普通短协议栈不需要创建 map。
	var names [16]string
	seen := names[:0]
	leaf := ""
	for layer := range strings.SplitSeq(stack, ":") {
		if layer == "" {
			continue
		}
		leaf = layer
		if slices.Contains(seen, layer) {
			continue
		}
		seen = append(seen, layer)
		a.protocols.add(layer, 1, int64(f.Length), maxProtocols)
	}
	switch leaf {
	case "unknown", "data", "_ws.undecoded":
		a.stats.unknown++
		if a.stats.unknown <= 5 {
			a.event(f, "baseline.unknown", "note", "未解析的协议或数据", "Undecoded protocol or data", stack)
		}
	case "_ws.malformed":
		a.event(f, "baseline.malformed", "error", "报文格式异常", "Malformed packet", stack)
	}
}

// Feed 按原始帧顺序接收该文件的所有分片。事件立即交给索引，Analyzer 不持有帧。
func (a *Analyzer) Feed(f model.Frame) {
	s := &a.stats
	if s.packets == 0 || f.Length < s.minLen {
		s.minLen = f.Length
	}
	s.maxLen = max(s.maxLen, f.Length)
	if s.packets > 0 {
		gap := f.Time - a.prev
		if gap < 0 {
			s.reversed++
		} else {
			if s.gaps == 0 || gap < s.minGap {
				s.minGap = gap
			}
			s.maxGap = max(s.maxGap, gap)
			s.sumGap += gap
			s.gaps++
		}
	}
	s.packets++
	s.bytes += int64(f.Length)
	a.prev = f.Time
	a.recordSecond(f)
	a.layers(f)
	a.expert(f)
	a.exceptions(f)
	a.remember(f)
}

// 用原始整秒作为键，乱序抵达的帧可接续旧计数。超限时一次淘汰较早的一半，
// 已淘汰区间不重新建桶，以免同一秒重复触发突刺。
func (a *Analyzer) recordSecond(f model.Frame) {
	second := int64(math.Floor(f.Time))
	if second < a.earliest {
		a.stats.incompletePPS = true
		return
	}
	n := a.seconds[second] + 1
	a.seconds[second] = n
	a.stats.peak = max(a.stats.peak, n)
	if n == a.burst+1 {
		a.stats.bursts++
		a.event(f, "baseline.burst", "note", "单秒包数超过阈值", "Packet burst", fmt.Sprintf("> %d pps", a.burst))
	}
	if len(a.seconds) > maxSeconds {
		keys := slices.Sorted(maps.Keys(a.seconds))
		a.earliest = keys[maxSeconds/2]
		for _, key := range keys[:maxSeconds/2] {
			delete(a.seconds, key)
		}
	}
}

func (a *Analyzer) event(f model.Frame, id, level, zh, en, detail string) {
	if a.emit == nil || !a.rules.Enabled(id) {
		return
	}
	title := zh
	if a.en {
		title = en
	}
	if len(detail) > 512 {
		i := 512
		for i > 0 && !utf8.RuneStart(detail[i]) {
			i--
		}
		detail = detail[:i] + "…"
	}
	a.emit(model.Event{
		File: f.File, Chunk: f.Chunk, Frame: f.Number, Time: f.Time,
		RuleID: id, Severity: level, Confidence: "high", Title: title, Detail: detail,
		Protocol: f.Protocol, Src: f.Src, Dst: f.Dst, IDs: f.IDs(),
		Filter: "frame.number == " + strconv.Itoa(f.Number),
	})
}

func (a *Analyzer) expert(f model.Frame) {
	raw := f.F["_ws.expert.severity"]
	if raw == "" {
		return
	}
	levels := strings.Split(raw, ",")
	message := f.F["_ws.expert.message"]
	messages := strings.Split(message, ",")
	for i, l := range levels {
		// 一帧多个 Expert 项时逐项计数。文本中的逗号会造成歧义，此时展示整帧摘要。
		detail := message
		if len(messages) == len(levels) {
			detail = messages[i]
		}
		switch strings.ToLower(strings.TrimSpace(l)) {
		case "error", "8388608", "0x00800000", "0x800000":
			a.stats.errors++
			a.event(f, "expert.error", "error", "Expert Info 错误", "Expert Info: error", detail)
		case "warn", "warning", "6291456", "0x00600000", "0x600000":
			a.stats.warnings++
			a.event(f, "expert.warn", "warn", "Expert Info 警告", "Expert Info: warning", detail)
		case "note", "4194304", "0x00400000", "0x400000":
			a.stats.notes++
			a.event(f, "expert.note", "note", "Expert Info 提示", "Expert Info: note", detail)
		}
	}
}

func (a *Analyzer) exceptions(f model.Frame) {
	if raw := f.F["frame.cap_len"]; raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n < f.Length {
			a.stats.truncated++
			if a.stats.truncated <= 5 {
				a.event(f, "baseline.truncated", "note", "抓包帧被截短", "Frame truncated during capture", fmt.Sprintf("frame.cap_len=%d / frame.len=%d", n, f.Length))
			}
		}
	}
	if raw := f.F["http.response.code"]; raw != "" {
		for code := range strings.SplitSeq(raw, ",") {
			if n, err := strconv.Atoi(code); err == nil && n >= 400 && n < 600 {
				a.event(f, "baseline.http", "warn", "HTTP 错误响应", "HTTP error response", "http.response.code="+code)
			}
		}
	}
	switch f.F["icmp.type"] {
	case "3", "11", "12":
		a.event(f, "baseline.icmp", "warn", "ICMP 错误", "ICMP error", "icmp.type="+f.F["icmp.type"]+" icmp.code="+f.F["icmp.code"])
	}
	switch f.F["icmpv6.type"] {
	case "1", "2", "3", "4":
		a.event(f, "baseline.icmpv6", "warn", "ICMPv6 错误", "ICMPv6 error", "icmpv6.type="+f.F["icmpv6.type"]+" icmpv6.code="+f.F["icmpv6.code"])
	}
}

// Finish 在所有输入解析完毕后汇总。原始时间保留在 Sources，对齐后边界用于统一时间线。
func Finish(all []*Analyzer, r *model.Report, manual map[int]float64) {
	align(all, r, manual)
	var total stats
	protocols, stacks := make(counters), make(counters)
	for i, a := range all {
		src := &r.Sources[i]
		src.Metrics = a.stats.write(src.Metrics, src.End-src.Start)
		if a.stats.incompletePPS {
			msg := "文件 %d 的时间戳退回已淘汰的秒区间，文件和汇总均缺少 peak_pps、burst_seconds；突刺事件可能不全。"
			if r.Lang == "en" {
				msg = "File %d: timestamps returned to an evicted interval. File and total peak_pps and burst_seconds are unavailable; burst events may be incomplete."
			}
			r.Warnings = append(r.Warnings, fmt.Sprintf(msg, src.ID))
		}
		if a.stats.packets == 0 {
			continue
		}
		start, end := src.Start+src.OffsetMS/1000, src.End+src.OffsetMS/1000
		if total.packets == 0 || start < r.Start {
			r.Start = start
		}
		if total.packets == 0 || end > r.End {
			r.End = end
		}
		total.merge(a.stats)
		// 达到容量上限时仍要保证结果可复现，不能按 map 的随机迭代顺序取舍。
		for _, v := range a.protocols.sorted() {
			protocols.add(v.Name, v.Packets, v.Bytes, maxProtocols)
		}
		for _, v := range a.stacks.sorted() {
			stacks.add(v.Name, v.Packets, v.Bytes, maxStacks)
		}
	}
	r.Metrics = total.write(r.Metrics, r.End-r.Start)
	r.Protocols = protocols.sorted()
	r.Stacks = stacks.sorted()
	if protocols["(other)"] != nil || stacks["(other)"] != nil {
		msg := "协议名或协议栈超出统计上限，超出部分归入 (other)。"
		if r.Lang == "en" {
			msg = "Protocol names or stacks beyond the count or length limit are grouped under (other)."
		}
		r.Warnings = append(r.Warnings, msg)
	}
	log.Printf("协议基线完成：%d 帧，%d 种协议，%d 个输入", total.packets, len(r.Protocols), len(all))
}
