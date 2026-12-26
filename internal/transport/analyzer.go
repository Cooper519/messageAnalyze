// Package transport 按文件聚合 DNS 事务和 TCP 连接；分片更换不清空连接状态。
package transport

import (
	"container/list"
	"fmt"
	"log"
	"math"
	"slices"
	"strconv"
	"strings"

	"packetlab/internal/model"
)

// Fields 为一次合并提取所需的原字段，多值次序用于区分 DNS 回答和附加记录。
var Fields = []string{
	"udp.srcport", "udp.dstport",
	"dns.id", "dns.flags.response", "dns.flags.rcode", "dns.flags.truncated",
	"dns.qry.name", "dns.qry.type", "dns.count.answers", "dns.resp.type", "dns.resp.name",
	"dns.cname", "dns.a", "dns.aaaa", "dns.time",
	"tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.seq_raw", "tcp.ack_raw", "tcp.len",
	"tcp.flags.syn", "tcp.flags.ack", "tcp.flags.reset", "tcp.flags.fin", "tcp.flags.ece", "tcp.flags.cwr",
	"tcp.analysis.retransmission", "tcp.analysis.fast_retransmission", "tcp.analysis.spurious_retransmission",
	"tcp.analysis.out_of_order", "tcp.analysis.duplicate_ack", "tcp.analysis.zero_window",
	"tcp.options.wscale.shift", "tcp.options.sack.count", "tcp.analysis.ack_rtt",
}

type Analyzer struct {
	rules   model.Rules
	en      bool
	emit    model.Emit
	metrics map[string]float64
	end     float64
	dns     dnsState
	tcp     tcpState
}

func New(r model.Rules, lang string, emit model.Emit) *Analyzer {
	return &Analyzer{rules: r, en: lang == "en", emit: emit, metrics: map[string]float64{
		"dns.queries": 0, "dns.responses": 0, "dns.timeouts": 0, "dns.unanswered": 0,
		"dns.nxdomain": 0, "dns.servfail": 0, "dns.refused": 0, "dns.slow_count": 0,
		"tcp.packets": 0, "tcp.syn_failed": 0, "tcp.rst": 0, "tcp.retransmissions": 0,
		"tcp.fast_retransmissions": 0, "tcp.out_of_order": 0, "tcp.duplicate_ack": 0,
	}}
}

// Feed 只在当前回调内读取字段；等待响应时仅留紧凑的定位信息。
func (a *Analyzer) Feed(f model.Frame) {
	a.end = max(a.end, f.Time)
	if f.Get("dns.flags.response") != "" {
		a.feedDNS(f)
	}
	if strings.EqualFold(f.Protocol, "tcp") || f.Get("tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.reset", "tcp.analysis.ack_rtt", "tcp.analysis.retransmission") != "" {
		a.feedTCP(f)
	}
}

// Finish 在文件结束而非分片结束时收口；未观察满超时窗口的请求单列。
func (a *Analyzer) Finish() map[string]float64 {
	a.finishDNS()
	a.finishTCP()
	log.Printf("传输层统计完成：DNS 查询 %.0f，TCP 报文 %.0f，状态淘汰 %.0f", a.metrics["dns.queries"], a.metrics["tcp.packets"], a.metrics["dns.evictions"]+a.metrics["tcp.evictions"])
	return a.metrics
}

func (a *Analyzer) message(zh, en string) string {
	if a.en {
		return en
	}
	return zh
}

func mark(f model.Frame, protocol string) model.Event {
	return model.Event{
		File: f.File, Chunk: f.Chunk, Frame: f.Number, Time: f.Time,
		Src: strings.Clone(f.Src), Dst: strings.Clone(f.Dst), IDs: f.IDs(), Protocol: protocol,
		Filter: "frame.number == " + strconv.Itoa(f.Number),
	}
}

func (a *Analyzer) finding(e model.Event, id, level, confidence, zh, en, detail string) {
	if a.emit == nil || !a.rules.Enabled(id) {
		return
	}
	e.RuleID = id
	e.Severity = level
	e.Confidence = confidence
	e.Title = a.message(zh, en)
	e.Detail = detail
	a.emit(e)
}

func first(s string) string { v, _, _ := strings.Cut(s, ","); return v }

func flag(s string) bool {
	switch strings.ToLower(first(s)) {
	case "", "0", "false", "no":
		return false
	}
	return true
}

func integer(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	s = first(s)
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		base = 0
	}
	n, err := strconv.ParseUint(s, base, 32)
	return int(n), err == nil
}

func millis(s string) (float64, bool) {
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseFloat(first(s), 64)
	ms := 1000 * n
	return ms, err == nil && ms >= 0 && !math.IsInf(ms, 0)
}

// 每个键只保留最近一次状态；遍历顺序固定，避免结束时随机改变事件顺序。
const capacity = 8192

type entry[T any] struct {
	key   string
	value T
}
type recent[T any] struct {
	keys  map[string]*list.Element
	order list.List
}

func (r *recent[T]) get(k string) *T {
	if e := r.keys[k]; e != nil {
		r.order.MoveToBack(e)
		return &e.Value.(*entry[T]).value
	}
	return nil
}
func (r *recent[T]) remove(k string) {
	r.order.Remove(r.keys[k])
	delete(r.keys, k)
}
func (r *recent[T]) ensure(k string, evict func(*T)) *T {
	if v := r.get(k); v != nil {
		return v
	}
	if r.keys == nil {
		r.keys = make(map[string]*list.Element)
	}
	if len(r.keys) >= capacity {
		old := r.order.Front().Value.(*entry[T])
		r.remove(old.key)
		evict(&old.value)
	}
	item := &entry[T]{key: k}
	r.keys[k] = r.order.PushBack(item)
	return &item.value
}
func (r *recent[T]) each(visit func(*T)) {
	for e := r.order.Front(); e != nil; e = e.Next() {
		visit(&e.Value.(*entry[T]).value)
	}
}

// 固定精度的对数直方图：每倍区间 128 桶，取目标桶的实测上界。
// 空间与样本数无关，毫秒量级的相对误差小于 0.8%。
type latency struct {
	count int
	bins  map[int]bin
}
type bin struct {
	count int
	high  float64
}

func (l *latency) add(ms float64) {
	if l.bins == nil {
		l.bins = make(map[int]bin)
	}
	fraction, exponent := math.Frexp(ms)
	k := max(0, min(8191, (exponent+24)*128+int(fraction*256)-128))
	if ms == 0 {
		k = 0
	}
	b := l.bins[k]
	b.count++
	b.high = max(b.high, ms)
	l.bins[k] = b
	l.count++
}
func (l *latency) export(m map[string]float64, prefix string) {
	if l.count == 0 {
		return
	}
	m[prefix+"_samples"] = float64(l.count)
	keys := make([]int, 0, len(l.bins))
	for k := range l.bins {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, p := range []int{50, 95, 99} {
		rank := (l.count*p + 99) / 100
		for _, k := range keys {
			b := l.bins[k]
			rank -= b.count
			if rank <= 0 {
				m[fmt.Sprintf("%s_p%d_ms", prefix, p)] = b.high
				break
			}
		}
	}
}
