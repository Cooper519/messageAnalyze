package transport

import (
	"fmt"
	"math"
	"strconv"

	"packetlab/internal/model"
)

type opening struct {
	syn                  model.Event
	client               int
	synAck               bool
	seq, peerSeq         int
	haveSeq, havePeerSeq bool
}
type flow struct {
	opening          *opening
	last             float64
	seen, closing    bool
	rtt              [2]float64
	measured         [2]bool
	window           float64
	bytes, prevBytes int
}
type tcpState struct {
	flows          recent[flow]
	start, end     float64
	jitterTotal    float64
	rtt, handshake latency
}

// tcp.stream 在每个分片重置。优先按双向地址端口匹配；缺少端口时
// 仅在本分片内使用 stream，避免跨片串流。
func flowKey(f model.Frame) (string, int) {
	sp, dp := first(f.Get("tcp.srcport")), first(f.Get("tcp.dstport"))
	src, dst := f.Src, f.Dst
	dir := 0
	if src > dst || src == dst && sp > dp {
		src, dst = dst, src
		sp, dp = dp, sp
		dir = 1
	}
	if src != "" && dst != "" && sp != "" && dp != "" {
		return src + "\x00" + sp + "\x00" + dst + "\x00" + dp, dir
	}
	if stream := f.Get("tcp.stream"); stream != "" {
		return strconv.Itoa(f.Chunk) + ":" + first(stream), dir
	}
	return "", dir
}

func (a *Analyzer) feedTCP(f model.Frame) {
	t := &a.tcp
	m := a.metrics
	if m["tcp.packets"] == 0 {
		t.start, t.end = f.Time, f.Time
	}
	t.start, t.end = min(t.start, f.Time), max(t.end, f.Time)
	m["tcp.packets"]++
	syn, ack := flag(f.Get("tcp.flags.syn")), flag(f.Get("tcp.flags.ack"))
	rst, fin := flag(f.Get("tcp.flags.reset")), flag(f.Get("tcp.flags.fin"))
	a.signals(f, syn, rst)
	size, _ := integer(f.Get("tcp.len"))
	m["tcp.payload_bytes"] += float64(size)
	key, dir := flowKey(f)
	var c *flow
	if key != "" {
		c = t.flows.ensure(key, func(old *flow) {
			m["tcp.evictions"]++
			a.incomplete(old, f.Time, true)
		})
		if syn && !ack && !rst {
			seq, have := integer(f.Get("tcp.seq_raw"))
			o := c.opening
			if o == nil || dir != o.client || have && o.haveSeq && o.seq != seq {
				a.incomplete(c, f.Time, false)
				m["tcp.syn_attempts"]++
				*c = flow{opening: &opening{syn: mark(f, "TCP"), client: dir, seq: seq, haveSeq: have}}
			}
		}
		if c.opening != nil {
			a.advance(c, f, dir, syn, ack, rst)
		}
		if c.seen && !c.closing && !syn && (f.Time-c.last)*1000 >= a.rules.Threshold("tcp.idle_ms", 30000) {
			m["tcp.idle"]++
			a.finding(mark(f, "TCP"), "tcp.idle", "note", "medium", "TCP 长时间无报文后恢复活动", "TCP activity after idle gap", fmt.Sprintf("%.3f s", f.Time-c.last))
		}
		if !c.closing && !rst && !fin {
			a.throughput(c, f, size)
		}
		c.closing = c.closing || fin
		c.seen, c.last = true, f.Time
		if rst {
			t.flows.remove(key)
		}
	}
	if ms, ok := millis(f.Get("tcp.analysis.ack_rtt")); ok {
		a.ackRTT(f, c, dir, ms)
	}
}

// 同一报文可以同时具有多个分析标签，快速重传在重传总量中只计一次。
func (a *Analyzer) signals(f model.Frame, syn, rst bool) {
	m := a.metrics
	fast := flag(f.Get("tcp.analysis.fast_retransmission"))
	if fast || flag(f.Get("tcp.analysis.retransmission")) || flag(f.Get("tcp.analysis.spurious_retransmission")) {
		m["tcp.retransmissions"]++
		if fast {
			m["tcp.fast_retransmissions"]++
			a.finding(mark(f, "TCP"), "tcp.fast_retransmission", "warn", "medium", "TCP 快速重传", "TCP fast retransmission", "tcp.analysis.fast_retransmission")
		} else {
			field := "tcp.analysis.retransmission"
			if !flag(f.Get(field)) {
				field = "tcp.analysis.spurious_retransmission"
			}
			a.finding(mark(f, "TCP"), "tcp.retransmission", "warn", "medium", "TCP 重传", "TCP retransmission", field)
		}
	}
	if rst {
		m["tcp.rst"]++
		a.finding(mark(f, "TCP"), "tcp.rst", "warn", "high", "TCP 连接重置", "TCP reset", "tcp.flags.reset == 1")
	}
	if flag(f.Get("tcp.analysis.out_of_order")) {
		m["tcp.out_of_order"]++
		a.finding(mark(f, "TCP"), "tcp.out_of_order", "note", "medium", "TCP 报文乱序", "TCP out of order", "tcp.analysis.out_of_order")
	}
	if flag(f.Get("tcp.analysis.duplicate_ack")) {
		m["tcp.duplicate_ack"]++
		a.finding(mark(f, "TCP"), "tcp.duplicate_ack", "note", "medium", "TCP 重复确认", "TCP duplicate ACK", "tcp.analysis.duplicate_ack")
	}
	if flag(f.Get("tcp.analysis.zero_window")) {
		m["tcp.zero_window"]++
		a.finding(mark(f, "TCP"), "tcp.zero_window", "warn", "high", "TCP 接收窗口为零", "TCP zero window", "tcp.analysis.zero_window")
	}
	if n, ok := integer(f.Get("tcp.options.wscale.shift")); ok && n > 14 {
		m["tcp.window_scale"]++
		a.finding(mark(f, "TCP"), "tcp.window_scale", "warn", "high", "TCP 窗口缩放超出上限", "Invalid TCP window scale", fmt.Sprintf("tcp.options.wscale.shift == %d", n))
	}
	if n, _ := integer(f.Get("tcp.options.sack.count")); n > 0 {
		m["tcp.sack"]++
	}
	if flag(f.Get("tcp.flags.ece")) || flag(f.Get("tcp.flags.cwr")) {
		m["tcp.ecn"]++
		if !syn {
			m["tcp.ecn_feedback"]++
			a.finding(mark(f, "TCP"), "tcp.ecn", "note", "high", "TCP 拥塞反馈", "TCP congestion feedback", "tcp.flags.ece == 1 || tcp.flags.cwr == 1")
		}
	}
}

func (a *Analyzer) ackRTT(f model.Frame, c *flow, dir int, ms float64) {
	t, m := &a.tcp, a.metrics
	t.rtt.add(ms)
	if ms >= a.rules.Threshold("tcp.rtt_ms", 200) {
		m["tcp.high_rtt"]++
		a.finding(mark(f, "TCP"), "tcp.rtt", "warn", "high", "TCP 确认延迟过高", "High TCP ACK RTT", fmt.Sprintf("tcp.analysis.ack_rtt · %.2f ms", ms))
	}
	if c != nil {
		if c.measured[dir] {
			jitter := math.Abs(ms - c.rtt[dir])
			t.jitterTotal += jitter
			m["tcp.jitter_samples"]++
			if jitter >= a.rules.Threshold("tcp.jitter_ms", 100) {
				m["tcp.high_jitter"]++
				a.finding(mark(f, "TCP"), "tcp.jitter", "warn", "medium", "TCP RTT 波动较大", "Large TCP RTT variation", fmt.Sprintf("%.2f → %.2f ms", c.rtt[dir], ms))
			}
		}
		c.measured[dir], c.rtt[dir] = true, ms
	}
}

// SYN、反向 SYN+ACK、正向 ACK 缺一不可。若原始序号可用，
// 还需排除同一四元组旧连接的迟到 ACK；加一时按 32 位回绕。
func (a *Analyzer) advance(c *flow, f model.Frame, dir int, syn, ack, rst bool) {
	o := c.opening
	ms := (f.Time - o.syn.Time) * 1000
	if ms < 0 {
		return
	}
	if rst {
		a.metrics["tcp.syn_failed"]++
		o.syn.Filter += fmt.Sprintf(" || frame.number == %d", f.Number)
		a.finding(o.syn, "tcp.syn_failed", "error", "high", "TCP 握手期间收到 RST", "TCP reset during handshake", fmt.Sprintf("RST · %.2f ms", ms))
		c.opening = nil
		return
	}
	if !ack {
		return
	}
	ackNum, haveAck := integer(f.Get("tcp.ack_raw"))
	if syn && dir != o.client {
		if haveAck && o.haveSeq && uint32(ackNum) != uint32(o.seq)+1 {
			return
		}
		o.synAck = true
		o.peerSeq, o.havePeerSeq = integer(f.Get("tcp.seq_raw"))
		return
	}
	if syn || !o.synAck || dir != o.client || haveAck && o.havePeerSeq && uint32(ackNum) != uint32(o.peerSeq)+1 {
		return
	}
	a.tcp.handshake.add(ms)
	if ms >= a.rules.Threshold("tcp.handshake_ms", 500) {
		a.metrics["tcp.slow_handshake"]++
		e := mark(f, "TCP")
		e.Filter += " || " + o.syn.Filter
		a.finding(e, "tcp.handshake", "warn", "high", "TCP 握手耗时过长", "Slow TCP handshake", fmt.Sprintf("SYN → ACK · %.2f ms", ms))
	}
	c.opening = nil
}

func (a *Analyzer) incomplete(c *flow, until float64, evicted bool) {
	if o := c.opening; o != nil {
		ms := (until - o.syn.Time) * 1000
		if ms >= a.rules.Threshold("tcp.syn_timeout_ms", 3000) {
			a.metrics["tcp.syn_failed"]++
			a.finding(o.syn, "tcp.syn_failed", "warn", "medium", "未见完整 TCP 握手", "TCP handshake not completed", fmt.Sprintf("SYN · ≥ %.0f ms", ms))
		} else if !evicted {
			a.metrics["tcp.syn_incomplete"]++
			a.finding(o.syn, "tcp.syn_incomplete", "note", "low", "握手观察时间不足", "Short handshake observation window", "tcp.flags.syn == 1")
		}
	}
}

// 比较同一连接连续两个已结束的一秒窗口，不把捕获尾部或空闲时段当作降速。
func (a *Analyzer) throughput(c *flow, f model.Frame, size int) {
	if !c.seen || f.Time < c.window || f.Time-c.window >= 2 {
		c.window, c.bytes, c.prevBytes = f.Time, size, 0
		return
	}
	if f.Time-c.window >= 1 {
		if c.prevBytes > 0 && float64(c.prevBytes) >= a.rules.Threshold("tcp.drop_min_bytes", 65536) {
			drop := 1 - float64(c.bytes)/float64(c.prevBytes)
			if drop >= a.rules.Threshold("tcp.drop_fraction", 0.7) {
				a.metrics["tcp.throughput_drops"]++
				a.finding(mark(f, "TCP"), "tcp.throughput_drop", "warn", "low", "TCP 吞吐下降", "TCP throughput drop", fmt.Sprintf("%d → %d B/s", c.prevBytes, c.bytes))
			}
		}
		c.window++
		c.prevBytes, c.bytes = c.bytes, 0
	}
	c.bytes += size
}

func (a *Analyzer) finishTCP() {
	t := &a.tcp
	t.flows.each(func(c *flow) { a.incomplete(c, a.end, false) })
	m := a.metrics
	t.rtt.export(m, "tcp.rtt")
	t.handshake.export(m, "tcp.handshake")
	if m["tcp.packets"] > 0 {
		for _, id := range []string{"tcp.retransmission", "tcp.fast_retransmission", "tcp.out_of_order", "tcp.duplicate_ack"} {
			count := id
			if id == "tcp.retransmission" || id == "tcp.fast_retransmission" {
				count += "s"
			}
			m[id+"_rate"] = m[count] / m["tcp.packets"]
		}
	}
	if t.end > t.start {
		m["tcp.throughput_bps"] = 8 * m["tcp.payload_bytes"] / (t.end - t.start)
	}
	if n := m["tcp.jitter_samples"]; n > 0 {
		m["tcp.jitter_ms"] = t.jitterTotal / n
	}
}
