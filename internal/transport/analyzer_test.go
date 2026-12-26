package transport

import (
	"math"
	"strconv"
	"strings"
	"testing"

	"packetlab/internal/model"
)

// 使用 tshark -T fields 的原始字段形态；往返方向由 helper 成对交换。
func packet(n int, at float64, reverse bool, fields ...string) model.Frame {
	f := model.Frame{File: 2, Chunk: 1, Number: n, Time: at, Src: "192.0.2.1", Dst: "192.0.2.53", F: map[string]string{}}
	for i := 0; i < len(fields); i += 2 {
		f.F[fields[i]] = fields[i+1]
	}
	if reverse {
		f.Src, f.Dst = f.Dst, f.Src
		for _, prefix := range []string{"tcp.", "udp."} {
			sp, dp := prefix+"srcport", prefix+"dstport"
			f.F[sp], f.F[dp] = f.F[dp], f.F[sp]
		}
	}
	return f
}

func dns(n int, at float64, response bool, fields ...string) model.Frame {
	return packet(n, at, response, append([]string{
		"udp.srcport", "55555", "udp.dstport", "53", "dns.id", "0x0001",
		"dns.flags.response", strconv.FormatBool(response), "dns.qry.name", "example.test", "dns.qry.type", "1",
	}, fields...)...)
}
func tcp(n int, at float64, reverse bool, fields ...string) model.Frame {
	return packet(n, at, reverse, append([]string{"tcp.stream", "0", "tcp.srcport", "60000", "tcp.dstport", "443"}, fields...)...)
}

type events map[string][]model.Event

func (es events) emit(e model.Event) {
	es[e.RuleID] = append(es[e.RuleID], e)
}
func (es events) require(t *testing.T, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if len(es[id]) == 0 {
			t.Errorf("未触发 %s", id)
		}
		for _, e := range es[id] {
			if e.File != 2 || e.Chunk < 1 || e.Frame < 1 || e.Title == "" || e.Severity == "" || e.Confidence == "" || e.Protocol == "" || !strings.Contains(e.IDs, e.Src) || !strings.Contains(e.Filter, "frame.number == "+strconv.Itoa(e.Frame)) {
				t.Errorf("证据缺失：%+v", e)
			}
		}
	}
}

func check(t *testing.T, m, want map[string]float64) {
	t.Helper()
	for k, v := range want {
		if got, ok := m[k]; !ok || math.Abs(got-v) > 1e-6 {
			t.Errorf("%s = %g（存在=%v），预期 %g", k, got, ok, v)
		}
	}
}

func TestDNSPairsAndTimeouts(t *testing.T) {
	es := events{}
	a := New(model.Rules{Thresholds: map[string]float64{"dns.slow_top": 2, "dns.slow_ms": 100}}, "en", es.emit)
	a.Feed(dns(1, 0, false))
	a.Feed(dns(2, 0.125, false, "udp.srcport", "55556"))
	reply := dns(3, 0.25, true, "udp.srcport", "55556", "dns.flags.rcode", "3")
	reply.Chunk = 2
	a.Feed(reply)
	a.Feed(dns(4, 0.5, true, "dns.flags.rcode", "2", "dns.qry.name", ""))
	a.Feed(dns(5, 1, false, "dns.id", "2"))
	a.Feed(dns(6, 1.5, false, "dns.id", "3"))
	a.Feed(dns(7, 4, true, "dns.id", "3", "dns.flags.rcode", "5"))
	a.Feed(dns(8, 4.1, false, "dns.id", "4"))
	m := a.Finish()
	check(t, m, map[string]float64{
		"dns.queries": 5, "dns.responses": 3, "dns.timeouts": 2, "dns.unanswered": 1,
		"dns.timeout_rate": 0.4, "dns.slow_count": 3, "dns.nxdomain_rate": 1.0 / 3,
		"dns.servfail_rate": 1.0 / 3, "dns.refused_rate": 1.0 / 3,
		"dns.rtt_p50_ms": 500, "dns.rtt_p95_ms": 2500, "dns.rtt_p99_ms": 2500,
	})
	es.require(t, "dns.nxdomain", "dns.servfail", "dns.refused", "dns.timeout", "dns.unanswered", "dns.slow")
	if es["dns.nxdomain"][0].Chunk != 2 || len(es["dns.slow"]) != 2 || es["dns.slow"][0].Frame != 7 || es["dns.slow"][1].Frame != 4 || es["dns.slow"][1].Filter != "frame.number == 4 || frame.number == 1" || es["dns.slow"][1].Title != "Slow DNS query" {
		t.Fatal(es)
	}
}

func TestDNSReuseAfterDeadline(t *testing.T) {
	es := events{}
	a := New(model.Rules{Thresholds: map[string]float64{"dns.timeout_ms": 500}}, "zh", es.emit)
	a.Feed(dns(1, 0, false))
	a.Feed(dns(2, 0.1, false))
	a.Feed(dns(3, 0.5, false))
	a.Feed(dns(4, 0.75, true))
	check(t, a.Finish(), map[string]float64{"dns.queries": 3, "dns.transactions": 2, "dns.timeouts": 1, "dns.timeout_rate": 0.5, "dns.rtt_p95_ms": 250})
	es.require(t, "dns.timeout")
	if es["dns.timeout"][0].Frame != 1 {
		t.Fatal(es)
	}
}

func TestDNSRepeatFallbackAndAnswers(t *testing.T) {
	es := events{}
	a := New(model.Rules{Thresholds: map[string]float64{"dns.storm_count": 3, "dns.cname_max": 1}}, "zh", es.emit)
	for i := 1; i <= 3; i++ {
		a.Feed(dns(i, float64(i)/10, false))
	}
	a.Feed(dns(4, 0.4, true, "dns.flags.truncated", "1", "dns.flags.rcode", "0"))
	a.Feed(dns(5, 0.5, false, "tcp.srcport", "60100", "tcp.dstport", "53", "dns.id", "0x02"))
	a.Feed(dns(6, 0.6, true, "tcp.srcport", "60100", "tcp.dstport", "53", "dns.id", "0x02",
		"dns.resp.name", "example.test,cname.test,next.test,next.test,ns.test", "dns.resp.type", "5,5,1,1,1",
		"dns.cname", "cname.test,next.test", "dns.a", "192.0.2.1,192.0.2.2,192.0.2.3", "dns.count.answers", "4"))
	a.Feed(dns(7, 2, true, "dns.a", "192.0.2.2,192.0.2.1"))
	a.Feed(dns(8, 3, true, "dns.a", "192.0.2.4"))
	m := a.Finish()
	check(t, m, map[string]float64{
		"dns.storm": 1, "dns.repeated": 2, "dns.tcp_fallback": 1, "dns.truncated": 1,
		"dns.ip_change": 1, "dns.cname_long": 1, "dns.timeouts": 0, "dns.unanswered": 0,
	})
	es.require(t, "dns.storm", "dns.truncated", "dns.tcp_fallback", "dns.cname_long", "dns.ip_change")
	if es["dns.ip_change"][0].Frame != 8 || es["dns.tcp_fallback"][0].Filter != "frame.number == 5 || frame.number == 4" {
		t.Fatal(es)
	}
}

func TestTCPHandshakeAcrossChunks(t *testing.T) {
	es := events{}
	a := New(model.Rules{}, "zh", es.emit)
	a.Feed(tcp(1, 0, false, "tcp.flags.syn", "1", "tcp.seq_raw", "4294967295"))
	a.Feed(tcp(2, 0.1, false, "tcp.flags.syn", "1", "tcp.seq_raw", "4294967295", "tcp.analysis.retransmission", "1"))
	a.Feed(tcp(3, 0.2, true, "tcp.flags.syn", "1", "tcp.flags.ack", "1", "tcp.ack_raw", "0", "tcp.seq_raw", "50"))
	a.Feed(tcp(4, 0.3, false, "tcp.flags.ack", "1", "tcp.ack_raw", "12"))
	ack := tcp(5, 0.75, false, "tcp.flags.ack", "1", "tcp.ack_raw", "51", "tcp.stream", "99")
	ack.Chunk = 2
	a.Feed(ack)
	a.Feed(tcp(6, 1, false, "tcp.flags.syn", "1", "tcp.seq_raw", "100"))
	a.Feed(tcp(7, 1.1, true, "tcp.flags.reset", "1"))
	a.Feed(tcp(8, 2, false, "tcp.flags.syn", "1"))
	a.Feed(tcp(9, 6, false, "tcp.flags.syn", "1", "tcp.srcport", "61000"))
	check(t, a.Finish(), map[string]float64{
		"tcp.syn_attempts": 4, "tcp.syn_failed": 2, "tcp.rst": 1, "tcp.syn_incomplete": 1,
		"tcp.handshake_samples": 1, "tcp.handshake_p95_ms": 750, "tcp.retransmissions": 1,
	})
	es.require(t, "tcp.handshake", "tcp.retransmission", "tcp.rst", "tcp.syn_failed", "tcp.syn_incomplete")
	if es["tcp.handshake"][0].Chunk != 2 || len(es["tcp.syn_failed"]) != 2 {
		t.Fatal(es)
	}
}

func TestTCPSymptomsAndRates(t *testing.T) {
	es := events{}
	a := New(model.Rules{Thresholds: map[string]float64{"tcp.drop_min_bytes": 100}}, "zh", es.emit)
	a.Feed(tcp(1, 0, false, "tcp.len", "1000", "tcp.options.wscale.shift", "15", "tcp.analysis.ack_rtt", "0.020"))
	a.Feed(tcp(2, 0.5, true, "tcp.analysis.out_of_order", "1", "tcp.analysis.ack_rtt", "0.100"))
	a.Feed(tcp(3, 1, false, "tcp.len", "50", "tcp.analysis.ack_rtt", "0.300", "tcp.analysis.retransmission", "1", "tcp.analysis.fast_retransmission", "1"))
	a.Feed(tcp(4, 2, false, "tcp.analysis.duplicate_ack", "1", "tcp.analysis.zero_window", "1", "tcp.options.sack.count", "2", "tcp.flags.ece", "1"))
	a.Feed(tcp(5, 42, false, "tcp.flags.fin", "1"))
	m := a.Finish()
	check(t, m, map[string]float64{
		"tcp.packets": 5, "tcp.retransmission_rate": 0.2, "tcp.fast_retransmission_rate": 0.2, "tcp.duplicate_ack_rate": 0.2,
		"tcp.out_of_order_rate": 0.2, "tcp.jitter_ms": 280, "tcp.rtt_p50_ms": 100, "tcp.rtt_p95_ms": 300, "tcp.throughput_bps": 200,
		"tcp.throughput_drops": 1, "tcp.sack": 1, "tcp.ecn": 1, "tcp.idle": 1, "tcp.zero_window": 1,
	})
	es.require(t, "tcp.rtt", "tcp.jitter", "tcp.out_of_order", "tcp.window_scale", "tcp.duplicate_ack", "tcp.zero_window", "tcp.ecn", "tcp.fast_retransmission", "tcp.idle", "tcp.throughput_drop")
	if len(es["tcp.retransmission"]) != 0 {
		t.Fatal("重复报告快速重传")
	}
}

func TestDisabledAndMissingData(t *testing.T) {
	es := events{}
	a := New(model.Rules{Disabled: []string{"dns.*", "tcp.rst"}}, "zh", es.emit)
	a.Feed(dns(1, 1, true, "dns.flags.rcode", "3", "dns.time", "NaN"))
	a.Feed(tcp(2, 2, true, "tcp.flags.reset", "1", "tcp.analysis.ack_rtt", "Inf"))
	m := a.Finish()
	check(t, m, map[string]float64{"dns.nxdomain_rate": 1, "tcp.rst": 1})
	if len(es) > 0 {
		t.Fatal(es)
	}
	for _, id := range []string{"dns.rtt_p95_ms", "dns.timeout_rate", "tcp.rtt_p95_ms", "tcp.throughput_bps"} {
		if _, ok := m[id]; ok {
			t.Errorf("缺失数据不应生成 %s", id)
		}
	}
}

func TestBoundedState(t *testing.T) {
	a := New(model.Rules{}, "zh", nil)
	for i := 1; i <= capacity+10; i++ {
		id := strconv.Itoa(i)
		a.Feed(dns(i, 1, false, "dns.id", id, "dns.qry.name", id+".test"))
		a.Feed(tcp(i, 1, false, "tcp.srcport", id))
	}
	if len(a.dns.pending.keys) != capacity || len(a.dns.questions.keys) != capacity || len(a.tcp.flows.keys) != capacity {
		t.Fatal("活动表没有限制容量")
	}
	check(t, a.Finish(), map[string]float64{"dns.evictions": 20, "tcp.evictions": 10, "dns.timeouts": 0})
}

func BenchmarkTCPFeed(b *testing.B) {
	a := New(model.Rules{}, "zh", nil)
	f := tcp(1, 0, false, "tcp.len", "1450", "tcp.analysis.ack_rtt", "0.011")
	b.SetBytes(1450)
	b.ReportAllocs()
	for b.Loop() {
		f.Number++
		f.Time += 0.001
		a.Feed(f)
	}
}
