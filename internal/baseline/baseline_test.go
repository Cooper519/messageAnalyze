package baseline

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	"packetlab/internal/model"
)

func TestAggregate(t *testing.T) {
	var events []model.Event
	rules := model.Rules{Thresholds: map[string]float64{"baseline.burst_pps": 1}}
	a := New(rules, "zh", func(e model.Event) { events = append(events, e) })
	b := New(rules, "zh", nil)
	a.Feed(model.Frame{Time: 1, Number: 1, Length: 100, F: map[string]string{"frame.protocols": "eth:ip:ip:udp:custom"}})
	a.Feed(model.Frame{Time: 1.25, Number: 2, Length: 300, F: map[string]string{"frame.protocols": "eth:ip:tcp:http", "http.response.code": "200,404"}})
	b.Feed(model.Frame{Time: 2, Number: 1, Length: 200, F: map[string]string{"frame.protocols": "eth:ip:udp:dns"}})
	r := model.Report{Metrics: map[string]float64{"dns.ok": 1}, Sources: []model.Source{
		{ID: 1, Start: 1, End: 1.25, Metrics: map[string]float64{"tcp.rtt": 5}},
		{ID: 2, Start: 2, End: 2},
	}}
	Finish([]*Analyzer{a, b}, &r, map[int]float64{2: 0})
	for k, want := range map[string]float64{
		"packets": 3, "bytes": 600, "duration_s": 1, "throughput_bps": 4800,
		"length_min_bytes": 100, "length_avg_bytes": 200, "length_max_bytes": 300,
		"gap_min_ms": 250, "gap_avg_ms": 250, "gap_max_ms": 250, "burst_seconds": 1,
		"peak_pps": 2, "expert.error": 0, "dns.ok": 1,
	} {
		if got, ok := r.Metrics[k]; !ok || got != want {
			t.Errorf("%s=%v，期望 %v", k, got, want)
		}
	}
	if r.Sources[0].Metrics["tcp.rtt"] != 5 || r.Sources[0].Metrics["throughput_bps"] != 12800 {
		t.Fatalf("文件指标不符：%v", r.Sources[0].Metrics)
	}
	if len(r.Stacks) != 3 || len(r.Protocols) != 7 || r.Protocols[1] != (model.Counter{Name: "ip", Packets: 3, Bytes: 600}) {
		t.Fatalf("协议分布不符：%v %v", r.Protocols, r.Stacks)
	}
	if len(events) != 2 || events[0].RuleID != "baseline.burst" || events[1].Detail != "http.response.code=404" {
		t.Fatalf("事件不符：%v", events)
	}
}

func TestExpertPerItem(t *testing.T) {
	var events []model.Event
	a := New(model.Rules{Disabled: []string{"baseline.*"}}, "en", func(e model.Event) { events = append(events, e) })
	f := model.Frame{Time: 0, Number: 400, Chunk: 3, File: 2, Src: "192.0.2.1", Dst: "192.0.2.2", Protocol: "TEST", F: map[string]string{
		"_ws.expert.severity": "0x00800000,6291456,Note,Error,2097152",
		"_ws.expert.message":  "Bad,Warn,Note,Err,Chat",
		"frame.protocols":     "ip:tcp:data",
		"eth.src":             "00:11:22:33:44:55",
	}}
	a.Feed(f)
	if len(events) != 4 || a.stats.errors != 2 || a.stats.warnings != 1 || a.stats.notes != 1 {
		t.Fatal(events)
	}
	if e := events[1]; e.File != 2 || e.Chunk != 3 || e.Frame != 400 || e.Title != "Expert Info: warning" || e.Detail != "Warn" || !strings.Contains(e.IDs, f.F["eth.src"]) || e.Filter != "frame.number == 400" {
		t.Fatal(e)
	}
	f.F["_ws.expert.severity"] = "4194304"
	f.F["_ws.expert.message"] = "Info, with commas"
	a.Feed(f)
	if len(events) != 5 || events[4].Detail != "Info, with commas" {
		t.Fatal(events)
	}
}

func TestExcerptsAndBackwardTime(t *testing.T) {
	counts := map[string]int{}
	a := New(model.Rules{}, "zh", func(e model.Event) { counts[e.RuleID]++ })
	for i := 0; i < 8; i++ {
		a.Feed(model.Frame{Time: float64(8 - i), Length: 300, F: map[string]string{
			"frame.protocols": "eth:ip:data", "frame.cap_len": "80", "icmp.type": "3", "icmp.code": "1",
		}})
	}
	if counts["baseline.icmp"] != 8 || counts["baseline.unknown"] != 5 || counts["baseline.truncated"] != 5 || a.stats.unknown != 8 || a.stats.gaps != 0 || a.stats.reversed != 7 {
		t.Fatalf("%v %+v", counts, a.stats)
	}
}

func TestBurstAcrossReorderedSeconds(t *testing.T) {
	for _, tc := range []struct {
		name            string
		times           []float64
		peak, reversals float64
		frames          []int
	}{
		{"交替秒", []float64{1, 2, 1.1, 2.2, 1.2}, 3, 2, []int{3, 4}},
		{"反复返回已超阈值的秒", []float64{100.8, 100.1, 9000, 100.3, 100.4, 9000.1, 100.7, 100.9}, 6, 3, []int{2, 6}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var frames []int
			a := New(model.Rules{Thresholds: map[string]float64{"baseline.burst_pps": 1}}, "zh", func(e model.Event) {
				if e.RuleID == "baseline.burst" {
					frames = append(frames, e.Frame)
				}
			})
			for i, ts := range tc.times {
				a.Feed(model.Frame{Number: i + 1, Time: ts, Protocol: "TCP"})
			}
			m := a.stats.write(nil, 9000)
			if m["peak_pps"] != tc.peak || m["burst_seconds"] != 2 || m["timestamp_reversals"] != tc.reversals || !slices.Equal(frames, tc.frames) {
				t.Fatalf("峰值=%v，突刺秒数=%v，倒退=%v，证据帧=%v", m["peak_pps"], m["burst_seconds"], m["timestamp_reversals"], frames)
			}
		})
	}
}

func TestBurstOutsideRetainedSeconds(t *testing.T) {
	bursts := 0
	a := New(model.Rules{Thresholds: map[string]float64{"baseline.burst_pps": 1}}, "zh", func(e model.Event) {
		if e.RuleID == "baseline.burst" {
			bursts++
		}
	})
	a.Feed(model.Frame{Time: 0, Protocol: "TCP"})
	for i := 0; i <= maxSeconds; i++ {
		a.Feed(model.Frame{Time: float64(i), Protocol: "TCP"})
	}
	if len(a.seconds) > maxSeconds || a.stats.incompletePPS || a.stats.peak != 2 || a.stats.bursts != 1 {
		t.Fatalf("正常跨窗统计：%d 个桶，%+v", len(a.seconds), a.stats)
	}
	for range 2 {
		a.Feed(model.Frame{Time: 0, Protocol: "TCP"})
	}
	b := New(model.Rules{}, "zh", nil)
	b.Feed(model.Frame{Time: 1, Protocol: "TCP"})
	r := model.Report{Sources: []model.Source{{ID: 1, End: maxSeconds}, {ID: 2, Start: 1, End: 1}}}
	Finish([]*Analyzer{a, b}, &r, map[int]float64{2: 0})
	for _, m := range []map[string]float64{r.Metrics, r.Sources[0].Metrics} {
		for _, k := range []string{"peak_pps", "burst_seconds"} {
			if _, ok := m[k]; ok {
				t.Errorf("不应输出缺测的 %s", k)
			}
		}
	}
	if bursts != 1 || len(r.Warnings) != 1 || r.Metrics["timestamp_reversals"] != 1 || r.Metrics["packets"] != maxSeconds+5 || r.Sources[1].Metrics["peak_pps"] != 1 {
		t.Fatalf("突刺事件=%d，警告=%v，指标=%v", bursts, r.Warnings, r.Metrics)
	}
}

func TestClock(t *testing.T) {
	fields := []map[string]string{
		{"dns.id": "27", "dns.qry.name": "test.example"},
		{"tcp.flags.syn": "1", "tcp.flags.ack": "1", "tcp.seq_raw": "48266", "tcp.srcport": "443", "tcp.dstport": "123"},
		{"arp.opcode": "2", "arp.src.proto_ipv4": "198.51.100.1", "arp.dst.proto_ipv4": "198.51.100.2"},
		{"ieee1905.message_id": "900", "ieee1905.message_type": "1"},
		{"dns.id": "30"}, {"dns.id": "31"}, {"dns.id": "32"},
	}
	a, b, c := New(model.Rules{}, "zh", nil), New(model.Rules{}, "zh", nil), New(model.Rules{}, "zh", nil)
	for i, v := range fields {
		f := model.Frame{Time: 1710000000 + float64(i), Src: "A", Dst: "B", F: v}
		a.Feed(f)
		f.Time += 0.125
		if i == 5 {
			f.Time += 1
		} // 离群
		if i == 6 {
			b.Feed(f)
		} // 重传
		b.Feed(f)
		if i == 0 {
			c.Feed(f)
		}
	}
	r := model.Report{Sources: []model.Source{
		{ID: 1, Start: 1710000000, End: 1710000006},
		{ID: 2, Start: 1710000000.125, End: 1710000006.125},
		{ID: 3, Start: 1710000000.125, End: 1710000000.125},
	}}
	Finish([]*Analyzer{a, b, c}, &r, nil)
	if r.Sources[0].Confidence != "reference" || r.Sources[1].Confidence != "high" || r.Sources[1].Anchors != 5 || r.Sources[1].OffsetMS != -125 || r.Sources[2].Confidence != "low" || r.Start != 1710000000 || r.End != 1710000006 {
		t.Fatal(r.Sources)
	}
	Finish([]*Analyzer{a, b, c}, &r, map[int]float64{1: 500, 3: -5})
	if r.Sources[0].Confidence != "manual" || r.Sources[1].OffsetMS != 375 || r.Sources[2].OffsetMS != -5 || r.Sources[2].Confidence != "manual" || math.Abs(r.Start-1710000000.12) > 0.000001 {
		t.Fatal(r.Sources)
	}
}

func TestNoReliableAnchors(t *testing.T) {
	a, b, c := New(model.Rules{}, "en", nil), New(model.Rules{}, "en", nil), New(model.Rules{}, "en", nil)
	for i := 0; i < 2; i++ {
		f := model.Frame{Time: float64(i), Src: "A", Dst: "B", F: map[string]string{"dns.id": strconv.Itoa(i)}}
		a.Feed(f)
		f.Time *= 3
		b.Feed(f)
		f.Dst = "C"
		c.Feed(f)
	}
	r := model.Report{Lang: "en", Sources: []model.Source{{ID: 1}, {ID: 2}, {ID: 3}}}
	Finish([]*Analyzer{a, b, c}, &r, nil)
	if r.Sources[1].Confidence != "none" || r.Sources[2].Confidence != "none" || len(r.Warnings) != 2 || r.Sources[1].OffsetMS != 0 {
		t.Fatal(r.Sources, r.Warnings)
	}
}

func TestBoundedState(t *testing.T) {
	a := New(model.Rules{}, "zh", nil)
	for i := 0; i < slots*3; i++ {
		id := strconv.Itoa(i)
		a.Feed(model.Frame{Time: float64(i), Src: "A", Dst: "B", F: map[string]string{"frame.protocols": "test:" + id, "dns.id": id}})
	}
	if len(a.anchors) > slots || len(a.protocols) > maxProtocols+1 || len(a.stacks) > maxStacks+1 || a.stats.packets != slots*3 {
		t.Fatal(len(a.anchors), len(a.protocols), len(a.stacks))
	}
}

func BenchmarkBaseline(b *testing.B) {
	a := New(model.Rules{}, "zh", nil)
	f := model.Frame{Src: "192.0.2.1", Dst: "192.0.2.2", Length: 1280, F: map[string]string{"frame.protocols": "eth:ethertype:ip:tcp:tls", "frame.cap_len": "1280", "tcp.flags.syn": "0"}}
	b.ReportAllocs()
	b.SetBytes(int64(f.Length))
	for b.Loop() {
		f.Number++
		f.Time += 0.0002
		a.Feed(f)
	}
}
