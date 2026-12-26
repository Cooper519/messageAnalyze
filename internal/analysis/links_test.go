package analysis

import (
	"packetlab/internal/model"
	"testing"
)

func TestCooccurrence(t *testing.T) {
	r := &model.Report{Sources: []model.Source{{ID: 1, Confidence: "reference"}, {ID: 2, Confidence: "none"}}}
	feed := correlate(r, 2)
	feed(model.Event{File: 1, Frame: 1, RuleID: "wifi.roam", Aligned: 5, IDs: "10.0.0.1"})
	feed(model.Event{File: 2, Frame: 1, RuleID: "tcp.rst", Aligned: 5.1, IDs: "10.0.0.1"})
	feed(model.Event{File: 1, Frame: 2, RuleID: "tcp.rst", Aligned: 5.2, IDs: "10.0.0.1"})
	feed(model.Event{File: 1, Frame: 3, RuleID: "mesh.steering", Aligned: 5.3})
	feed(model.Event{File: 1, Frame: 4, RuleID: "expert.warn", Aligned: 5.4, Src: "10.0.0.1"})
	feed(model.Event{File: 1, Frame: 5, RuleID: "tcp.rst", Aligned: 20})
	if len(r.Links) != 5 || r.Links[0].Confidence != "high" || r.Links[1].Confidence != "low" {
		t.Fatalf("关联错误：%+v", r.Links)
	}
	for _, l := range r.Links {
		if l.A.File == 2 || l.B.File == 2 {
			t.Fatal("无锚点仍跨文件关联")
		}
	}
}

func TestCooccurrenceKeepsStrongerLateEvidence(t *testing.T) {
	r := &model.Report{Sources: []model.Source{{ID: 1, Confidence: "reference"}, {ID: 2, Confidence: "low"}}}
	feed := correlate(r, 1)
	// 组间隔开时间窗，每组只形成一条关联。
	pair := func(n, file int, id string) {
		t.Helper()
		when := float64(n * 3)
		if err := feed(model.Event{File: 1, Frame: n * 2, RuleID: "wifi.roam", Aligned: when, IDs: "10.0.0.1"}); err != nil {
			t.Fatal(err)
		}
		if err := feed(model.Event{File: file, Frame: n*2 + 1, RuleID: "tcp.rst", Aligned: when + 0.5, IDs: id}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(low, medium, high int) {
		t.Helper()
		counts := map[string]int{}
		for i, l := range r.Links {
			if i > 0 && l.B.Aligned <= r.Links[i-1].B.Aligned {
				t.Fatal("替换后未按对齐时间排序")
			}
			if (l.Kind == "time") != (l.Confidence == "low") {
				t.Fatal("标识匹配的置信度错误")
			}
			counts[l.Confidence]++
		}
		if len(r.Links) != 120 || counts["low"] != low || counts["medium"] != medium || counts["high"] != high {
			t.Fatalf("期望低/中/高 %d/%d/%d，实际 %v", low, medium, high, counts)
		}
	}
	for n := 1; n <= 125; n++ {
		pair(n, 1, "")
	}
	check(120, 0, 0)
	pair(126, 2, "10.0.0.1")
	check(119, 1, 0)
	pair(127, 1, "10.0.0.1")
	check(118, 1, 1)
	for n := 128; n <= 246; n++ {
		pair(n, 2, "10.0.0.1")
	}
	check(0, 119, 1)
	pair(247, 1, "10.0.0.1")
	pair(248, 1, "")
	check(0, 118, 2)
	if r.Links[0].B.Frame != 253 || r.Links[119].B.Frame != 495 {
		t.Fatal("同等置信度应保留更早的观测")
	}
}
