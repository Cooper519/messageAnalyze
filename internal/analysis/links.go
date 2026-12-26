package analysis

import (
	"net/netip"
	"slices"
	"strings"

	"packetlab/internal/model"
)

// 每类保留最近的候选，避免异常风暴触发全时间窗的笛卡尔积。
func family(id string) string {
	switch id {
	case "wifi.deauth", "wifi.disassoc", "wifi.roam", "wifi.storm":
		return "wifi"
	case "wifi.btm":
		return "mesh"
	case "dns.timeout", "tcp.rst", "tcp.syn_failed", "tcp.idle", "tcp.retransmission", "tcp.fast_retransmission":
		return "loss"
	case "wifi.high_retry", "wifi.low_rate", "wifi.low_rssi", "mesh.link_drop", "mesh.low_rate":
		return "radio"
	case "tcp.rtt", "tcp.throughput_drop":
		return "slow"
	case "expert.error", "expert.warn":
		return "expert"
	}
	if strings.HasPrefix(id, "mesh.steering") || strings.HasPrefix(id, "mesh.topology") {
		return "mesh"
	}
	return "other"
}

func match(a, b string) bool {
	if a == "expert" || b == "expert" {
		return true
	}
	if a > b {
		a, b = b, a
	}
	switch a + "/" + b {
	case "loss/mesh", "loss/wifi", "mesh/wifi", "radio/slow":
		return true
	}
	return false
}
func identities(e model.Event) []string {
	fields := strings.Fields(strings.ToLower(e.IDs + " " + e.Src + " " + e.Dst))
	out := fields[:0]
	for _, v := range fields {
		if ip, err := netip.ParseAddr(v); err == nil {
			if ip.IsUnspecified() || ip.IsMulticast() || v == "255.255.255.255" {
				continue
			}
		} else if len(v) != 17 || v[2] != ':' || v == "00:00:00:00:00:00" || strings.ContainsRune("13579bdf", rune(v[1])) {
			continue
		}
		out = append(out, v)
	}
	return out
}

type candidate struct {
	e   model.Event
	ids []string
}

func shared(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// 只配对时间相近的观测；跨点无锚不配对。共享标识也不代表因果。
func correlate(r *model.Report, window float64) func(model.Event) error {
	recent := map[string][]candidate{}
	confidence := map[int]string{}
	for _, s := range r.Sources {
		confidence[s.ID] = s.Confidence
	}
	// Walk 按 B 的对齐时间递增。只淘汰最低等级中最晚的一条，追加后仍然有序。
	// 缓存淘汰位置，只有发生替换后才重新查找，避免逐条重排摘要。
	rank := map[string]int{"low": 1, "medium": 2, "high": 3}
	weakest := -1
	keep := func(link model.Link) {
		if len(r.Links) >= 120 {
			if weakest < 0 {
				weakest = 0
				for i := range r.Links {
					if rank[r.Links[i].Confidence] <= rank[r.Links[weakest].Confidence] {
						weakest = i
					}
				}
			}
			if rank[link.Confidence] <= rank[r.Links[weakest].Confidence] {
				return
			}
			r.Links = slices.Delete(r.Links, weakest, weakest+1)
			weakest = -1
		}
		r.Links = append(r.Links, link)
	}
	return func(e model.Event) error {
		if window <= 0 {
			return nil
		}
		kind := family(e.RuleID)
		c := candidate{e, identities(e)}
		for _, key := range []string{"wifi", "mesh", "loss", "radio", "slow", "expert", "other"} {
			if !match(kind, key) {
				continue
			}
			pool := recent[key]
			var link model.Link
			for i := len(pool) - 1; i >= 0; i-- {
				prev := pool[i]
				p := prev.e
				if e.Aligned-p.Aligned > window {
					break
				}
				if e.File == p.File && e.Frame == p.Frame {
					continue
				}
				x, y := confidence[p.File], confidence[e.File]
				if e.File != p.File && (x == "" || y == "" || x == "none" || y == "none") {
					continue
				}
				if shared(prev.ids, c.ids) {
					level := "high"
					if e.File != p.File && (x == "low" || y == "low") {
						level = "medium"
					}
					link = model.Link{A: p, B: e, Kind: "identity", Confidence: level}
					break
				}
				if link.Kind == "" && kind != "expert" && key != "expert" {
					link = model.Link{A: p, B: e, Kind: "time", Confidence: "low"}
				}
			}
			if link.Kind != "" {
				keep(link)
			}
		}
		pool := recent[kind]
		if len(pool) >= 64 {
			pool = pool[1:]
		}
		recent[kind] = append(pool, c)
		return nil
	}
}
