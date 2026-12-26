package wireless

import (
	"fmt"
	"strconv"
	"strings"

	"packetlab/internal/model"
)

// 使用标准 CMDU 类型配对；独立 MID 的 Steering BTM Report 按终端地址关联。
var replies = map[int]int{
	2: 3, 5: 6, 7: 8, 13: 14, 15: 16, 17: 18, 0x8001: 0x8002, 0x8004: 0x8005,
	0x8006: 0x8007, 0x8009: 0x800a, 0x800b: 0x800c, 0x800d: 0x800e,
	0x800f: 0x8010, 0x8011: 0x8012, 0x8019: 0x801a, 0x801b: 0x801c,
}

type message struct {
	kind, frame int
	time        float64
}
type topology struct {
	first, discovery, notification model.Event
}

func (a *Analyzer) mesh(f model.Frame, kind int) {
	if kind < 0 {
		return
	}
	src, dst := f.Get("eth.src"), f.Get("eth.dst")
	if src == "" {
		src = f.Src
	}
	if dst == "" {
		dst = f.Dst
	}
	mid := integer(f.Get("ieee1905.message_id"))
	e := evidence(f)
	detail := fmt.Sprintf("CMDU 0x%04x", kind)
	if mid >= 0 {
		detail += fmt.Sprintf(" · MID %d", mid)
	}
	a.metrics["mesh.frames"]++
	if src != "" {
		t := a.topology.slot(src)
		if t.first.Frame == 0 {
			t.first = e
		}
		switch kind {
		case 0:
			a.metrics["mesh.discoveries"]++
			a.topologyGap(t, f.Time)
			t.discovery = e
		case 1:
			a.metrics["mesh.notifications"]++
			a.notificationGap(t, f.Time)
			t.notification = e
			a.publish(e, "mesh.topology", "note", "high", "收到拓扑变更通知", "Topology notification", detail)
		}
	}
	if src != "" && dst != "" && mid >= 0 {
		a.transaction(f, e, kind, mid, src, dst, detail)
	}
	switch kind {
	case 9:
		a.wsc(f, e, src, dst, detail)
	case 0x8014, 0x8015, 0x8017:
		a.steering(f, e, kind, detail)
	case 0x8019, 0x801a:
		a.publish(e, "mesh.steering_backhaul", "note", "high", "回程链路切换", "Backhaul steering", detail)
	case 0x8006, 0x8007, 0x8008:
		if code := nonzero(f.Get("ieee1905.channel_select.response_code")); code > 0 {
			a.publish(e, "mesh.channel_rejected", "warn", "high", "信道选择被拒绝", "Channel selection rejected", fmt.Sprintf("%s · response_code=%d", detail, code))
		} else {
			a.publish(e, "mesh.channel", "note", "high", "信道选择与工作信道", "Channel selection or operating channel", detail)
		}
	}
	if code := f.Get("ieee1905.cac_completion_report.cac_completion_status"); code != "" || kind == 0x8020 || kind == 0x8021 {
		if failed := nonzero(code); failed > 0 {
			a.publish(e, "mesh.cac_failed", "warn", "high", "CAC 未成功完成", "CAC did not complete successfully", fmt.Sprintf("%s · cac_completion_status=%d", detail, failed))
		} else {
			a.publish(e, "mesh.cac", "note", "high", "信道可用性检查", "Channel availability check", detail)
		}
	}
	a.linkMetrics(f, e, src)
	a.tlvs(f, e)
}

func nonzero(s string) int {
	for v := range strings.SplitSeq(s, ",") {
		if n := integer(v); n > 0 {
			return n
		}
	}
	return 0
}

// Discovery 有周期，Notification 为事件驱动；仅在显式配置期望周期后提示后者缺失。
func (a *Analyzer) topologyGap(t *topology, now float64) {
	prev := t.discovery
	if prev.Frame == 0 {
		prev = t.first
	}
	gap := now - prev.Time
	a.peak("mesh.discovery_gap_max_ms", gap*1000)
	if gap > a.rules.Threshold("mesh.discovery_s", 65) {
		a.publish(prev, "mesh.topology_gap", "warn", "low", "观察窗内未见下一次拓扑发现", "No topology discovery in observation window", fmt.Sprintf("%.2f s", gap))
	}
}

func (a *Analyzer) notificationGap(t *topology, now float64) {
	prev := t.notification
	if prev.Frame == 0 {
		prev = t.first
	} else {
		a.peak("mesh.notification_gap_max_ms", (now-prev.Time)*1000)
	}
	if limit := a.rules.Threshold("mesh.notification_s", 0); limit > 0 && now-prev.Time > limit {
		a.publish(prev, "mesh.topology_notification_gap", "warn", "low", "观察窗内未见拓扑通知", "No topology notification in configured window", fmt.Sprintf("%.2f s", now-prev.Time))
	}
}

func (a *Analyzer) transaction(f model.Frame, e model.Event, kind, mid int, src, dst, detail string) {
	// 相同 MID 的不同分片是正常行为；不同方向的请求/响应也不能判成重传。
	frag := max(0, integer(f.Get("ieee1905.fragment_id")))
	old := a.recent.slot(fmt.Sprintf("%s/%s/%d/%d", src, dst, mid, frag))
	diff := (e.Time - old.time) * 1000
	if old.frame != 0 && diff >= 0 && diff < a.rules.Threshold("mesh.mid_window_ms", 5000) {
		repeat := e
		repeat.Filter += fmt.Sprintf(" || frame.number == %d", old.frame)
		if old.kind == kind {
			a.metrics["mesh.retransmissions"]++
			a.publish(repeat, "mesh.retransmission", "warn", "medium", "疑似 CMDU 重传或重复采集", "Possible CMDU retransmission or duplicate capture", fmt.Sprintf("%s · %.1f ms", detail, diff))
		} else {
			a.publish(repeat, "mesh.mid_reuse", "warn", "medium", "不同 CMDU 在短时间内复用 MID", "MID reused across CMDU types", fmt.Sprintf("%s · 0x%04x → 0x%04x", detail, old.kind, kind))
		}
	}
	*old = message{kind, e.Frame, e.Time}
	if frag != 0 {
		return
	}
	// AP-Autoconfiguration Search 为组播，响应源不等于原目标地址。
	peer := src
	if kind == 8 {
		peer = "*"
	}
	key := fmt.Sprintf("cmd/%s/%s/%d/%d", dst, peer, mid, kind)
	if w := a.complete(key, e.Time); w != nil {
		a.metrics["mesh.cmdus_completed"]++
		a.peak("mesh.cmdu_max_ms", (e.Time-w.e.Time)*1000)
	}
	if expected, ok := replies[kind]; ok {
		if kind == 7 {
			dst = "*"
		}
		key = fmt.Sprintf("cmd/%s/%s/%d/%d", src, dst, mid, expected)
		a.start(key, e, "mesh.cmdu_timeout", "CMDU 未见预期响应", "No matching CMDU response", fmt.Sprintf("%s → 0x%04x", detail, expected), a.rules.Threshold("mesh.cmdu_ms", 3000))
	}
}

func (a *Analyzer) wsc(f model.Frame, e model.Event, src, dst, detail string) {
	code := integer(f.Get("wps.message_type"))
	if n := nonzero(f.Get("wps.configuration_error")); n > 0 || code == 14 {
		a.publish(e, "mesh.wsc_failed", "error", "high", "WSC 配置失败", "WSC configuration failed", fmt.Sprintf("%s · wps.message_type=%d · configuration_error=%d", detail, code, n))
		a.complete("wsc/"+dst+"/"+src, e.Time)
		return
	}
	if src == "" || dst == "" {
		return
	}
	switch code {
	case 4:
		a.metrics["mesh.wsc_m1"]++
		a.start("wsc/"+src+"/"+dst, e, "mesh.wsc_timeout", "WSC M1 后未见 M2", "No WSC M2 after M1", detail, a.rules.Threshold("mesh.wsc_ms", 5000))
	case 5:
		if w := a.complete("wsc/"+dst+"/"+src, e.Time); w != nil {
			a.metrics["mesh.wsc_completed"]++
			a.peak("mesh.wsc_max_ms", (e.Time-w.e.Time)*1000)
		}
	}
}

func (a *Analyzer) steering(f model.Frame, e model.Event, kind int, detail string) {
	if kind == 0x8017 {
		a.publish(e, "mesh.steering_completed", "note", "high", "收到引导完成通知", "Steering completed", detail)
		return
	}
	sta := f.Get("ieee1905.steering_req.target_mac", "ieee1905.r2_steering_request.amb_capable_sta_mac", "ieee1905.btm_report.mac_addr")
	if sta != "" {
		e.IDs += " " + strings.ReplaceAll(sta, ",", " ")
	}
	if kind == 0x8014 {
		a.publish(e, "mesh.steering", "note", "high", "收到终端引导请求", "Client steering request", detail)
		for addr := range strings.SplitSeq(sta, ",") {
			if addr != "" {
				a.start("sta/"+addr, e, "mesh.steering_timeout", "引导请求后未见 BTM Report", "No BTM report after steering request", detail, a.rules.Threshold("mesh.steering_ms", 10000))
			}
		}
		return
	}
	if w := a.complete("sta/"+sta, e.Time); w != nil {
		detail += fmt.Sprintf(" · Request #%d", w.e.Frame)
		e.Filter += fmt.Sprintf(" || frame.number == %d", w.e.Frame)
		if w.btm != 0 {
			detail += fmt.Sprintf(" → BTM #%d", w.btm)
			e.Filter += fmt.Sprintf(" || frame.number == %d", w.btm)
			a.metrics["mesh.steering_chains"]++
		}
		detail += fmt.Sprintf(" → Report #%d (%.1f ms)", e.Frame, (e.Time-w.e.Time)*1000)
	}
	if code := nonzero(f.Get("ieee1905.btm_report.status")); code > 0 {
		a.publish(e, "mesh.steering_failed", "warn", "high", "BTM Report 指示终端拒绝引导", "BTM report indicates rejection", fmt.Sprintf("%s · status=%d", detail, code))
	} else {
		a.publish(e, "mesh.steering_report", "note", "high", "收到 BTM Report", "BTM report", detail)
	}
}

func (a *Analyzer) btm(f model.Frame, src, dst string) {
	code := integer(f.Get("wlan.fixed.bss_transition_status_code"))
	addr, detail, level := dst, "BTM Request", "note"
	if code >= 0 {
		addr, detail = src, fmt.Sprintf("BTM Response · status=%d", code)
		if code > 0 {
			level = "warn"
		}
	} else if f.Get("wlan.fixed.request_mode.pref_cand") == "" {
		return
	}
	if w := a.waiting("sta/"+addr, f.Time); w != nil {
		w.btm = f.Number
		detail += fmt.Sprintf(" · Steering #%d", w.e.Frame)
	}
	a.publish(evidence(f), "wifi.btm", level, "high", "BSS 切换管理", "BSS transition management", detail)
}

// 不混合不同邻居和不同指标。多值按相同邻居列表与出现次序比较，列表变化时重新建立基线。
func (a *Analyzer) linkMetrics(f model.Frame, e model.Event, src string) {
	for _, field := range []string{"ieee1905.phyRate", "ieee1905.macThroughputCapacity", "ieee1905.linkAvailability"} {
		values := f.Get(field)
		if values == "" || src == "" {
			continue
		}
		i := 0
		for value := range strings.SplitSeq(values, ",") {
			i++
			n := integer(value)
			if n < 0 || n == 65535 {
				continue
			}
			key := src + "/" + f.Get("ieee1905.neighbor_al_mac_addr") + "/" + field + "/" + strconv.Itoa(i)
			last := a.links.slot(key)
			current := float64(n)
			if *last > 0 && current < *last && 1 - current / *last >= a.rules.Threshold("mesh.link_drop", 0.4) {
				a.publish(e, "mesh.link_drop", "warn", "medium", "回程链路指标下降", "Backhaul metric dropped", fmt.Sprintf("%s: %.0f → %d", field, *last, n))
			}
			if field == "ieee1905.phyRate" && current > 0 && current < a.rules.Threshold("mesh.rate_mbps", 24) {
				a.publish(e, "mesh.low_rate", "warn", "high", "回程 PHY 速率偏低", "Low backhaul PHY rate", fmt.Sprintf("%s=%d Mb/s", field, n))
			}
			*last = current
		}
	}
}

func (a *Analyzer) tlvs(f model.Frame, e model.Event) {
	types := f.Get("ieee1905.tlv_type")
	vendor := f.Get("ieee1905.vendor_specific.oui")
	for v := range strings.SplitSeq(types, ",") {
		if integer(v) == 11 || vendor != "" {
			a.publish(e, "mesh.vendor_tlv", "note", "high", "厂商自定义 TLV", "Vendor-specific TLV", fmt.Sprintf("OUI=%.48s · TLV=%.96s · length=%.96s", vendor, types, f.Get("ieee1905.tlv_length")))
			break
		}
	}
	if f.Get("ieee1905.tlv_data", "ieee1905.tlv.extra_data", "ieee1905.tlv.too_short") != "" {
		a.publish(e, "mesh.unknown_tlv", "warn", "medium", "TLV 未解析或长度异常", "Undecoded TLV or invalid length", fmt.Sprintf("TLV=%.96s · length=%.96s", types, f.Get("ieee1905.tlv_length")))
	}
}
