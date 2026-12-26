// Package wireless 在单个采集点上按原帧顺序识别 802.11 和 1905 控制面事件。
// 跨分片保留小型会话状态，不持有提取器的字段表或原始报文。
package wireless

import (
	"fmt"
	"log"
	"math"
	"strconv"
	"strings"

	"packetlab/internal/model"
)

// Fields 由提取器与实际 tshark 的 -G fields 求交，兼容缺少部分无线字段的版本。
var Fields = []string{
	"eth.src", "eth.dst", "wlan.sa", "wlan.da", "wlan.bssid",
	"wlan.fc.type_subtype", "wlan.fc.retry", "wlan.fixed.status_code", "wlan.fixed.reason_code",
	"wlan.fixed.auth.alg", "wlan.fixed.auth_seq", "wlan.fixed.current_ap", "wlan.ft.mic_control",
	"wlan.fixed.request_mode.pref_cand", "wlan.fixed.bss_transition_status_code",
	"wlan.fixed.beacon", "wlan.qbss.cu", "wlan.fcs.status", "radiotap.flags.badfcs",
	"wlan_rsna_eapol.keydes.msgnr", "radiotap.dbm_antsignal", "wlan_radio.signal_dbm", "wlan_radio.data_rate",
	"wlan_radio.11n.mcs_index", "wlan_radio.11ac.mcs", "radiotap.he.data_3.data_mcs", "wlan_radio.11be.mcs",
	"ieee1905.message_type", "ieee1905.message_id", "ieee1905.fragment_id",
	"ieee1905.tlv_type", "ieee1905.tlv_length", "ieee1905.tlv_data", "ieee1905.vendor_specific.oui",
	"ieee1905.tlv.extra_data", "ieee1905.tlv.too_short", "wps.message_type", "wps.configuration_error",
	"ieee1905.steering_req.target_mac", "ieee1905.r2_steering_request.amb_capable_sta_mac",
	"ieee1905.btm_report.mac_addr", "ieee1905.btm_report.status", "ieee1905.neighbor_al_mac_addr",
	"ieee1905.phyRate", "ieee1905.macThroughputCapacity", "ieee1905.linkAvailability",
	"ieee1905.channel_select.response_code", "ieee1905.cac_completion_report.cac_completion_status",
}

// 按首次出现顺序淘汰；固定上限避免高基数 MAC/MID 占满内存，也避免依赖 Go map 的迭代顺序。
const capacity = 4096

type table[T any] struct {
	entries map[string]*T
	keys    []string
	next    int
}

func (t *table[T]) slot(key string) *T {
	if p := t.entries[key]; p != nil {
		return p
	}
	if t.entries == nil {
		t.entries = make(map[string]*T)
	}
	key = strings.Clone(key)
	if len(t.keys) == capacity {
		delete(t.entries, t.keys[t.next])
		t.keys[t.next] = key
		t.next = (t.next + 1) % capacity
	} else {
		t.keys = append(t.keys, key)
	}
	p := new(T)
	t.entries[key] = p
	return p
}

type Analyzer struct {
	rules    model.Rules
	lang     string
	emit     model.Emit
	metrics  map[string]float64
	end      float64
	pending  table[wait]
	stations table[station]
	radios   table[radio]
	topology table[topology]
	recent   table[message]
	links    table[float64]
}

func New(r model.Rules, lang string, emit model.Emit) *Analyzer {
	return &Analyzer{rules: r, lang: lang, emit: emit, metrics: map[string]float64{}}
}

// Feed 即使当前不是无线帧，也记录采集结束时间，用于区分超时和文件截尾。
func (a *Analyzer) Feed(f model.Frame) {
	a.end = max(a.end, f.Time)
	if v := f.Get("ieee1905.message_type"); v != "" {
		a.mesh(f, integer(v))
	}
	if f.Get("wlan.fc.type_subtype", "wlan.bssid", "wlan_rsna_eapol.keydes.msgnr", "wlan.fc.retry", "radiotap.dbm_antsignal", "wlan_radio.signal_dbm", "radiotap.flags.badfcs", "wlan.fcs.status", "wlan_radio.data_rate") != "" {
		a.wifi(f)
	}
}

// Finish 只结算观察时长充分的请求，不把抓包结尾当作协议失败。
func (a *Analyzer) Finish() map[string]float64 {
	for _, key := range a.pending.keys {
		a.expire(a.pending.entries[key], a.end)
	}
	for _, key := range a.topology.keys {
		t := a.topology.entries[key]
		a.topologyGap(t, a.end)
		a.notificationGap(t, a.end)
	}
	m := a.metrics
	if m["wifi.frames"] > 0 {
		for _, key := range []string{"wifi.auth_failures", "wifi.assoc_failures", "wifi.fcs_errors", "wifi.handshake_timeouts"} {
			m[key] += 0
		}
	}
	if m["mesh.frames"] > 0 {
		m["mesh.cmdu_timeouts"] += 0
	}
	if m["wifi.retry_samples"] > 0 {
		m["wifi.retry_rate"] = m["wifi.retries"] / m["wifi.retry_samples"]
	}
	if m["wifi.channel_samples"] > 0 {
		m["wifi.channel_utilization_pct"] = m["wifi.channel_sum"] * 100 / (255 * m["wifi.channel_samples"])
		delete(m, "wifi.channel_sum")
	}
	if m["wireless.pending_evictions"] > 0 {
		log.Printf("无线会话达到上限，提前移出 %.0f 个未完成请求", m["wireless.pending_evictions"])
	}
	return m
}

// tshark 同时使用十进制和 0x 前缀；缺失值不能转成成功状态码 0。
func integer(s string) int {
	if s == "" {
		return -1
	}
	s, _, _ = strings.Cut(s, ",")
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
		base = 16
	}
	n, err := strconv.ParseUint(s, base, 32)
	if err != nil {
		return -1
	}
	return int(n)
}

func decimal(s string) (float64, bool) {
	if s == "" {
		return 0, false
	}
	s, _, _ = strings.Cut(s, ",")
	n, err := strconv.ParseFloat(s, 64)
	return n, err == nil && !math.IsNaN(n) && !math.IsInf(n, 0)
}

func (a *Analyzer) title(zh, en string) string {
	if a.lang == "en" {
		return en
	}
	return zh
}

func evidence(f model.Frame) model.Event {
	return model.Event{File: f.File, Chunk: f.Chunk, Frame: f.Number, Time: f.Time, Aligned: f.Time,
		IDs: f.IDs(), Src: strings.Clone(f.Src), Dst: strings.Clone(f.Dst), Protocol: strings.Clone(f.Protocol),
		Filter: fmt.Sprintf("frame.number == %d", f.Number)}
}

func (a *Analyzer) publish(e model.Event, id, level, confidence, zh, en, detail string) {
	if a.emit == nil || !a.rules.Enabled(id) {
		return
	}
	if e.Protocol == "" {
		e.Protocol = "802.11"
		if strings.HasPrefix(id, "mesh.") {
			e.Protocol = "IEEE1905"
		}
	}
	e.RuleID, e.Severity, e.Confidence, e.Title, e.Detail = id, level, confidence, a.title(zh, en), detail
	a.emit(e)
}

// wait 只保留请求的证据坐标。回复、再次请求、淘汰或文件结束时结算，无后台计时器。
type wait struct {
	e                    model.Event
	deadline             float64
	rule, zh, en, detail string
	btm                  int
}

func (a *Analyzer) expire(w *wait, now float64) {
	if w == nil || w.rule == "" || now < w.deadline {
		return
	}
	if w.rule == "mesh.cmdu_timeout" {
		a.metrics["mesh.cmdu_timeouts"]++
	}
	if w.rule == "wifi.handshake_timeout" {
		a.metrics["wifi.handshake_timeouts"]++
	}
	a.publish(w.e, w.rule, "warn", "medium", w.zh, w.en, w.detail)
	*w = wait{}
}

func (a *Analyzer) waiting(key string, now float64) *wait {
	w := a.pending.entries[key]
	a.expire(w, now)
	if w == nil || w.rule == "" {
		return nil
	}
	return w
}

func (a *Analyzer) start(key string, e model.Event, rule, zh, en, detail string, ms float64) {
	if a.waiting(key, e.Time) != nil {
		return
	}
	if len(a.pending.keys) == capacity && a.pending.entries[key] == nil {
		old := a.pending.entries[a.pending.keys[a.pending.next]]
		a.expire(old, e.Time)
		if old.rule != "" {
			a.metrics["wireless.pending_evictions"]++
		}
	}
	*a.pending.slot(key) = wait{e: e, deadline: e.Time + ms/1000, rule: rule, zh: zh, en: en, detail: detail}
}

func (a *Analyzer) complete(key string, now float64) *wait {
	w := a.waiting(key, now)
	if w != nil {
		if now < w.e.Time {
			return nil
		}
		w.rule = ""
	}
	return w
}

func (a *Analyzer) peak(key string, v float64) { a.metrics[key] = max(a.metrics[key], v) }
