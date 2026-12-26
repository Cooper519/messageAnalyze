package gate

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"

	"packetlab/internal/model"
)

// Delta 的差值为当前值减去基线值。缺测时 Missing 指明哪一边未测，此时 Delta 不参与判定。
type Delta struct {
	Metric     string  `json:"metric"`
	Base       float64 `json:"base"`
	Current    float64 `json:"current"`
	Delta      float64 `json:"delta"`
	Regression bool    `json:"regression"`
	Missing    string  `json:"missing,omitempty"`
}

// 只对方向明确的质量指标判退化，包数、字节数、会话数等流量变化不直接判错。
func higherIsWorse(k string) bool {
	switch k {
	case "expert.error", "expert.warn",
		"dns.timeout_rate", "dns.nxdomain_rate", "dns.servfail_rate", "dns.refused_rate", "dns.rtt_p95_ms", "dns.rtt_p99_ms",
		"tcp.retransmission_rate", "tcp.fast_retransmission_rate", "tcp.out_of_order_rate", "tcp.duplicate_ack_rate",
		"tcp.syn_failed", "tcp.rst", "tcp.rtt_p95_ms", "tcp.handshake_p95_ms", "tcp.jitter_ms",
		"wifi.auth_failures", "wifi.assoc_failures", "wifi.retry_rate", "wifi.fcs_errors", "wifi.roam_max_ms", "mesh.cmdu_timeouts":
		return true
	}
	return false
}

// Diff 供命令行和工作台共用。缺少样本时保持缺测，不能把缺失的延迟解读成 0 ms。
func Diff(base, current *model.Report) []Delta {
	keys := make(map[string]bool)
	for k := range base.Metrics {
		keys[k] = true
	}
	for k := range current.Metrics {
		keys[k] = true
	}
	result := make([]Delta, 0, len(keys))
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		a, hasA := base.Metrics[k]
		b, hasB := current.Metrics[k]
		row := Delta{Metric: k, Base: a, Current: b}
		switch {
		case !hasA:
			row.Missing = "base"
		case !hasB:
			row.Missing = "current"
		default:
			row.Delta = b - a
			row.Regression = higherIsWorse(k) && row.Delta > 0
		}
		result = append(result, row)
	}
	return result
}

func report(path string) (*model.Report, error) {
	data, err := readFile(path, 64<<20)
	if err != nil {
		return nil, err
	}
	r, err := ParseReport(data)
	if err != nil {
		return nil, fmt.Errorf("报告 %q 无效：%w", path, err)
	}
	return r, nil
}

// ParseReport 对 CLI 输入与工作台上传的黄金基线执行相同的校验。
func ParseReport(data []byte) (*model.Report, error) {
	if len(data) > 64<<20 {
		return nil, fmt.Errorf("报告超过 64 MiB")
	}
	// 保持 null 与 0 的区别；读取报告时同时验证完整结构。
	var raw struct {
		model.Report
		Metrics map[string]*float64 `json:"metrics"`
		Counts  map[string]*int     `json:"counts"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	r := &raw.Report
	if r.Schema != "1.0" || raw.Counts == nil {
		return nil, fmt.Errorf("需要带规则计数的 v1.0 报告")
	}
	r.Metrics = make(map[string]float64, len(raw.Metrics))
	for k, v := range raw.Metrics {
		if !validMetric(k, v) {
			return nil, fmt.Errorf("指标无效：%q", k)
		}
		r.Metrics[k] = *v
	}
	if n := r.Metrics["packets"]; n <= 0 || math.Trunc(n) != n {
		return nil, fmt.Errorf("报文数无效或没有样本")
	}
	r.Counts = make(map[string]int, len(raw.Counts))
	for k, v := range raw.Counts {
		if !key.MatchString(k) || v == nil || *v < 0 {
			return nil, fmt.Errorf("规则计数无效：%q", k)
		}
		r.Counts[k] = *v
	}
	return r, nil
}

type assertion struct {
	name       string
	got, limit float64
}

// counts 是稀疏索引。只有已知规则的缺项才能推断为零，避免拼错 ID 导致门禁永远通过。
var knownRules = map[string][]string{
	"expert":   strings.Fields("error warn note"),
	"baseline": strings.Fields("burst unknown malformed truncated http icmp icmpv6"),
	"dns":      strings.Fields("timeout nxdomain servfail refused truncated storm tcp_fallback cname_long ip_change unanswered slow"),
	"tcp":      strings.Fields("idle fast_retransmission retransmission rst out_of_order duplicate_ack zero_window window_scale ecn rtt jitter syn_failed handshake syn_incomplete throughput_drop"),
	"mesh":     strings.Fields("topology steering_backhaul channel_rejected channel cac_failed cac topology_gap topology_notification_gap retransmission mid_reuse cmdu_timeout wsc_failed wsc_timeout steering_completed steering steering_timeout steering_failed steering_report link_drop low_rate vendor_tlv unknown_tlv"),
	"wifi":     strings.Fields("btm disassoc deauth handshake_failed storm handshake_timeout auth_failed assoc_failed roam high_retry fcs low_rssi low_rate channel_busy beacon_gap"),
}

// count. 对应全量事件计数，不根据报告展示的有限样本重算。
func evaluate(r *model.Report, rules model.Rules, base *model.Report) ([]assertion, error) {
	if len(rules.Limits) == 0 {
		return nil, fmt.Errorf("check 需要至少一个 limits 上限")
	}
	active := model.Rules{Disabled: r.Disabled}
	var rows []assertion
	for _, k := range slices.Sorted(maps.Keys(rules.Limits)) {
		v, ok := r.Metrics[k]
		if id, count := strings.CutPrefix(k, "count."); count {
			family, rule, _ := strings.Cut(id, ".")
			n, recorded := r.Counts[id]
			v, ok = float64(n), active.Enabled(id) && (recorded || slices.Contains(knownRules[family], rule))
		}
		if !ok {
			return nil, fmt.Errorf("报告缺少指标或规则已禁用：%s", k)
		}
		rows = append(rows, assertion{k, v, rules.Limits[k]})
	}
	if base != nil {
		for _, d := range Diff(base, r) {
			if !higherIsWorse(d.Metric) || d.Missing == "base" {
				continue
			}
			if d.Missing == "current" {
				return nil, fmt.Errorf("当前报告缺失基线质量指标：%s", d.Metric)
			}
			rows = append(rows, assertion{"baseline." + d.Metric, d.Current, d.Base})
		}
	}
	return rows, nil
}
