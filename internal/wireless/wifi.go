package wireless

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"packetlab/internal/model"
)

type station struct {
	ap, target string
	start      float64
	first      int
	ft         bool
}

type radio struct {
	lastBeacon              float64
	beaconFrame             int
	interval                float64
	burstStart              float64
	burst                   int
	retrySamples, retry     int
	rssi, rate, utilization float64
}

// 对连续低信号、低速率和信道繁忙区间，每个 BSSID 每秒只留一条定位；统计仍逐包累积。
func sample(last *float64, now float64) bool {
	if *last > now {
		return false
	}
	*last = now + 1
	return true
}

func (a *Analyzer) wifi(f model.Frame) {
	m := a.metrics
	m["wifi.frames"]++
	ap := f.Get("wlan.bssid")
	src, dst := f.Get("wlan.sa", "eth.src"), f.Get("wlan.da", "eth.dst")
	if src == "" {
		src = f.Src
	}
	if dst == "" {
		dst = f.Dst
	}
	r := a.radios.slot(ap)
	sub := integer(f.Get("wlan.fc.type_subtype"))
	a.quality(f, r, sub)
	switch sub {
	case 8:
		a.beacon(f, r)
	case 10, 12:
		reason := integer(f.Get("wlan.fixed.reason_code"))
		detail := "wlan.fixed.reason_code=" + f.Get("wlan.fixed.reason_code")
		if reason < 0 {
			detail = "wlan.fixed.reason_code: —"
		}
		if sub == 10 {
			m["wifi.disassociations"]++
			a.publish(evidence(f), "wifi.disassoc", "warn", "high", "解除关联", "Disassociation", detail)
		} else {
			m["wifi.deauths"]++
			a.publish(evidence(f), "wifi.deauth", "warn", "high", "解除认证", "Deauthentication", detail)
		}
		if reason == 15 {
			a.publish(evidence(f), "wifi.handshake_failed", "error", "high", "四次握手失败", "4-way handshake failed", detail)
			a.complete(pair(src, dst), f.Time)
		}
		if r.burst == 0 || f.Time < r.burstStart || (f.Time-r.burstStart)*1000 > a.rules.Threshold("wifi.storm_window_ms", 1000) {
			r.burstStart = f.Time
			r.burst = 0
		}
		r.burst++
		if float64(r.burst) == max(1, math.Ceil(a.rules.Threshold("wifi.storm_count", 5))) {
			a.publish(evidence(f), "wifi.storm", "error", "high", "解除认证或关联集中出现", "Deauthentication/disassociation burst", fmt.Sprintf("Deauth + Disassoc: %d / %.0f ms", r.burst, (f.Time-r.burstStart)*1000))
		}
	case 0, 1, 2, 3, 11:
		a.association(f, sub, src, dst, ap)
	case 13:
		a.btm(f, src, dst)
	}
	if n := integer(f.Get("wlan_rsna_eapol.keydes.msgnr")); n >= 1 && n <= 4 && src != "" && dst != "" {
		key := pair(src, dst)
		if n == 1 {
			// 同一对设备重连时从最新 M1 重新计时；已到期的旧请求仍正常结算。
			a.complete(key, f.Time)
			a.start(key, evidence(f), "wifi.handshake_timeout", "四次握手未见 M4", "No M4 after 4-way handshake M1", "wlan_rsna_eapol.keydes.msgnr=1", a.rules.Threshold("wifi.handshake_ms", 3000))
		} else if n == 4 {
			if w := a.complete(key, f.Time); w != nil {
				m["wifi.handshakes"]++
				a.peak("wifi.handshake_max_ms", (f.Time-w.e.Time)*1000)
			}
		}
	}
}

func pair(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return "eapol/" + a + "/" + b
}

// 以 STA 和目标 AP 配对，保留最早的认证或（重）关联请求；没有起点时不推算耗时。
func (a *Analyzer) association(f model.Frame, sub int, src, dst, ap string) {
	code := integer(f.Get("wlan.fixed.status_code"))
	request := sub == 0 || sub == 2 || sub == 11 && integer(f.Get("wlan.fixed.auth_seq")) == 1
	sta := dst
	if request {
		sta = src
	}
	if ap == "" {
		ap = src
		if request {
			ap = dst
		}
	}
	info := "wlan.fixed.status_code=" + f.Get("wlan.fixed.status_code")
	if sub == 11 && code > 0 {
		// SAE 的令牌请求和 H2E 等中间状态不足以断言认证失败。
		if integer(f.Get("wlan.fixed.auth.alg")) == 3 && (code == 76 || code == 126 || code == 127) {
			return
		}
		a.metrics["wifi.auth_failures"]++
		a.publish(evidence(f), "wifi.auth_failed", "error", "high", "认证被拒绝", "Authentication rejected", info)
		return
	}
	if (sub == 1 || sub == 3) && code > 0 {
		a.metrics["wifi.assoc_failures"]++
		a.publish(evidence(f), "wifi.assoc_failed", "error", "high", "关联被拒绝", "Association rejected", info)
	}
	if sta == "" || ap == "" {
		return
	}
	s := a.stations.slot(sta)
	if request {
		if s.first == 0 || s.target != ap || f.Time < s.start || f.Time-s.start > 10 {
			s.start, s.first, s.target, s.ft = f.Time, f.Number, strings.Clone(ap), false
		}
		if old := f.Get("wlan.fixed.current_ap"); old != "" {
			s.ap = strings.Clone(old)
		}
		s.ft = s.ft || integer(f.Get("wlan.fixed.auth.alg")) == 2 || f.Get("wlan.ft.mic_control") != ""
		return
	}
	if sub == 11 || code < 0 {
		return
	}
	if code == 0 {
		if s.first != 0 && s.target == ap && s.ap != "" && s.ap != ap && f.Time >= s.start && f.Time-s.start <= 10 {
			elapsed := (f.Time - s.start) * 1000
			kind := "non-FT"
			limit := a.rules.Threshold("wifi.roam_ms", 150)
			if s.ft || f.Get("wlan.ft.mic_control") != "" {
				kind = "FT"
				limit = a.rules.Threshold("wifi.ft_ms", 50)
				a.metrics["wifi.ft_roams"]++
				a.peak("wifi.ft_max_ms", elapsed)
			}
			a.metrics["wifi.roams"]++
			a.peak("wifi.roam_max_ms", elapsed)
			level := "note"
			if elapsed > limit {
				level = "warn"
			}
			e := evidence(f)
			e.Filter += fmt.Sprintf(" || frame.number == %d", s.first)
			a.publish(e, "wifi.roam", level, "high", "漫游关联完成", "Roaming association completed", fmt.Sprintf("%s: %s → %s · %.2f ms", kind, s.ap, ap, elapsed))
		}
		s.ap = strings.Clone(ap)
	}
	if s.target == ap {
		s.first = 0
	}
}

func (a *Analyzer) quality(f model.Frame, r *radio, sub int) {
	m := a.metrics
	if v := integer(f.Get("wlan.fc.retry")); v >= 0 {
		m["wifi.retry_samples"]++
		r.retrySamples++
		if v == 1 {
			r.retry++
			m["wifi.retries"]++
		}
		if float64(r.retrySamples) >= max(1, a.rules.Threshold("wifi.retry_samples", 20)) {
			if float64(r.retry)/float64(r.retrySamples) > a.rules.Threshold("wifi.retry_rate", 0.2) {
				a.publish(evidence(f), "wifi.high_retry", "warn", "high", "空口重试率偏高", "High retry rate", fmt.Sprintf("wlan.fc.retry: %d / %d", r.retry, r.retrySamples))
			}
			r.retry, r.retrySamples = 0, 0
		}
	}
	bad := ""
	if integer(f.Get("radiotap.flags.badfcs")) == 1 {
		bad = "radiotap.flags.badfcs=1"
	} else if integer(f.Get("wlan.fcs.status")) == 0 {
		bad = "wlan.fcs.status=0"
	}
	if bad != "" {
		m["wifi.fcs_errors"]++
		a.publish(evidence(f), "wifi.fcs", "warn", "high", "FCS 校验失败", "Bad FCS", bad)
	}
	if v, ok := decimal(f.Get("wlan_radio.signal_dbm", "radiotap.dbm_antsignal")); ok && v >= -128 && v <= 0 {
		switch {
		case v < -80:
			m["wifi.rssi_lt_minus80"]++
		case v < -65:
			m["wifi.rssi_minus80_to_minus65"]++
		default:
			m["wifi.rssi_ge_minus65"]++
		}
		if v < a.rules.Threshold("wifi.rssi_dbm", -75) {
			m["wifi.low_rssi_frames"]++
			if sample(&r.rssi, f.Time) {
				a.publish(evidence(f), "wifi.low_rssi", "warn", "high", "信号偏弱", "Weak signal", fmt.Sprintf("RSSI %.0f dBm", v))
			}
		}
	}
	if v, ok := decimal(f.Get("wlan_radio.data_rate")); ok && v > 0 {
		switch {
		case v < 12:
			m["wifi.rate_lt_12"]++
		case v < 54:
			m["wifi.rate_12_to_54"]++
		default:
			m["wifi.rate_ge_54"]++
		}
		// Beacon 等管理帧常按基础速率发送，不用于判断数据链路低速。
		if sub >= 32 && sub <= 47 && v < a.rules.Threshold("wifi.rate_mbps", 12) && sample(&r.rate, f.Time) {
			a.publish(evidence(f), "wifi.low_rate", "warn", "high", "数据帧速率偏低", "Low data frame PHY rate", fmt.Sprintf("wlan_radio.data_rate=%.1f Mb/s", v))
		}
	}
	if v := integer(f.Get("wlan_radio.11be.mcs", "radiotap.he.data_3.data_mcs", "wlan_radio.11ac.mcs", "wlan_radio.11n.mcs_index")); v >= 0 && v <= 76 {
		m["wifi.mcs_"+strconv.Itoa(v)]++
	}
	if v := integer(f.Get("wlan.qbss.cu")); v >= 0 && v <= 255 {
		m["wifi.channel_sum"] += float64(v)
		m["wifi.channel_samples"]++
		pct := float64(v) * 100 / 255
		if pct > a.rules.Threshold("wifi.channel_pct", 80) && sample(&r.utilization, f.Time) {
			a.publish(evidence(f), "wifi.channel_busy", "warn", "high", "信道利用率偏高", "High channel utilization", fmt.Sprintf("wlan.qbss.cu=%d (%.1f%%)", v, pct))
		}
	}
}

func (a *Analyzer) beacon(f model.Frame, r *radio) {
	if f.Get("wlan.bssid") == "" {
		return
	}
	if r.beaconFrame != 0 && r.interval > 0 {
		gap := (f.Time - r.lastBeacon) * 1000
		a.peak("wifi.beacon_gap_max_ms", gap)
		if gap > r.interval*a.rules.Threshold("wifi.beacon_factor", 1.5) {
			a.metrics["wifi.beacons_missing_est"] += max(0, math.Round(gap/r.interval)-1)
			e := evidence(f)
			e.Filter += fmt.Sprintf(" || frame.number == %d", r.beaconFrame)
			a.publish(e, "wifi.beacon_gap", "warn", "medium", "Beacon 间隔过长，可能漏采", "Beacon gap, possible capture loss", fmt.Sprintf("%.1f ms / %.1f ms", gap, r.interval))
		}
	}
	// Beacon Interval 单位为 TU，一个 TU 为 1024 微秒。
	if v := integer(f.Get("wlan.fixed.beacon")); v > 0 {
		r.interval = float64(v) * 1.024
	}
	r.lastBeacon, r.beaconFrame = f.Time, f.Number
}
