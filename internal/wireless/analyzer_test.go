package wireless

import (
	"math"
	"packetlab/internal/model"
	"strconv"
	"strings"
	"testing"
)

type fields map[string]string
type results map[string][]model.Event

// 合成 -T fields 行；第 4 帧起换分片，原文件帧号保持递增。
func run(t *testing.T, r model.Rules, rows ...fields) (results, map[string]float64) {
	t.Helper()
	events := results{}
	a := New(r, "en", func(e model.Event) {
		if e.File != 1 || e.Chunk != (e.Frame-1)/3+1 || e.Title == "" || e.IDs == "" || e.Protocol == "" || e.Confidence == "" || e.Severity == "" || !strings.Contains(e.Filter, "frame.number == "+strconv.Itoa(e.Frame)) {
			t.Fatalf("无效证据：%+v", e)
		}
		events[e.RuleID] = append(events[e.RuleID], e)
	})
	for i, row := range rows {
		tm, err := strconv.ParseFloat(row["t"], 64)
		if err != nil {
			t.Fatal(err)
		}
		a.Feed(model.Frame{File: 1, Chunk: i/3 + 1, Number: i + 1, Time: tm, Src: row["src"], Dst: row["dst"], F: row})
	}
	return events, a.Finish()
}

func (e results) check(t *testing.T, id string, n int) {
	t.Helper()
	if len(e[id]) != n {
		t.Fatalf("%s: 预期 %d 项，实际 %+v", id, n, e)
	}
}

func TestAssociationAndHandshake(t *testing.T) {
	events, m := run(t, model.Rules{Thresholds: map[string]float64{"wifi.storm_count": 2}},
		fields{"t": "0", "src": "a", "dst": "s", "wlan.fc.type_subtype": "0x0b", "wlan.fixed.status_code": "13"},
		fields{"t": "0.1", "src": "a", "dst": "s", "wlan.fc.type_subtype": "0x0b", "wlan.fixed.status_code": "126", "wlan.fixed.auth.alg": "3"},
		fields{"t": "0.2", "src": "a", "dst": "s", "wlan.fc.type_subtype": "1", "wlan.fixed.status_code": "17"},
		fields{"t": "0.3", "src": "a", "dst": "s", "wlan_rsna_eapol.keydes.msgnr": "1"},
		fields{"t": "0.4", "src": "s", "dst": "a", "wlan_rsna_eapol.keydes.msgnr": "4"},
		fields{"t": "0.5", "src": "b", "dst": "s", "wlan_rsna_eapol.keydes.msgnr": "1"},
		fields{"t": "0.6", "src": "a", "dst": "s", "wlan.fc.type_subtype": "0x000c", "wlan.fixed.reason_code": "15", "wlan.bssid": "a"},
		fields{"t": "0.7", "src": "a", "dst": "s", "wlan.fc.type_subtype": "0x0a", "wlan.fixed.reason_code": "4", "wlan.bssid": "a"},
		fields{"t": "4", "src": "c", "dst": "s", "wlan_rsna_eapol.keydes.msgnr": "1"})
	for _, id := range []string{"wifi.auth_failed", "wifi.assoc_failed", "wifi.disassoc", "wifi.deauth", "wifi.storm", "wifi.handshake_failed", "wifi.handshake_timeout"} {
		events.check(t, id, 1)
	}
	if m["wifi.handshakes"] != 1 || events["wifi.handshake_timeout"][0].Frame != 6 || !strings.Contains(events["wifi.deauth"][0].Detail, "15") {
		t.Fatal(events, m)
	}
}

func TestHandshakeRestartsAtLatestM1(t *testing.T) {
	m1 := func(at string) fields {
		return fields{"t": at, "src": "ap", "dst": "sta", "wlan_rsna_eapol.keydes.msgnr": "1"}
	}
	m4 := fields{"t": "3.25", "src": "sta", "dst": "ap", "wlan_rsna_eapol.keydes.msgnr": "4"}
	events, m := run(t, model.Rules{}, m1("0"), m1("2.75"), m4)
	events.check(t, "wifi.handshake_timeout", 0)
	if m["wifi.handshakes"] != 1 || m["wifi.handshake_max_ms"] != 500 {
		t.Fatalf("重连耗时应从第二个 M1 计算：%v", m)
	}

	events, _ = run(t, model.Rules{}, m1("0"), m1("2.75"), fields{"t": "6"})
	events.check(t, "wifi.handshake_timeout", 1)
	if events["wifi.handshake_timeout"][0].Frame != 2 {
		t.Fatal("超时证据应指向第二个 M1")
	}

	events, _ = run(t, model.Rules{}, m1("0"), m1("3.1"), m4)
	events.check(t, "wifi.handshake_timeout", 1)
	if events["wifi.handshake_timeout"][0].Frame != 1 {
		t.Fatal("已经发生的超时应保留原始 M1 证据")
	}
}

func TestRoam(t *testing.T) {
	events, m := run(t, model.Rules{},
		fields{"t": "1", "src": "a", "dst": "s", "wlan.fc.type_subtype": "1", "wlan.fixed.status_code": "0"},
		fields{"t": "2", "src": "s", "dst": "b", "wlan.fc.type_subtype": "2"},
		fields{"t": "2.2", "src": "b", "dst": "s", "wlan.fc.type_subtype": "3", "wlan.fixed.status_code": "0"},
		fields{"t": "3", "src": "s", "dst": "c", "wlan.fc.type_subtype": "11", "wlan.fixed.auth.alg": "2", "wlan.fixed.auth_seq": "1"},
		fields{"t": "3.01", "src": "s", "dst": "c", "wlan.fc.type_subtype": "2"},
		fields{"t": "3.02", "src": "c", "dst": "s", "wlan.fc.type_subtype": "3", "wlan.fixed.status_code": "0"})
	events.check(t, "wifi.roam", 2)
	if events["wifi.roam"][0].Severity != "warn" || events["wifi.roam"][1].Severity != "note" || math.Abs(m["wifi.ft_max_ms"]-20) > 1e-6 || math.Abs(m["wifi.roam_max_ms"]-200) > 1e-6 {
		t.Fatal(events, m)
	}
}

func TestRadio(t *testing.T) {
	events, m := run(t, model.Rules{Thresholds: map[string]float64{"wifi.retry_samples": 2}},
		fields{"t": "0", "wlan.fc.type_subtype": "8", "wlan.bssid": "a", "wlan.fixed.beacon": "100", "wlan.qbss.cu": "255", "wlan_radio.data_rate": "1"},
		fields{"t": "0.3", "wlan.fc.type_subtype": "8", "wlan.bssid": "a", "wlan.fcs.status": "2"},
		fields{"t": "0.4", "wlan.fc.type_subtype": "32", "wlan.bssid": "a", "radiotap.dbm_antsignal": "-83,-79", "wlan_radio.data_rate": "6.5", "wlan.fc.retry": "1", "wlan_radio.11ac.mcs": "2", "wlan.fcs.status": "0"},
		fields{"t": "0.5", "wlan.fc.type_subtype": "40", "wlan.bssid": "a", "wlan_radio.signal_dbm": "-76", "wlan.fc.retry": "0", "wlan.fcs.status": "1"})
	for _, id := range []string{"wifi.high_retry", "wifi.low_rate", "wifi.low_rssi", "wifi.fcs", "wifi.channel_busy", "wifi.beacon_gap"} {
		events.check(t, id, 1)
	}
	if m["wifi.retry_rate"] != 0.5 || m["wifi.low_rssi_frames"] != 2 || m["wifi.mcs_2"] != 1 || m["wifi.channel_utilization_pct"] != 100 || m["wifi.beacons_missing_est"] != 2 {
		t.Fatal(m)
	}
}

func TestMessages(t *testing.T) {
	events, m := run(t, model.Rules{Thresholds: map[string]float64{"mesh.notification_s": 60}},
		fields{"t": "0", "src": "a", "dst": "b", "ieee1905.message_type": "0", "ieee1905.message_id": "0x0001"},
		fields{"t": "1", "src": "a", "dst": "b", "ieee1905.message_type": "1", "ieee1905.message_id": "2"},
		fields{"t": "2", "src": "a", "dst": "b", "ieee1905.message_type": "2", "ieee1905.message_id": "3"},
		fields{"t": "2.1", "src": "a", "dst": "b", "ieee1905.message_type": "2", "ieee1905.message_id": "3", "ieee1905.fragment_id": "1"},
		fields{"t": "2.2", "src": "a", "dst": "b", "ieee1905.message_type": "2", "ieee1905.message_id": "3"},
		fields{"t": "2.3", "src": "b", "dst": "a", "ieee1905.message_type": "3", "ieee1905.message_id": "3"},
		fields{"t": "2.4", "src": "a", "dst": "b", "ieee1905.message_type": "5", "ieee1905.message_id": "3"},
		fields{"t": "66", "src": "a", "dst": "b", "ieee1905.message_type": "0"},
		fields{"t": "67", "src": "a", "dst": "b", "ieee1905.message_type": "2", "ieee1905.message_id": "5"})
	for _, id := range []string{"mesh.retransmission", "mesh.mid_reuse", "mesh.cmdu_timeout", "mesh.topology_gap", "mesh.topology"} {
		events.check(t, id, 1)
	}
	events.check(t, "mesh.topology_notification_gap", 2)
	if m["mesh.cmdus_completed"] != 1 || m["mesh.cmdu_timeouts"] != 1 || events["mesh.cmdu_timeout"][0].Frame != 7 {
		t.Fatal(events, m)
	}
}

func TestSteeringAndChannels(t *testing.T) {
	events, m := run(t, model.Rules{},
		fields{"t": "0", "src": "a", "dst": "b", "ieee1905.message_type": "0x8014", "ieee1905.steering_req.target_mac": "s,x"},
		fields{"t": "0.1", "src": "b", "dst": "s", "wlan.fc.type_subtype": "13", "wlan.fixed.request_mode.pref_cand": "0"},
		fields{"t": "0.2", "src": "b", "dst": "a", "ieee1905.message_type": "0x8015", "ieee1905.btm_report.mac_addr": "s", "ieee1905.btm_report.status": "1"},
		fields{"t": "1", "src": "a", "ieee1905.message_type": "0x8007", "ieee1905.channel_select.response_code": "0,3"},
		fields{"t": "1.1", "src": "a", "ieee1905.message_type": "0x8005", "ieee1905.cac_completion_report.cac_completion_status": "1"},
		fields{"t": "11"})
	for _, id := range []string{"mesh.steering", "wifi.btm", "mesh.steering_failed", "mesh.steering_timeout", "mesh.channel_rejected", "mesh.cac_failed"} {
		events.check(t, id, 1)
	}
	if m["mesh.steering_chains"] != 1 || !strings.Contains(events["mesh.steering_failed"][0].Filter, "frame.number == 2") {
		t.Fatal(events, m)
	}
}

func TestWSCAndMetrics(t *testing.T) {
	events, m := run(t, model.Rules{},
		fields{"t": "0", "src": "a", "dst": "b", "ieee1905.message_type": "9", "wps.message_type": "4"},
		fields{"t": "0.5", "src": "b", "dst": "a", "ieee1905.message_type": "9", "wps.message_type": "0x05"},
		fields{"t": "1", "src": "c", "dst": "b", "ieee1905.message_type": "9", "wps.message_type": "4"},
		fields{"t": "2", "src": "b", "dst": "d", "ieee1905.message_type": "9", "wps.message_type": "0x0e"},
		fields{"t": "3", "src": "a", "ieee1905.message_type": "6", "ieee1905.phyRate": "100,300", "ieee1905.tlv_type": "0x01,0x0b,0x00"},
		fields{"t": "6.1", "src": "a", "ieee1905.message_type": "6", "ieee1905.phyRate": "100,12", "ieee1905.tlv_data": "abc"})
	for _, id := range []string{"mesh.wsc_timeout", "mesh.wsc_failed", "mesh.link_drop", "mesh.low_rate", "mesh.vendor_tlv", "mesh.unknown_tlv"} {
		events.check(t, id, 1)
	}
	if m["mesh.wsc_completed"] != 1 || m["mesh.wsc_max_ms"] != 500 {
		t.Fatal(m)
	}
}

func TestRuleSettings(t *testing.T) {
	events, m := run(t, model.Rules{Disabled: []string{"wifi.fcs", "mesh.*"}, Thresholds: map[string]float64{"wifi.rssi_dbm": -90}},
		fields{"t": "0", "wlan.fcs.status": "0", "radiotap.dbm_antsignal": "-82"},
		fields{"t": "1", "src": "a", "ieee1905.message_type": "1"})
	if len(events) > 0 || m["wifi.fcs_errors"] != 1 {
		t.Fatal(events, m)
	}
	if _, ok := m["wifi.retry_rate"]; ok {
		t.Fatal("缺少 Retry 字段却生成比率")
	}
}

func TestBoundedState(t *testing.T) {
	a := New(model.Rules{}, "zh", func(e model.Event) { t.Fatal(e) })
	for i := 1; i <= capacity+7; i++ {
		a.Feed(model.Frame{Time: 1, Number: i, Src: "a", Dst: "b", F: fields{"ieee1905.message_type": "2", "ieee1905.message_id": strconv.Itoa(i)}})
	}
	if len(a.pending.entries) != capacity || len(a.recent.keys) != capacity || a.Finish()["wireless.pending_evictions"] != 7 {
		t.Fatal("待匹配请求未正确淘汰")
	}
}

func BenchmarkRadio(b *testing.B) {
	a := New(model.Rules{}, "zh", func(model.Event) {})
	f := model.Frame{F: fields{"wlan.fc.type_subtype": "32", "wlan.bssid": "a", "wlan.fc.retry": "0", "wlan_radio.data_rate": "54", "wlan_radio.signal_dbm": "-56"}}
	b.ReportAllocs()
	for b.Loop() {
		f.Number++
		a.Feed(f)
	}
}
