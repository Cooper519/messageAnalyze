package fixture

import (
	"fmt"
	"strconv"
)

const (
	sta        = "02:00:00:01:20:42"
	ap         = "02:00:00:00:24:01"
	controller = "02:00:00:00:10:01"
	client     = "192.0.2.42"
	resolver   = "192.0.2.53"
	server     = "198.51.100.8"
)

// 两个采集点共享部分 DNS 包；AP 本地时钟快 120 毫秒。
// 第 42 秒同一终端遇到 Steering、弱信号、Deauth 和 TCP 重传。
func scenario(radio bool, send func(int, fields, int) error) error {
	skew := 0
	if radio {
		skew = 120
	}
	for sec := 0; sec < 96; sec++ {
		var err error
		after := 0
		emit := func(ms int, f fields, size int) {
			if err == nil {
				err = send(sec*1000+ms+skew, f, size)
				after = ms + 1
			}
		}
		if sec%4 == 0 && (!radio || sec%16 == 0) {
			id := fmt.Sprintf("0x%04x", 4096+sec)
			name := []string{"edge.example", "assets.example", "sync.example"}[sec/4%3]
			emit(0, fields{"frame.protocols": "eth:ethertype:ip:udp:dns", "eth.src": sta, "eth.dst": ap,
				"ip.src": client, "ip.dst": resolver, "udp.srcport": "55001", "udp.dstport": "53",
				"dns.id": id, "dns.flags.response": "0", "dns.qry.type": "1", "dns.qry.name": name}, 0)
			delay, rc := 18+sec%5*7, "0"
			switch sec {
			case 24, 72:
				delay = 640
			case 36:
				rc = "3"
			case 68:
				rc = "2"
			}
			if sec != 44 {
				ans := fields{"frame.protocols": "eth:ethertype:ip:udp:dns", "eth.src": ap, "eth.dst": sta,
					"ip.src": resolver, "ip.dst": client, "udp.srcport": "53", "udp.dstport": "55001",
					"dns.id": id, "dns.flags.response": "1", "dns.flags.rcode": rc, "dns.qry.type": "1",
					"dns.qry.name": name, "dns.time": fmt.Sprintf("0.%03d", delay)}
				if rc == "0" {
					ans["dns.a"] = server
					ans["dns.count.answers"] = "1"
					ans["dns.resp.type"] = "1"
				}
				emit(delay, ans, 0)
			}
		}
		if radio {
			if sec == 42 {
				emit(100, fields{"frame.protocols": "eth:ethertype:ieee1905", "eth.src": controller, "eth.dst": ap,
					"ieee1905.message_type": "0x8014", "ieee1905.message_id": "0x00ac", "ieee1905.steering_req.target_mac": sta}, 0)
				emit(250, fields{"frame.protocols": "radiotap:wlan_radio:wlan", "wlan.sa": ap, "wlan.da": sta,
					"wlan.bssid": ap, "wlan.fc.type_subtype": "0x000c", "wlan.fixed.reason_code": "15",
					"radiotap.dbm_antsignal": "-84", "wlan.fc.retry": "1", "wlan_radio.data_rate": "6",
					"_ws.expert.severity": "0x00600000", "_ws.expert.message": "Deauthentication: 4-way handshake timeout"}, 0)
				emit(380, fields{"frame.protocols": "eth:ethertype:ieee1905", "eth.src": ap, "eth.dst": controller,
					"ieee1905.message_type": "0x0001", "ieee1905.message_id": "0x00ad"}, 0)
			}
			start := after
			for i := 0; i < 4; i++ {
				f := fields{"frame.protocols": "radiotap:wlan_radio:wlan", "wlan.sa": sta, "wlan.da": ap,
					"wlan.bssid": ap, "wlan.ssid": "Lab-5G", "wlan.fc.type_subtype": "0x0028", "wlan.fc.retry": "0",
					"radiotap.dbm_antsignal": strconv.Itoa(-47 - (sec+i)%20), "wlan_radio.data_rate": "144",
					"wlan_radio.11n.mcs_index": "7"}
				if sec == 41 || sec == 42 {
					f["wlan.fc.retry"] = "1"
					f["radiotap.dbm_antsignal"] = "-82"
					f["wlan_radio.data_rate"] = "6"
				}
				emit(start+i*(995-start)/4, f, 420)
			}
		} else {
			if sec == 0 {
				emit(80, fields{"frame.protocols": "eth:ethertype:ip:tcp", "eth.src": sta, "eth.dst": ap,
					"ip.src": client, "ip.dst": server, "tcp.srcport": "52401", "tcp.dstport": "443",
					"tcp.stream": "0", "tcp.flags.syn": "1", "tcp.flags.ack": "0", "tcp.seq_raw": "53631"}, 0)
				emit(92, fields{"frame.protocols": "eth:ethertype:ip:tcp", "eth.src": ap, "eth.dst": sta,
					"ip.src": server, "ip.dst": client, "tcp.srcport": "443", "tcp.dstport": "52401",
					"tcp.stream": "0", "tcp.flags.syn": "1", "tcp.flags.ack": "1", "tcp.ack_raw": "53632", "tcp.seq_raw": "9600"}, 0)
				emit(95, fields{"frame.protocols": "eth:ethertype:ip:tcp", "eth.src": sta, "eth.dst": ap,
					"ip.src": client, "ip.dst": server, "tcp.srcport": "52401", "tcp.dstport": "443",
					"tcp.stream": "0", "tcp.flags.ack": "1", "tcp.ack_raw": "9601", "tcp.seq_raw": "53632"}, 0)
			}
			if sec == 42 {
				emit(280, fields{"frame.protocols": "eth:ethertype:ip:tcp", "eth.src": sta, "eth.dst": ap,
					"ip.src": client, "ip.dst": server, "tcp.srcport": "52401", "tcp.dstport": "443",
					"tcp.stream": "0", "tcp.flags.ack": "1", "tcp.analysis.ack_rtt": "0.950", "tcp.analysis.retransmission": "1",
					"_ws.expert.severity": "0x00800000", "_ws.expert.message": "TCP retransmission"}, 0)
			}
			if sec == 52 {
				emit(380, fields{"frame.protocols": "eth:ethertype:ip:tcp", "eth.src": ap, "eth.dst": sta,
					"ip.src": "203.0.113.11", "ip.dst": client, "tcp.srcport": "80", "tcp.dstport": "54209",
					"tcp.stream": "3", "tcp.flags.reset": "1"}, 0)
			}
			// 大段传输、重传峰值和短暂停顿，使吞吐曲线和门禁可重复。
			count := 12 + (sec * 11 % 21)
			switch {
			case sec >= 16 && sec <= 22 || sec >= 72 && sec <= 78:
				count *= 3
			case sec >= 42 && sec <= 46:
				count = 2
			}
			start := after
			for i := 0; i < count; i++ {
				ms := start + i*(995-start)/count
				if i%5 == 4 {
					emit(ms, fields{"frame.protocols": "eth:ethertype:ip:udp:quic", "eth.src": ap, "eth.dst": sta,
						"ip.src": "203.0.113." + strconv.Itoa(20+sec%3), "ip.dst": client, "udp.srcport": "443", "udp.dstport": "54010"}, 1280)
					continue
				}
				f := fields{"frame.protocols": "eth:ethertype:ip:tcp:tls", "eth.src": sta, "eth.dst": ap,
					"ip.src": client, "ip.dst": server, "tcp.srcport": "52401", "tcp.dstport": "443",
					"tcp.stream": "0", "tcp.flags.ack": "1", "tcp.len": "940", "tcp.analysis.ack_rtt": "0.018"}
				if sec == 0 && i == 0 {
					f["tls.handshake.extensions_server_name"] = "edge.example"
				}
				if sec == 41 && i%3 == 0 {
					f["tcp.analysis.fast_retransmission"] = "1"
				}
				if sec == 42 {
					f["tcp.analysis.retransmission"] = "1"
				}
				if sec == 61 && i == 0 {
					f["tcp.analysis.zero_window"] = "1"
				}
				if sec == 66 && i == 0 {
					f["tcp.analysis.duplicate_ack"] = "1"
				}
				emit(ms, f, 1006)
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}
