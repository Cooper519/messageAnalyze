package assistant

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"packetlab/internal/baseline"
	"packetlab/internal/capture"
	"packetlab/internal/transport"
	"packetlab/internal/wireless"
)

// 未标明来源的任意文本（包括 Expert Info、协议树自定义字段）作为一整个值遮蔽，
// 仅允许已知数字字段及枚举以明文进入模型。映射仅在本地会话内保存。
type mapper struct {
	byValue, byToken map[string]string
	counters         map[string]int
	bytes            int
}

var (
	placeholder = regexp.MustCompile(`⟦DOMAIN_[1-9][0-9]*⟧|\b(?:IP|STA|DOMAIN|SSID|PAYLOAD|FILE|ROLE)_[1-9][0-9]*\b`)
	address     = regexp.MustCompile(`(?i)(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2}|(?:[a-f0-9]{4}\.){2}[a-f0-9]{4}|(?:[a-f0-9]*:){2,}[a-f0-9:.]*(?:%[a-z0-9._-]+)?|(?:[0-9]{1,3}\.){3}[0-9]{1,3}`)
	domain      = regexp.MustCompile(`(?i)(?:[\p{L}0-9_-]+\.)+[a-z\p{L}_][a-z\p{L}0-9_-]*\.?`)
	asciiName   = regexp.MustCompile(`[a-zA-Z0-9_.-]+`)
	payload     = regexp.MustCompile(`(?i)(?:\bpayload\b|载荷|明文|负载)[ \t]*(?:(?:==|!=|[:=：\n\r])[ \t]*([\s\S]+)|["'\[{]|[0-9a-f]{16}|(?:[0-9a-f]{2}[ :]){4})`)
	labeled     = regexp.MustCompile(`(?i)((?:wlan\.ssid\b\s*(?:==|!=|eq\b|ne\b|=|:|：)|(?:(?:^|[^.\w])(?:ssid|sni|domain|server_name)\b|域名|网络名称)\s*(?:==|!=|:|=|：|为|是)?)\s*)("[^"\n]*"|'[^'\n]*'|[^,，;；。\n]+)`)
	protocol    = regexp.MustCompile(`^(?:eth|ethertype|ip|ipv6|udp|tcp|arp|dns|mdns|http|http2|tls|quic|icmp|icmpv6|wlan|wlan_radio|radiotap|ieee1905|eapol|eap|data|llc|sll|vlan)$`)
	identifier  = regexp.MustCompile(`^(?:(?:dns|tcp|wifi|mesh|expert|baseline|frame|traffic|capture|cross|events|packet|protocol|length|interval|gap|throughput|burst|packets|bytes|duration|error|warn|note)[._])?[a-z0-9_]{1,64}$`)
)

// 只放行完整的规则名和字段名。按协议前缀放行会把 tcp.example.com 等主机名发给模型。
var questionTerms = slices.Concat(capture.Fields, baseline.Fields, transport.Fields, wireless.Fields, columns, strings.Fields(`
	frame.time frame.time_relative frame.time_delta eth.addr ip.addr ip.proto ip.ttl ipv6.addr ipv6.nxt
	tcp.port tcp.flags tcp.seq tcp.ack tcp.payload udp.port udp.length udp.payload
	http.host http.request.method http.request.uri tls.record.content_type tls.handshake.type
	quic.version quic.dcid quic.scid quic.packet_number quic.long.packet_type wlan.addr wlan.fc.type wlan.fc.subtype
	_ws.col.info _ws.col.protocol _ws.expert expert.warn expert.error expert.note
	baseline.burst baseline.http baseline.icmp baseline.icmpv6 baseline.malformed baseline.truncated baseline.unknown
	dns.cname_long dns.ip_change dns.nxdomain dns.refused dns.servfail dns.slow dns.storm dns.tcp_fallback dns.timeout dns.truncated dns.unanswered
	tcp.duplicate_ack tcp.ecn tcp.fast_retransmission tcp.handshake tcp.idle tcp.jitter tcp.out_of_order tcp.retransmission tcp.rst tcp.rtt
	tcp.syn_failed tcp.syn_incomplete tcp.throughput_drop tcp.window_scale tcp.zero_window
	wifi.assoc_failed wifi.auth_failed wifi.beacon_gap wifi.btm wifi.channel_busy wifi.deauth wifi.disassoc wifi.fcs wifi.handshake_failed
	wifi.handshake_timeout wifi.high_retry wifi.low_rate wifi.low_rssi wifi.roam wifi.storm
	mesh.cac mesh.cac_failed mesh.channel mesh.channel_rejected mesh.cmdu_timeout mesh.link_drop mesh.low_rate mesh.mid_reuse
	mesh.retransmission mesh.steering mesh.steering_backhaul mesh.steering_completed mesh.steering_failed mesh.steering_report
	mesh.steering_timeout mesh.topology mesh.topology_gap mesh.topology_notification_gap mesh.unknown_tlv mesh.vendor_tlv mesh.wsc_failed mesh.wsc_timeout
`))

func (m *mapper) alias(kind, raw string) string {
	if m == nil || raw == "" {
		return raw
	}
	if m.byValue == nil {
		m.byValue = make(map[string]string)
		m.byToken = make(map[string]string)
		m.counters = make(map[string]int)
	}
	key := kind + "\x00" + raw
	if a := m.byValue[key]; a != "" {
		return a
	}
	// 对长时间使用的会话，超过预算后仍不返回原文。
	if len(m.byValue) >= 65536 || m.bytes+len(raw) > 8<<20 {
		return "[REDACTED]"
	}
	m.bytes += len(raw)
	m.counters[kind]++
	a := fmt.Sprintf("%s_%d", kind, m.counters[kind])
	m.byValue[key] = a
	m.byToken[a] = strings.Clone(raw)
	return a
}

func (m *mapper) restore(text string) string {
	if m == nil {
		return text
	}
	var out strings.Builder
	start := 0
	for _, pos := range placeholder.FindAllStringIndex(text, -1) {
		out.WriteString(text[start:pos[0]])
		t := text[pos[0]:pos[1]]
		if raw, ok := m.byToken[strings.Trim(t, "⟦⟧")]; ok {
			t = raw
		}
		out.WriteString(t)
		if out.Len() > maxBytes {
			return limit(out.String(), true)
		}
		start = pos[1]
	}
	out.WriteString(text[start:])
	return out.String()
}

func (m *mapper) endpoint(v string) string {
	if _, err := netip.ParseAddr(v); err == nil {
		return m.alias("IP", v)
	}
	return m.alias("STA", v)
}

// 用户问题保留自然语言；显式标记的值、地址、域名替换为与对应报文列相同的别名。
func (m *mapper) question(text string) string {
	if m == nil {
		return text
	}
	// 仅处理显式赋值和明显粘贴的载荷，多行内容整体隐藏，保留“负载是否过高”等问题。
	if pos := payload.FindStringSubmatchIndex(text); pos != nil {
		start := max(pos[0], pos[2]) // 赋值保留左侧字段和运算符，直接粘贴的内容整体替换。
		text = text[:start] + m.alias("PAYLOAD", text[start:])
	}
	text = labeled.ReplaceAllStringFunc(text, func(v string) string {
		parts := labeled.FindStringSubmatch(v)
		prefix, value := parts[1], parts[2]
		kind := "DOMAIN"
		if strings.Contains(strings.ToLower(prefix), "ssid") || strings.HasPrefix(prefix, "网络名称") {
			kind = "SSID"
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[len(value)-1] {
			return prefix + value[:1] + m.alias(kind, value[1:len(value)-1]) + value[:1]
		}
		return prefix + m.alias(kind, value)
	})
	text = address.ReplaceAllStringFunc(text, m.endpoint)
	return domain.ReplaceAllStringFunc(text, func(v string) string {
		// “wifi.deauth和example.com”会被识别为一整段，先分离完整术语再遮蔽域名。
		var out strings.Builder
		start := 0
		for _, pos := range asciiName.FindAllStringIndex(v, -1) {
			name := v[pos[0]:pos[1]]
			if pos[1] == len(v) {
				name = strings.TrimSuffix(name, ".")
			}
			if slices.Contains(questionTerms, name) {
				out.WriteString(m.maskDomainPart(v[start:pos[0]]))
				out.WriteString(v[pos[0]:pos[1]])
				start = pos[1]
			}
		}
		out.WriteString(m.maskDomainPart(v[start:]))
		return out.String()
	})
}

func (m *mapper) maskDomainPart(v string) string {
	if !strings.Contains(v, ".") {
		return v
	}
	// 仅剥离完整 ASCII 域名两侧的中文；点号紧邻中文时按国际化域名整体保护。
	name := strings.TrimFunc(v, func(r rune) bool { return r > 127 })
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || asciiName.FindString(name) != name {
		// 整段替换可能与相邻字段名粘连，用括号保留可还原的边界。
		return "⟦" + m.alias("DOMAIN", m.restore(v)) + "⟧"
	}
	return strings.Replace(v, name, m.alias("DOMAIN", m.restore(name)), 1)
}

func (m *mapper) cell(field, v string) string {
	if m == nil || v == "" {
		return v
	}
	switch field {
	case "ip.src", "ip.dst", "ipv6.src", "ipv6.dst":
		return m.alias("IP", v)
	case "wlan.bssid", "eth.src", "eth.dst":
		return m.alias("STA", v)
	case "wlan.ssid":
		return m.alias("SSID", v)
	case "dns.qry.name", "tls.handshake.extensions_server_name":
		return m.alias("DOMAIN", v)
	case "frame.protocols":
		stack := strings.Split(v, ":")
		for i, p := range stack {
			if !protocol.MatchString(p) {
				stack[i] = m.alias("PAYLOAD", p)
			}
		}
		return strings.Join(stack, ":")
	case "frame.number", "frame.len", "frame.time_epoch", "tcp.stream", "dns.id", "ieee1905.message_id":
		if number.MatchString(v) {
			return v
		}
	}
	return m.alias("PAYLOAD", v)
}

// -V 的每一行都可能带未转义的厂商私有数据。只放行固定标签，禁止按黑名单放行整行。
func (m *mapper) tree(raw string) string {
	var out strings.Builder
	for line := range strings.Lines(raw) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		label, value, ok := strings.Cut(line, ": ")
		if !ok {
			label = ""
		}
		var masked string
		switch label {
		case "Source Address", "Destination Address", "Receiver address", "Transmitter address", "BSS Id":
			masked = m.endpoint(value)
		case "SSID", "SSID parameter set", "SSID Parameter Set":
			masked = m.alias("SSID", value)
		case "Server Name", "Name", "Host":
			masked = m.alias("DOMAIN", value)
		case "Frame Number", "Source Port", "Destination Port", "Sequence Number", "Acknowledgment Number", "Transaction ID", "Status Code", "Reason code", "Length", "Time to live", "Stream index", "Flags":
			if number.MatchString(value) {
				masked = value
			} else {
				masked = m.alias("PAYLOAD", value)
			}
		default:
			if slices.Contains(columns, label) {
				masked = m.cell(label, value)
			} else if strings.HasPrefix(label, "Frame ") && number.MatchString(strings.TrimPrefix(label, "Frame ")) {
				masked = m.alias("PAYLOAD", value)
			} else {
				label = ""
				masked = m.alias("PAYLOAD", line)
			}
		}
		if label != "" {
			out.WriteString(label + ": ")
		}
		out.WriteString(masked + "\n")
		if out.Len() > maxBytes {
			break
		}
	}
	return out.String()
}

func (m *mapper) code(v string) string {
	if m == nil || identifier.MatchString(v) {
		return v
	}
	return m.alias("PAYLOAD", v)
}

func (m *mapper) enum(v string, known ...string) string {
	if m == nil || slices.Contains(known, v) {
		return v
	}
	return m.alias("PAYLOAD", v)
}
