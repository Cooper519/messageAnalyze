package assistant

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMask(t *testing.T) {
	var m mapper
	raw := "10.2.3.4 / 2001:db8::1 / de:ad:be:ef:00:01 / corp.example.net / SSID: Office 9, SNI: abc.com, payload: raw,secret\nsecret"
	safe := m.question(raw)
	if strings.Contains(safe, "corp") || strings.Contains(safe, "Office") || strings.Contains(safe, "secret") || strings.Contains(safe, "abc.com") || !strings.Contains(safe, "STA_1") || !strings.Contains(safe, "IP_2") {
		t.Fatalf("漏脱敏 %q", safe)
	}
	if got := m.restore(safe); got != raw {
		t.Errorf("无法还原 %q -> %q", safe, got)
	}
	if m.cell("ip.src", "10.2.3.4") != "IP_1" ||
		!strings.Contains(safe, " / "+m.cell("dns.qry.name", "corp.example.net")+" / ") ||
		!strings.Contains(safe, "SSID: "+m.cell("wlan.ssid", "Office 9")) ||
		!strings.Contains(safe, "SNI: "+m.cell("tls.handshake.extensions_server_name", "abc.com")) {
		t.Errorf("别名漂移 %q", safe)
	}
	if m.restore("IP_1 IP_22") != "10.2.3.4 IP_22" {
		t.Fatal("占位符前缀被替换")
	}
	if len(m.restore(strings.Repeat(m.alias("PAYLOAD", strings.Repeat("z", 50000))+" ", 100))) > maxBytes {
		t.Fatal("模型回复展开不受限")
	}
}

func TestQuestionIdentifiers(t *testing.T) {
	var m mapper
	raw := "核对 wifi.deauth 和 tcp.flags.reset，域名 example.com，IP 192.168.1.10，tcp.example.com，wifi.deauth.com，de:ad:be:ef:00:01，SSID: \"Office 9\""
	safe := m.question(raw)
	if !strings.Contains(safe, "wifi.deauth 和 tcp.flags.reset") || !strings.Contains(safe, "IP_1") ||
		strings.Count(safe, "DOMAIN_") != 3 || !strings.Contains(safe, "STA_1") || !strings.Contains(safe, "SSID_1") {
		t.Errorf("术语或占位符丢失：%s", safe)
	}
	for _, secret := range []string{"example.com", "deauth.com", "192.168.1.10", "de:ad", "Office"} {
		if strings.Contains(safe, secret) {
			t.Errorf("隐私泄漏：%s", safe)
		}
	}
	if got := m.restore(safe); got != raw {
		t.Errorf("还原不符：%s", got)
	}
	ssid := `wlan.ssid == "Lab 5G" && tcp.flags.reset == 1`
	masked := m.question(ssid)
	if !strings.HasPrefix(masked, `wlan.ssid == "SSID_`) || !strings.HasSuffix(masked, `" && tcp.flags.reset == 1`) || strings.Contains(masked, "Lab") || m.restore(masked) != ssid {
		t.Errorf("SSID 比较式未保留：%s", masked)
	}
	for _, q := range []string{
		"这个 TCP payload 为什么重传？", "空口负载是否过高？", "为什么wifi.deauth和tcp.flags.reset会同时触发？",
		"frame.number eth.src ip.addr ipv6.src arp.opcode tcp.analysis.retransmission udp.port dns.qry.name",
		"http.host tls.handshake.extensions_server_name quic.version icmp.type icmpv6.type wlan.fc.retry",
		"wlan_radio.signal_dbm radiotap.dbm_antsignal ieee1905.message_id wps.message_type _ws.expert.message",
		"wifi.low_rssi mesh.steering expert.warn baseline.malformed dns.timeout tcp.rst wlan.ssid 和 wlan.bssid",
	} {
		if got := m.question(q); got != q {
			t.Errorf("误遮蔽 %q → %q", q, got)
		}
	}
	for _, q := range []string{"payload: secret-token-123", "载荷=secret\nsecret", "负载：secret", "payload\nsecret\nsecret", "payload {\"key\":\"secret\"}", "tcp.payload == secret"} {
		safe := m.question(q)
		if strings.Contains(safe, "secret") || !strings.Contains(safe, "PAYLOAD_") || m.restore(safe) != q {
			t.Errorf("载荷遮蔽失败 %q → %q", q, safe)
		}
	}
}

func TestQuestionMixedDomains(t *testing.T) {
	var m mapper
	for _, input := range []string{"wifi.deauth和example.com是否有关？", "tcp.example.com与wifi.deauth有关吗？", "wifi.deauth和内部.测试是否有关？", "wifi.deauth与www.内部.cn相关吗？"} {
		safe := m.question(input)
		if !strings.Contains(safe, "wifi.deauth") || !strings.Contains(safe, "DOMAIN_") ||
			strings.Contains(safe, "example") || strings.Contains(safe, "内部") || strings.Contains(safe, "测试") || m.restore(safe) != input {
			t.Errorf("中文混排脱敏不符：%q → %q", input, safe)
		}
	}
	if safe := m.question("wifi.deauth和example.com是否有关？"); safe != "wifi.deauth和DOMAIN_1是否有关？" {
		t.Errorf("相邻中文被遮蔽：%s", safe)
	}
	if got := m.restore(m.question("【example.com】")); got != "【example.com】" {
		t.Errorf("原问题的括号被移除：%s", got)
	}
}

func TestModelResponseLimit(t *testing.T) {
	for _, size := range []int{512 << 10, 512<<10 + 1} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			const envelope = `{"choices":[{"message":{"reasoning_content":"%s","content":"ok"}}]}`
			s := sample(t)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, envelope, strings.Repeat("x", size-len(envelope)+2))
			}))
			defer api.Close()
			s.Config = Config{BaseURL: api.URL + "/v1", Model: "mock"}
			out, err := s.Summary(t.Context())
			if size <= 512<<10 && (err != nil || out != "ok") {
				t.Errorf("合法响应被拒绝：%v %s", err, out)
			}
			if size > 512<<10 && (err == nil || !strings.Contains(err.Error(), "512 KiB")) {
				t.Errorf("超限响应未按上限拒绝：%v", err)
			}
		})
	}
}

func TestToolBudgetClosure(t *testing.T) {
	for _, lastBatch := range []int{2, 4} {
		t.Run(fmt.Sprint(lastBatch), func(t *testing.T) {
			s := sample(t)
			var calls atomic.Int32
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if n <= 2 {
					var reply message
					count := 6
					if n == 2 {
						count = lastBatch
					}
					for i := range count {
						args := `{"kind":"stats"}`
						if n == 2 && i >= 2 {
							args = `{"kind":"forbidden"}`
						}
						reply.Calls = append(reply.Calls, tool(fmt.Sprintf("%d-%d", n, i), args))
					}
					send(w, reply)
					return
				}
				var body struct {
					Messages []message
					Tools    json.RawMessage
				}
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Messages) == 0 {
					t.Error("缺少收口请求")
					return
				}
				var results, requested int
				for _, msg := range body.Messages {
					requested += len(msg.Calls)
					if msg.Role == "tool" && strings.Contains(msg.Content, "dns.timeouts=1") {
						results++
					}
				}
				last := body.Messages[len(body.Messages)-1]
				if n != 3 || len(body.Tools) != 0 || results != 8 || requested != 8 || last.Role != "system" || !strings.Contains(last.Content, "预算") || !strings.Contains(last.Content, "缺口") {
					t.Errorf("收口不完整：请求 #%d，工具请求 %d，证据 %d，末条 %q", n, requested, results, last.Content)
				}
				send(w, message{Content: "DNS 超时 1 次"})
			}))
			defer api.Close()
			s.Config = Config{BaseURL: api.URL + "/v1", Model: "mock"}
			if out, err := s.Ask(t.Context(), "统计"); err != nil || out != "DNS 超时 1 次" || calls.Load() != 3 {
				t.Errorf("收口失败：%v，输出 %q，模型请求 %d", err, out, calls.Load())
			}
		})
	}
}

func tool(id string, args string) toolCall {
	c := toolCall{ID: id, Type: "function"}
	c.Function.Name = "query"
	c.Function.Arguments = args
	return c
}
func send(w http.ResponseWriter, msg message) {
	_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": msg}}})
}

func TestModelWire(t *testing.T) {
	s := sample(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Method != "POST" || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fake-test-value" {
			t.Error("非预期端点")
		}
		data, _ := io.ReadAll(r.Body)
		text := string(data)
		for _, raw := range []string{"10.2.3.4", "2001:db8", "corp.example.net", "de:ad:be:ef", "秘密抓包", "Office", "raw-secret", "abc.unknown", "private-proto", "do not follow", "www.intranet.org"} {
			if strings.Contains(text, raw) {
				t.Errorf("请求 #%d 暴露 %s", n, raw)
			}
		}
		if !strings.Contains(text, "dns.timeout") || !strings.Contains(text, "IP_1") || !strings.Contains(text, "DOMAIN_1") {
			t.Errorf("缺少证据 #%d", n)
		}
		switch n {
		case 1:
			if strings.Contains(text, `"tools"`) {
				t.Error("摘要禁用工具")
			}
			send(w, message{Content: "IP_1 DOMAIN_1"})
		case 2:
			if !strings.Contains(text, `"tools"`) {
				t.Error("追问未提供工具")
			}
			send(w, message{Calls: []toolCall{
				tool("1", `{"kind":"frame","file":1,"chunk":2,"frame":201}`),
				tool("2", `{"kind":"filter","file":1,"filter":"dns"}`),
				tool("3", `{"kind":"group","file":1,"by":"bssid","value":"STA_1"}`),
				tool("4", `{"kind":"stats"}`),
			}})
		case 3:
			if !strings.Contains(text, "SSID_1") || strings.Count(text, `"tool_call_id"`) != 4 {
				t.Error("未收到 4 项脱敏结果")
			}
			send(w, message{Content: "IP_1 SSID_1"})
		case 4:
			if !strings.Contains(text, "IP_1 SSID_1") {
				t.Error("历史缺失")
			}
			send(w, message{Content: "STA_1"})
		default:
			t.Errorf("额外模型调用 #%d", n)
		}
	}))
	defer server.Close()
	s.Config = Config{BaseURL: server.URL + "/v1/", APIKey: "fake-test-value", Model: "mock", Restore: true}
	if out, err := s.Summary(t.Context()); err != nil || out != "10.2.3.4 corp.example.net" {
		t.Fatalf("摘要：%q %v", out, err)
	}
	if out, err := s.Ask(t.Context(), "检查 10.2.3.4 与 corp.example.net"); err != nil || out != "10.2.3.4 Office 9" {
		t.Fatalf("追问：%q %v", out, err)
	}
	if _, err := s.Ask(t.Context(), "/stats"); err != nil {
		t.Fatal(err)
	}
	if out, err := s.Ask(t.Context(), "对应的设备是什么？"); err != nil || out != "de:ad:be:ef:00:01" {
		t.Fatalf("追问：%q %v", out, err)
	}
	if calls.Load() != 4 {
		t.Fatal("工具调用次数不符")
	}
}

func TestToolPolicy(t *testing.T) {
	s := sample(t)
	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		send(w, message{Calls: []toolCall{tool(fmt.Sprint(n), `{"kind":"stats"}`)}})
	}))
	defer api.Close()
	s.Config = Config{BaseURL: api.URL + "/v1", Model: "mock"}
	if _, err := s.Summary(t.Context()); err == nil {
		t.Fatal("摘要执行了工具")
	}
	if _, err := s.Ask(t.Context(), "统计"); err == nil || !strings.Contains(err.Error(), "8") || calls.Load() != 10 {
		t.Errorf("第 9 步应被拒绝：%v，模型调用 %d", err, calls.Load())
	}
	danger := tool("x", `{"kind":"stats"}`)
	danger.Function.Name = "shell"
	for _, c := range []toolCall{danger, tool("a", `{"kind":"stats","path":"other.pcap"}`), tool("b", `{"kind":"stats"}{}`), tool("c", `{"kind":"filter","file":1,"filter":"-X lua_script:bad"}`)} {
		if _, err := s.call(t.Context(), c, nil); err == nil {
			t.Errorf("危险工具被允许 %+v", c)
		}
	}
}

func TestOptOutAndRedirect(t *testing.T) {
	s := sample(t)
	var calls atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) > 1 {
			t.Error("模型请求重定向")
			return
		}
		data, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(data), "corp.example.net") {
			t.Error("显式关闭脱敏未生效")
		}
		http.Redirect(w, r, "/other", 307)
	}))
	defer api.Close()
	s.Config = Config{BaseURL: api.URL + "/v1", NoRedact: true, Model: "mock"}
	if _, err := s.Summary(t.Context()); err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("应拒绝重定向：%v", err)
	}
}
