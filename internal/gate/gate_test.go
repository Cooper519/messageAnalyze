package gate

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func file(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProfiles(t *testing.T) {
	for _, name := range []string{"default", "wifi", "mesh", "dns", "tcp"} {
		rules, err := Load(name)
		if err != nil || len(rules.Limits) == 0 {
			t.Fatalf("%s: %+v, %v", name, rules, err)
		}
	}
	profile, err := Load(file(t, "ci.yaml", `extends: dns
disabled: [wifi.*, dns.storm]
thresholds:
  dns.slow_ms: 300
  wifi.rssi_dbm: -75
limits:
  dns.timeout_rate: 0.05
  count.tcp.rst: 5
`))
	if err != nil {
		t.Fatal(err)
	}
	if profile.Enabled("wifi.auth_failed") || profile.Enabled("dns.storm") || !profile.Enabled("dns.timeout") ||
		profile.Threshold("dns.slow_ms", 250) != 300 || profile.Limits["dns.timeout_rate"] != .05 || len(profile.Limits) != 3 {
		t.Fatalf("规则合并错误 %+v", profile)
	}
	independent, _ := Load("dns")
	if independent.Limits["dns.timeout_rate"] != .01 {
		t.Fatal("内置场景被污染")
	}
	for _, raw := range []string{
		"", "null", "{}", "extends: missing", "extra: 1", "limits: {a: 2, a: 1}", "limits: {a: null}",
		"limits: {tcp.retransmission_rate: 2}", "thresholds: {a: .nan}", "thresholds: {dns.slow_ms: -1}", "limits: {a: 1}\n---\nlimits: {b: 2}",
		"disabled: [wifi.*]\nlimits: {count.wifi.auth_failed: 0}",
	} {
		if _, err := Load(file(t, "invalid.yaml", raw)); err == nil {
			t.Errorf("未拒绝 %q", raw)
		}
	}
}

func invoke(t *testing.T, code int, cmd string, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	actual := Run(cmd, args, &out, &stderr)
	if actual != code {
		t.Fatalf("%s %v 退出 %d，预期 %d，stdout=%s，stderr=%s", cmd, args, actual, code, &out, &stderr)
	}
	return out.String()
}

const baseJSON = `{"schema":"1.0","metrics":{"packets":500,"expert.error":0,"dns.rtt_p95_ms":18,"tcp.retransmission_rate":0.01},"counts":{}}`

func TestCheckAndDiff(t *testing.T) {
	base := file(t, "gold.json", baseJSON)
	current := file(t, "run.json", `{"schema":"1.0","metrics":{"packets":800,"expert.error":0,"dns.rtt_p95_ms":21,"tcp.retransmission_rate":0,"dns.timeout_rate":0.02},"counts":{"dns.timeout":10}}`)
	junit := filepath.Join(t.TempDir(), "test.xml")
	if out := invoke(t, 0, "check", "--lang", "en", current); !strings.Contains(out, "PASS") || !strings.Contains(out, "passed") {
		t.Fatal(out)
	}
	profile := file(t, "ci.json", `{"limits":{"count.dns.timeout":9,"dns.timeout_rate":0.02}}`)
	out := invoke(t, 1, "check", "--rules", profile, "--baseline", base, "--junit", junit, current)
	if !strings.Contains(out, "FAIL") || !strings.Contains(out, "count.dns.timeout") || !strings.Contains(out, "baseline.dns.rtt_p95_ms") {
		t.Fatal(out)
	}
	var s suite
	data, err := os.ReadFile(junit)
	if err != nil {
		t.Fatal(err)
	}
	if err = xml.Unmarshal(data, &s); err != nil || s.Tests != 5 || s.Failures != 2 || len(s.Cases) != s.Tests {
		t.Fatalf("%s: %v", data, err)
	}
	if out = invoke(t, 0, "diff", base, current); !strings.Contains(out, "退化") || !strings.Contains(out, "+3") {
		t.Fatal(out)
	}
	var changes []Delta
	if err = json.Unmarshal([]byte(invoke(t, 0, "diff", "--json", base, current)), &changes); err != nil {
		t.Fatal(err)
	}
	if len(changes) != 5 || changes[0].Metric != "dns.rtt_p95_ms" || changes[0].Delta != 3 || !changes[0].Regression || changes[1].Missing != "base" || changes[3].Regression || changes[4].Regression {
		t.Fatalf("差异：%+v", changes)
	}
	invoke(t, 0, "check", "--baseline", base, base)
	invoke(t, 0, "check", "--rules", file(t, "ci.yml", "limits: {count.wifi.low_rate: 10}"), base)
	timeout := file(t, "timeout.json", `{"schema":"1.0","metrics":{"packets":10,"dns.timeout_rate":1,"dns.servfail":0},"counts":{"dns.timeout":10}}`)
	invoke(t, 1, "check", "--rules", "dns", timeout)
}

func TestErrorsAreNotPasses(t *testing.T) {
	base := file(t, "gold.json", baseJSON)
	missing := file(t, "now.json", `{"schema":"1.0","metrics":{"packets":5,"expert.error":0},"counts":{}}`)
	invoke(t, 2, "check", "--baseline", base, missing)
	invoke(t, 2, "check", "--rules", "tcp", missing)
	invoke(t, 2, "check", "--rules", file(t, "ci.yml", "limits: {count.dns.timeot: 0}"), base)
	invoke(t, 2, "check", "--rules", file(t, "ci.yml", "disabled: [wifi.*]"), base)
	disabled := file(t, "disabled.json", `{"schema":"1.0","metrics":{"packets":1},"counts":{},"disabled":["dns.*"]}`)
	invoke(t, 2, "check", "--rules", file(t, "ci.yml", "limits: {count.dns.timeout: 0}"), disabled)
	for _, raw := range []string{"", "{}", baseJSON + "{}", "[]", `{"schema":"1.0","metrics":{"packets":1},"counts":{}}`,
		strings.Replace(baseJSON, "500", "0", 1), strings.Replace(baseJSON, "1.0", "2.0", 1),
		strings.Replace(baseJSON, "error\":0", "error\":null", 1),
		strings.Replace(baseJSON, "0.01", "-1", 1),
		strings.Replace(baseJSON, "{}", "{\"x\":-1}", 1)} {
		invoke(t, 2, "check", file(t, "broken.json", raw))
	}
	invoke(t, 2, "diff", base)
	invoke(t, 2, "check", "--junit", base, base)
	path := file(t, "original.pcapng", "原始抓包")
	invoke(t, 2, "check", "--junit", path, base)
	alias := filepath.Join(filepath.Dir(path), "alias.xml")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	invoke(t, 2, "check", "--junit", alias, base)
	if b, err := os.ReadFile(path); err != nil || string(b) != "原始抓包" {
		t.Fatalf("抓包被改动：%v", err)
	}
}
