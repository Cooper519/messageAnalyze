package analysis

import "testing"

func TestWorkers(t *testing.T) {
	for _, tc := range []struct {
		profile     string
		cores, want int
	}{
		{"balanced", 1, 1}, {"balanced", 6, 3}, {"balanced", 64, 4}, {"eco", 8, 1}, {"fast", 16, 16}, {"unknown", 4, 0},
	} {
		if workers(tc.profile, tc.cores) != tc.want {
			t.Fatal(tc)
		}
	}
}
func TestUnavailableFields(t *testing.T) {
	m := map[string]float64{"expert.error": 0, "wifi.assoc_failures": 0, "mesh.cmdu_timeouts": 0, "dns.timeout_rate": 0, "tcp.retransmission_rate": 0, "packets": 100}
	omitMissing(m, []string{"_ws.expert.severity", "wlan.fixed.status_code", "ieee1905.message_id", "dns.id", "tcp.analysis.retransmission"})
	if len(m) != 1 || m["packets"] != 100 {
		t.Fatal(m)
	}
}
