package singbox

import "testing"

// Option A (2026-12-17): one identity predicate for every Trojan
// probe path. A fallback page must never pass; the default
// 204-empty and a marker body must.
func TestTrojanProbeIdentityOK(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"default 204 empty", 204, "", true},
		{"marker", 200, "RELAVIA-TROJAN-PROBE-OK\n", true},
		{"fallback html", 200, "<html><body><h1>Welcome</h1></body></html>", false},
		{"204 with body", 204, "x", false},
		{"200 empty", 200, "", false},
		{"404 page", 404, "not found", false},
		{"custom probe ordinary", 200, "ok", false},
	}
	for _, tc := range cases {
		if got := TrojanProbeIdentityOK(tc.status, []byte(tc.body)); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}
