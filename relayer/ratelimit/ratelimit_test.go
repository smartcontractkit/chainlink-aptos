package ratelimit

import (
	"strings"
	"testing"
)

func TestMetricLabelURL(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://user:pass@node.example.com:8443/v1/SECRETKEY?apikey=SECRET", "https://node.example.com:8443"},
		{"https://node.example.com/v1", "https://node.example.com"},
		{"not a url", "invalid-url"},
		{"", "invalid-url"},
	} {
		got := metricLabelURL(tc.in)
		if got != tc.want {
			t.Errorf("metricLabelURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
		for _, secret := range []string{"pass", "SECRETKEY", "SECRET"} {
			if strings.Contains(got, secret) {
				t.Errorf("label %q leaks %q", got, secret)
			}
		}
	}
}
