package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDestinationPolicyChecksAuthorityAndPortBoundaries(t *testing.T) {
	policy, err := NewDestinationPolicy([]string{"80", "8000-8100"}, []string{"443"}, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, target string
		want           bool
	}{
		{"GET", "http://example.test/", true},
		{"GET", "http://example.test:443/", false},
		{"POST", "http://example.test:7999/", false},
		{"POST", "http://example.test:8000/", true},
		{"POST", "http://example.test:8050/", true},
		{"POST", "http://example.test:8100/", true},
		{"POST", "http://example.test:8101/", false},
		{"CONNECT", "example.test:443", true},
		{"CONNECT", "example.test:80", false},
		{"CONNECT", "example.test", false},
		{"CONNECT", "example.test:65536", false},
		{"CONNECT", "[::ffff:10.1.2.3]:443", false},
	} {
		r := httptest.NewRequest(tc.method, tc.target, nil)
		if policy.allows(r) != tc.want {
			t.Errorf("%s %s want allowed=%t", tc.method, tc.target, tc.want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.Host = "example.test:443"
	if policy.allows(r) {
		t.Error("allowed Host to override a checked request authority")
	}
}
