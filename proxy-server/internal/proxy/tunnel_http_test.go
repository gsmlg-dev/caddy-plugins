package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHTTPRequestsReuseH3ConnectTunnel(t *testing.T) {
	cfg, err := ParseUpstream(startMockH3Upstream(t, "relay", "test"), true)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TunnelHTTP = true
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	local := httptest.NewServer(relay)
	defer local.Close()
	localURL, err := url.Parse(local.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(localURL)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Hop") != "" {
			t.Error("origin received hop-by-hop headers")
		}
		if r.RequestURI != "/item?query=1" || r.Header.Get("Authorization") != "Bearer origin-test" {
			t.Error("origin request path or end-to-end header changed")
		}
		w.Header().Set("X-Origin-Peer", r.RemoteAddr)
		_, _ = io.WriteString(w, r.Method+" ")
		_, _ = io.Copy(w, r.Body)
	}))
	defer origin.Close()
	var firstPeer string
	for _, item := range []struct{ method, body string }{{"GET", ""}, {"POST", "data"}} {
		req, err := http.NewRequest(item.method, origin.URL+"/item?query=1", strings.NewReader(item.body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Proxy-Authorization", "Basic local-test")
		req.Header.Set("Connection", "X-Hop")
		req.Header.Set("X-Hop", "strip me")
		req.Header.Set("Authorization", "Bearer origin-test")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || string(got) != item.method+" "+item.body {
			t.Fatalf("%s via H3 CONNECT: status %d, body %q, err %v", item.method, resp.StatusCode, got, err)
		}
		peer := resp.Header.Get("X-Origin-Peer")
		if peer == "" || (firstPeer != "" && firstPeer != peer) {
			t.Fatal("origin connections were not reused for sequential GET and POST")
		}
		firstPeer = peer
	}
}
