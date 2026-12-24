package client

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func probeEndpoint(t *testing.T, serve http.HandlerFunc) Remote {
	t.Helper()
	s := httptest.NewUnstartedServer(serve)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return testRemote(t, s)
}

func TestURLTestProbeReachesH2AfterBlockedUDP(t *testing.T) {
	for _, timeout := range []int{0, 250} {
		t.Run(fmt.Sprintf("timeout_%d", timeout), func(t *testing.T) {
			var requests atomic.Int32
			encoded, err := protocol.EncodeConfig(protocol.Reply{Version: 1, Status: "ok"})
			if err != nil {
				t.Fatal(err)
			}
			remote := probeEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 || r.Method != "POST" || r.URL.Path != "/.well-known/gsmlg/tcp/health.test/80/" {
					t.Errorf("unexpected VPN Open %s %s %s", r.Proto, r.Method, r.URL.Path)
					http.Error(w, "wrong profile", 400)
					return
				}
				w.Header().Set(protocol.ConfigHeader, encoded)
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				req, err := http.ReadRequest(bufio.NewReader(r.Body))
				if err != nil || req.Host != "health.test" || req.RequestURI != "/ready" {
					t.Errorf("invalid probe request: %v %v", req, err)
					return
				}
				requests.Add(1)
				_, _ = io.WriteString(w, "HTTP/1.1 204 No Content\r\n\r\n")
			})
			// A listening UDP socket without a reader silently drops both handshakes.
			blackhole, err := net.ListenPacket("udp", remote.Address)
			if err != nil {
				t.Fatal(err)
			}
			defer blackhole.Close()
			remote.DialTimeoutMS = timeout
			c, err := New(Config{Outbounds: map[string]Remote{"edge": remote}, Groups: map[string]Group{
				"auto": {Type: "url-test", Members: []string{"edge"}, URL: "http://health.test/ready"},
			}, DefaultOutbound: "auto"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			c.probeMember(ctx, "edge", c.cfg.Groups["auto"].URL)
			h := c.health["edge"]
			if !h.checked || !h.healthy || h.latency <= 0 || requests.Load() != 1 {
				t.Fatalf("probe health %+v after %d HTTP requests", h, requests.Load())
			}
			if chosen, err := c.choose("auto"); err != nil || chosen != "edge" {
				t.Fatalf("selection after probe: %q, %v", chosen, err)
			}
		})
	}
}

func TestProbeSetupBudgetFollowsPreparedProtocols(t *testing.T) {
	for _, tc := range []struct {
		protocols []string
		ms        int
		want      time.Duration
	}{
		{nil, 0, 12 * time.Second},
		{[]string{"h2"}, 700, 1400 * time.Millisecond},
		{[]string{"h3", "h2"}, 1200, 3600 * time.Millisecond},
	} {
		r := Remote{Address: "127.0.0.1:443", ServerName: "vpn.test", Token: "test-only-client-token", Protocols: tc.protocols, DialTimeoutMS: tc.ms}
		r, _, err := r.prepare()
		if err != nil {
			t.Fatal(err)
		}
		if got := r.setupTimeout(); got != tc.want {
			t.Errorf("setup timeout for %v at %d ms = %v, want %v", r.Protocols, r.DialTimeoutMS, got, tc.want)
		}
	}
}

func TestURLTestTerminalFailureDoesNotPromoteFallback(t *testing.T) {
	for _, status := range []int{0, http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var opens atomic.Int32
			remote := probeEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
				opens.Add(1)
				http.Error(w, "denied", max(status, 400))
			})
			remote.Protocols = []string{"h2"}
			if status == 0 {
				remote.CAFile = ""
			}
			c, err := New(Config{
				Outbounds:       map[string]Remote{"edge": remote},
				Groups:          map[string]Group{"auto": {Type: "fallback", Members: []string{"edge", "direct"}}},
				DefaultOutbound: "auto",
			})
			if err != nil {
				t.Fatal(err)
			}
			c.probeMember(t.Context(), "edge", "http://health.test/")
			chosen, err := c.choose("auto")
			if err != nil || chosen != "edge" || c.health["edge"].checked {
				t.Fatalf("terminal error changed health: %q %v %+v", chosen, err, c.health)
			}
			if (status == 0 && opens.Load() != 0) || (status != 0 && opens.Load() != 1) {
				t.Fatalf("received %d VPN requests for failure %d", opens.Load(), status)
			}
		})
	}
}

func TestURLTestCancelInterruptsDetachedOpenWithoutChangingHealth(t *testing.T) {
	opened, closed := make(chan struct{}), make(chan struct{})
	remote := probeEndpoint(t, func(w http.ResponseWriter, r *http.Request) {
		close(opened)
		<-r.Context().Done()
		close(closed)
	})
	remote.Protocols = []string{"h2"}
	remote.DialTimeoutMS = 30000
	c, err := New(Config{Outbounds: map[string]Remote{"edge": remote}, DefaultOutbound: "edge"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); c.probeMember(ctx, "edge", "http://health.test/") }()
	select {
	case <-opened:
	case <-time.After(3 * time.Second):
		t.Fatal("probe did not send Open")
	}
	cancel()
	for _, finished := range []chan struct{}{done, closed} {
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Fatal("cancel did not release the probe and its pending Open")
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if h := c.health["edge"]; h.checked {
		t.Fatalf("cancellation changed health: %+v", h)
	}
}
