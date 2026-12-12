package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type abortUpstreamKey struct{}

// responseTestRelay uses real H2 or QUIC connections on loopback. The context
// callback lets a handler model losing the connection after accepting a request.
func responseTestRelay(t *testing.T, protocol string, handler http.HandlerFunc) *Relay {
	t.Helper()
	tcp := httptest.NewUnstartedServer(handler)
	tcp.EnableHTTP2 = true
	tcp.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		return context.WithValue(ctx, abortUpstreamKey{}, func() { _ = conn.Close() })
	}
	tcp.StartTLS()
	t.Cleanup(tcp.Close)
	if protocol == "h3" {
		udp, err := net.ListenPacket("udp", tcp.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		server := &http3.Server{
			TLSConfig: http3.ConfigureTLSConfig(tcp.TLS),
			Handler:   handler,
			ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
				return context.WithValue(ctx, abortUpstreamKey{}, func() {
					_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
				})
			},
		}
		go func() { _ = server.Serve(udp) }()
		t.Cleanup(func() { _ = server.Close() })
	}
	cfg, err := ParseUpstreamWithProtocol(tcp.URL, protocol, true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.Close)
	return relay
}

func TestRelayDoesNotReplayUncertainPost(t *testing.T) {
	for _, protocol := range []string{"h2", "h3", "auto"} {
		for _, body := range []string{"", "payload"} {
			t.Run(protocol+"/"+body, func(t *testing.T) {
				var posts atomic.Int32
				relay := responseTestRelay(t, protocol, func(w http.ResponseWriter, req *http.Request) {
					if req.Method == http.MethodPost {
						posts.Add(1)
						_, _ = io.ReadAll(req.Body)
						req.Context().Value(abortUpstreamKey{}).(func())()
						return
					}
					w.WriteHeader(http.StatusNoContent)
				})
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://origin.example/item", strings.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				resp, _, err := relay.roundTripUpstream(req)
				if resp != nil {
					_ = resp.Body.Close()
				}
				if err == nil || posts.Load() != 1 {
					t.Fatalf("uncertain POST: upstream calls=%d, err=%v, want one call and an error", posts.Load(), err)
				}
				// A later independent request still acquires a healthy connection.
				next, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://origin.example/item", nil)
				if err != nil {
					t.Fatal(err)
				}
				resp, _, err = relay.roundTripUpstream(next)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusNoContent {
					t.Fatalf("next request status=%d", resp.StatusCode)
				}
			})
		}
	}
}
