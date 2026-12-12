package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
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

func responseTestClient(t *testing.T, relay *Relay) *http.Client {
	t.Helper()
	local := httptest.NewServer(relay)
	t.Cleanup(local.Close)
	proxyURL, err := url.Parse(local.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

func TestRelayStreamsEventsAndPreservesTrailers(t *testing.T) {
	for _, protocol := range []string{"h2", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			finish := make(chan struct{})
			relay := responseTestRelay(t, protocol, func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Trailer", "X-Finished")
				_, _ = io.WriteString(w, "data: first\n\n")
				_ = http.NewResponseController(w).Flush()
				select {
				case <-finish:
					w.Header().Set("X-Finished", "yes")
					w.Header().Set(http.TrailerPrefix+"X-Late", "late")
				case <-req.Context().Done():
				}
			})
			client := responseTestClient(t, relay)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://origin.example/events", nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			first := make([]byte, len("data: first\n\n"))
			if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "data: first\n\n" {
				t.Fatalf("first event=%q, err=%v", first, err)
			}
			close(finish)
			if _, err := io.ReadAll(resp.Body); err != nil {
				t.Fatal(err)
			}
			if resp.Trailer.Get("X-Finished") != "yes" || resp.Trailer.Get("X-Late") != "late" {
				t.Fatalf("response trailers=%v", resp.Trailer)
			}
		})
	}
}

func TestRelayAbortsTruncatedResponse(t *testing.T) {
	for _, protocol := range []string{"h2", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			abort := make(chan struct{})
			relay := responseTestRelay(t, protocol, func(w http.ResponseWriter, req *http.Request) {
				// Unknown length ensures the downstream must see a stream error,
				// rather than relying on a Content-Length mismatch to detect loss.
				_, _ = io.WriteString(w, "partial")
				_ = http.NewResponseController(w).Flush()
				select {
				case <-abort:
					panic(http.ErrAbortHandler)
				case <-req.Context().Done():
				}
			})
			client := responseTestClient(t, relay)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://origin.example/stream", nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			first := make([]byte, len("partial"))
			if _, err := io.ReadFull(resp.Body, first); err != nil || string(first) != "partial" {
				t.Fatalf("first chunk=%q, err=%v", first, err)
			}
			close(abort)
			if body, err := io.ReadAll(resp.Body); err == nil {
				t.Fatalf("truncated response ended successfully with tail %q", body)
			}
		})
	}
}

func TestRelayDeclaresOnlyHTTPDestinations(t *testing.T) {
	for _, protocol := range []string{"h2", "h3", "auto"} {
		t.Run(protocol, func(t *testing.T) {
			var seen atomic.Int32
			relay := responseTestRelay(t, protocol, func(w http.ResponseWriter, r *http.Request) {
				seen.Add(1)
				if values := r.Header.Values("Proxy-Target-Scheme"); len(values) != 1 || values[0] != "http" {
					t.Errorf("unexpected target scheme %q", values)
				}
				w.WriteHeader(http.StatusNoContent)
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			for _, tc := range []struct {
				scheme string
				want   int
			}{{"http", 204}, {"https", 400}, {"ftp", 400}} {
				req := httptest.NewRequestWithContext(ctx, http.MethodGet, tc.scheme+"://origin.example/item", nil)
				req.Header.Add("Proxy-Target-Scheme", "http")
				req.Header.Add("Proxy-Target-Scheme", "https")
				rec := httptest.NewRecorder()
				relay.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("target %s returned %d, want %d", tc.scheme, rec.Code, tc.want)
				}
			}
			if got := seen.Load(); got != 1 {
				t.Errorf("upstream saw %d requests, want 1", got)
			}
		})
	}
}

func TestRelayTunnelOriginHalfClose(t *testing.T) {
	for _, protocol := range []string{"h2", "h3"} {
		t.Run(protocol, func(t *testing.T) {
			received := make(chan string, 1)
			relay := responseTestRelay(t, protocol, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodConnect {
					t.Error("expected CONNECT")
					w.WriteHeader(400)
					return
				}
				if protocol == "h2" {
					if r.Header.Get("Proxy-Tunnel-Framing") != "chunked" {
						t.Error("missing framing offer")
						w.WriteHeader(400)
						return
					}
					w.Header().Set("Proxy-Tunnel-Framing", "chunked")
					w.WriteHeader(200)
					_, _ = io.WriteString(w, "5\r\nready\r\n0\r\n")
					_ = http.NewResponseController(w).Flush()
				} else {
					w.WriteHeader(200)
					stream := w.(http3.HTTPStreamer).HTTPStream()
					_, _ = io.WriteString(stream, "ready")
					_ = stream.Close()
				}
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				received <- string(data)
			})
			local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				relay.ServeHTTP(caddyhttp.NewResponseRecorder(w, nil, nil), r)
			}))
			defer local.Close()
			c, err := net.DialTimeout("tcp", local.Listener.Addr().String(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(c, "CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(c)
			if err != nil || string(data) != "HTTP/1.1 200 Connection Established\r\n\r\nready" {
				t.Fatalf("download=%q err=%v", data, err)
			}
			// Cover more than one HTTP/2 frame: returning from Pipe.Write doesn't
			// guarantee those bytes have reached the peer yet.
			upload := strings.Repeat("x", 100*1024)
			if _, err := io.WriteString(c, upload); err != nil {
				t.Fatal(err)
			}
			if err := c.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			select {
			case got := <-received:
				if got != upload {
					t.Errorf("received %d/%d bytes", len(got), len(upload))
				}
			case <-time.After(5 * time.Second):
				t.Fatal("upload did not finish")
			}
		})
	}
}
