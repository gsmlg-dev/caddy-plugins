package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func TestPreferH3ThenH2(t *testing.T) {
	var h2Requests, h3Requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.ProtoMajor {
		case 2:
			h2Requests.Add(1)
		case 3:
			h3Requests.Add(1)
		default:
			t.Errorf("unexpected protocol %s", r.Proto)
			return
		}
		if r.Method == http.MethodConnect {
			if r.Host == "denied.example:443" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
				return
			}
			// Echo one message after the client receives the CONNECT response.
			buf := make([]byte, 4)
			if _, err := io.ReadFull(r.Body, buf); err != nil {
				t.Error(err)
				return
			}
			_, _ = w.Write(buf)
			return
		}
		if r.Method == http.MethodPost {
			if body, err := io.ReadAll(r.Body); err != nil || string(body) != "once" {
				t.Errorf("POST body = %q, err = %v", body, err)
			}
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		_, _ = io.WriteString(w, r.Proto)
	})
	tcp := httptest.NewUnstartedServer(handler)
	tcp.EnableHTTP2 = true
	tcp.StartTLS()
	defer tcp.Close()
	udp, err := net.ListenPacket("udp", tcp.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()

	cfg, err := ParseUpstreamWithProtocol(tcp.URL, "h3 h2", true)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	relay.h3.dialTimeout = 300 * time.Millisecond
	relay.h3.retryDelay = time.Hour

	checkHTTP := func(method string, wantProto Protocol, wantStatus int) {
		t.Helper()
		req, err := http.NewRequest(method, "http://origin.example/item", strings.NewReader("once"))
		if err != nil {
			t.Fatal(err)
		}
		resp, proto, err := relay.roundTripUpstream(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || proto != wantProto || resp.StatusCode != wantStatus {
			t.Fatalf("%s: proto=%v status=%d body=%q err=%v", method, proto, resp.StatusCode, body, err)
		}
		if method == http.MethodGet && string(body) != resp.Proto {
			t.Fatalf("response did not come from selected transport: %q, %s", body, resp.Proto)
		}
	}
	checkConnect := func(wantProto Protocol) {
		t.Helper()
		req := httptest.NewRequest(http.MethodConnect, "target.example:443", nil)
		tunnel, reader, proto, err := relay.openUpstreamTunnel(req, req.Host)
		if err != nil {
			t.Fatal(err)
		}
		defer tunnel.Close()
		if _, err := io.WriteString(tunnel, "ping"); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(reader, buf); err != nil || string(buf) != "ping" || proto != wantProto {
			t.Fatalf("CONNECT: proto=%s data=%q err=%v", proto, buf, err)
		}
	}

	// UDP is bound but drops packets. Requests go to the TLS/H2 server.
	checkHTTP(http.MethodGet, ProtocolHTTP2, 200)
	checkConnect(ProtocolHTTP2)
	h3 := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(tcp.TLS), Handler: handler}
	go func() { _ = h3.Serve(udp) }()
	defer h3.Close()
	checkHTTP(http.MethodGet, ProtocolHTTP2, 200) // cooldown is still in effect
	if h2Requests.Load() != 3 || h3Requests.Load() != 0 {
		t.Fatal("unexpected requests while H3 is cooling down")
	}
	relay.h3.mu.Lock()
	relay.h3.retryAfter = time.Now().Add(-time.Second)
	relay.h3.mu.Unlock()

	checkHTTP(http.MethodGet, ProtocolHTTP3, 200)
	checkConnect(ProtocolHTTP3)
	checkHTTP(http.MethodPost, ProtocolHTTP3, http.StatusProxyAuthRequired)
	req := httptest.NewRequest(http.MethodConnect, "denied.example:443", nil)
	_, _, proto, err := relay.openUpstreamTunnel(req, req.Host)
	if proto != ProtocolHTTP3 || !isUpstreamStatusError(err) {
		t.Fatalf("expected denied H3 tunnel, proto=%s err=%v", proto, err)
	}
	if h3Requests.Load() != 4 || h2Requests.Load() != 3 {
		t.Fatalf("request replayed or downgraded: h3=%d h2=%d", h3Requests.Load(), h2Requests.Load())
	}
}

func TestPreferH3NeverUsesHTTP1(t *testing.T) {
	var calls atomic.Int32
	h1 := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer h1.Close()
	cfg, err := ParseUpstreamWithProtocol(h1.URL, "h3 h2", true)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewRelay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.h3.dialTimeout = 80 * time.Millisecond
	req, err := http.NewRequest(http.MethodGet, "http://origin.example", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, _, err := r.roundTripUpstream(req); err == nil {
		resp.Body.Close()
		t.Fatal("unexpected response from H1-only upstream")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := r.preferredConn(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled selection: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatal("a request reached the HTTP/1 server")
	}
}

func TestOrderedH3RetiresDrainingConnection(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		t.Run(method, func(t *testing.T) {
			advance := make(chan struct{})
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/hold" {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				_, _ = io.WriteString(w, "a")
				_ = http.NewResponseController(w).Flush()
				select {
				case <-advance:
					_, _ = io.WriteString(w, "b")
					_ = http.NewResponseController(w).Flush()
				case <-r.Context().Done():
					return
				}
				<-r.Context().Done()
			})
			tcp := httptest.NewUnstartedServer(handler)
			tcp.EnableHTTP2 = true
			tcp.StartTLS()
			defer tcp.Close()
			udp, err := net.ListenPacket("udp", tcp.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			server := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(tcp.TLS), Handler: handler}
			go func() { _ = server.Serve(udp) }()
			defer server.Close()
			cfg, err := ParseUpstreamWithProtocol(tcp.URL, "h3 h2", true)
			if err != nil {
				t.Fatal(err)
			}
			r, err := NewRelay(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			r.h3.dialTimeout = 350 * time.Millisecond
			ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
			defer cancel()
			hold, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://origin.example/hold", nil)
			res, proto, err := r.roundTripUpstream(hold)
			if err != nil || proto != ProtocolHTTP3 {
				t.Fatalf("open stream: protocol=%s, err=%v", proto, err)
			}
			defer res.Body.Close()
			readByte := func(want byte) {
				t.Helper()
				var b [1]byte
				if _, err := io.ReadFull(res.Body, b[:]); err != nil || b[0] != want {
					t.Fatalf("open stream: read %q, err=%v", b[:], err)
				}
			}
			readByte('a')
			cc, err := r.h3.getConn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			go func() { _ = server.Shutdown(ctx) }()

			// Wait for the peer's real GOAWAY frame, keeping /hold active.
			for ctx.Err() == nil {
				if method == http.MethodConnect {
					req := httptest.NewRequestWithContext(ctx, method, "origin.example:443", nil)
					tunnel, _, proto, err := r.openUpstreamTunnel(req, req.Host)
					if err == nil {
						tunnel.Close()
					}
					if proto != ProtocolHTTP3 {
						t.Fatalf("CONNECT retried across protocols: %s", proto)
					}
				} else {
					req, _ := http.NewRequestWithContext(ctx, method, "http://origin.example/test", nil)
					resp, proto, _ := r.roundTripUpstream(req)
					if resp != nil {
						resp.Body.Close()
					}
					if proto != ProtocolHTTP3 {
						t.Fatalf("GET retried across protocols: %s", proto)
					}
				}
				r.h3.mu.Lock()
				_, draining := r.h3.draining[cc]
				r.h3.mu.Unlock()
				if draining {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if ctx.Err() != nil {
				t.Fatal("draining connection was not retired")
			}
			close(advance)
			readByte('b')
			next, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://origin.example/next", nil)
			resp, proto, err := r.roundTripUpstream(next)
			if err != nil || proto != ProtocolHTTP2 {
				t.Fatalf("new request: protocol=%s, err=%v", proto, err)
			}
			resp.Body.Close()
			r.Close()
			select {
			case <-cc.Context().Done():
			case <-ctx.Done():
				t.Fatal("shutdown left the retired QUIC connection alive")
			}
		})
	}
}
