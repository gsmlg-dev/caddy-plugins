package client

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// H3's OpenRequestStream only observes the context while creating the stream.
// Cancellation must also reclaim an outstanding probe or TUN association after
// sending the request, including a peer that withholds configuration capsules.
func TestH3CancelPendingSetup(t *testing.T) {
	for _, phase := range []string{"probe", "ip-open", "ip-configuration"} {
		t.Run(phase, func(t *testing.T) {
			fixture := httptest.NewTLSServer(nil)
			defer fixture.Close()
			remote := testRemote(t, fixture)
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer socket.Close()
			remote.Address, remote.Protocols, remote.DialTimeoutMS = socket.LocalAddr().String(), []string{"h3"}, 30000
			config, err := protocol.EncodeConfig(protocol.Reply{Version: 1, Status: "ok", MTU: 1280, Addresses: []string{"10.77.0.2/32"}})
			if err != nil {
				t.Fatal(err)
			}
			opened, closed := make(chan struct{}), make(chan struct{})
			server := &http3.Server{
				TLSConfig: fixture.TLS.Clone(), EnableDatagrams: true,
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					defer close(closed)
					if phase == "ip-configuration" {
						w.Header().Set(protocol.ConfigHeader, config)
						w.Header().Set("X-VPN-Datagrams", "on")
						w.WriteHeader(http.StatusOK)
						w.(http.Flusher).Flush()
					}
					close(opened)
					<-r.Context().Done()
				}),
			}
			go func() { _ = server.Serve(socket) }()
			defer server.Close()
			client, err := New(Config{Outbounds: map[string]Remote{"edge": remote}, DefaultOutbound: "edge"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan struct{})
			go func() {
				defer close(done)
				if phase == "probe" {
					client.probeMember(ctx, "edge", "http://health.test/")
					return
				}
				session, err := DialPacket(ctx, remote, "ip", "", 1280)
				if session != nil {
					_ = session.Close()
				}
				var retryable *BeforeOpenError
				if err == nil || errors.As(err, &retryable) {
					t.Errorf("canceled IP Open returned %v", err)
				}
			}()
			select {
			case <-opened:
			case <-done:
				t.Fatal("setup returned before the server received the request")
			case <-time.After(3 * time.Second):
				t.Fatal("server never received the request")
			}
			cancel()
			for _, finished := range []chan struct{}{done, closed} {
				select {
				case <-finished:
				case <-time.After(2 * time.Second):
					t.Fatal("client or peer stayed blocked after cancellation")
				}
			}
			if client.health["edge"].checked {
				t.Fatal("canceled setup changed health")
			}
		})
	}
}

// Negotiating HTTP/3 does not guarantee that a bidirectional stream is
// available. A timeout acquiring stream credit cannot have sent a request.
func TestH3StreamCreditTimeoutIsBeforeOpen(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	remote := testRemote(t, fixture)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	remote.Address, remote.Protocols, remote.DialTimeoutMS = socket.LocalAddr().String(), []string{"h3"}, 500
	accepted := make(chan struct{}, 1)
	server := &http3.Server{
		TLSConfig: fixture.TLS.Clone(), EnableDatagrams: true,
		QUICConfig: &quic.Config{MaxIncomingStreams: -1},
		ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
			accepted <- struct{}{}
			return ctx
		},
		Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("received an HTTP/3 request without stream credit")
		}),
	}
	go func() { _ = server.Serve(socket) }()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	session, err := DialPacket(ctx, remote, "ip", "", 1280)
	if session != nil {
		session.Close()
		t.Fatal("unexpected session")
	}
	select {
	case <-accepted:
	default:
		t.Fatalf("no HTTP/3 handshake completed: %v", err)
	}
	var before *BeforeOpenError
	if !errors.As(err, &before) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected retryable stream allocation timeout, got %v", err)
	}
}
