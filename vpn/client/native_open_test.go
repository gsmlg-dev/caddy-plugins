package client

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
)

func testRemote(t *testing.T, server *httptest.Server) Remote {
	t.Helper()
	cert := server.Certificate()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return Remote{Address: server.Listener.Addr().String(), ServerName: cert.DNSNames[0], CAFile: ca, Token: "test-only-client-token"}
}

func TestNativeOpenHonorsParentWhileAwaitingReply(t *testing.T) {
	certs := httptest.NewTLSServer(nil)
	defer certs.Close()
	remote := testRemote(t, certs)
	remote.Protocols = []string{"quic", "h2"}
	remote.DialTimeoutMS = 10000
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: certs.TLS.Certificates, NextProtos: []string{protocol.ALPN},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	remote.Address = listener.Addr().String()

	for _, mode := range []string{"tcp", "udp", "ip", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			guard, done := context.WithTimeout(t.Context(), 4*time.Second)
			defer done()
			want := context.Canceled
			ctx, cancel := context.WithCancel(guard)
			defer cancel()
			if mode == "deadline" {
				want = context.DeadlineExceeded
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, time.Second)
				defer stop()
				mode = "tcp"
			}
			result := make(chan error, 1)
			go func() {
				var opened io.Closer
				var err error
				switch mode {
				case "tcp":
					opened, err = DialTCP(ctx, remote, "example.test:80")
				case "udp":
					opened, err = DialPacket(ctx, remote, mode, "example.test:53", 1280)
				case "ip":
					opened, err = DialPacket(ctx, remote, mode, "", 1280)
				}
				if opened != nil {
					_ = opened.Close()
				}
				result <- err
			}()
			conn, err := listener.Accept(guard)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.CloseWithError(0, "test done")
			s, err := conn.AcceptStream(guard)
			if err != nil {
				t.Fatal(err)
			}
			_ = s.SetReadDeadline(time.Now().Add(2 * time.Second))
			var open protocol.Open
			if err := protocol.ReadControl(s, &open); err != nil || open.Mode != mode {
				t.Fatalf("did not receive %s Open: %v", mode, err)
			}
			if want == context.Canceled {
				cancel()
			}
			<-ctx.Done()
			select {
			case err := <-result:
				var before *BeforeOpenError
				if !errors.Is(err, want) || errors.As(err, &before) {
					t.Fatalf("after Open got %v, want terminal %v", err, want)
				}
			case <-time.After(time.Second):
				t.Fatal("Open remained blocked after parent cancellation")
			}
			select {
			case <-conn.Context().Done():
			case <-guard.Done():
				t.Fatal("canceled Open left the QUIC connection alive")
			}
		})
	}
}
