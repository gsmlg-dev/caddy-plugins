package vpn

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestEmbeddedClientRecoveryAndTerminalOpen(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	cert := fixture.Certificate()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"certificate", "unauthorized", "association_denied", "lost_reply", "device_failure", "lease_unavailable"} {
		t.Run(scenario, func(t *testing.T) {
			listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
				Certificates: fixture.TLS.Certificates, NextProtos: []string{protocol.ALPN},
			}, &quic.Config{EnableDatagrams: true})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			remote := client.Remote{
				Address: listener.Addr().String(), ServerName: cert.DNSNames[0], CAFile: ca,
				Token: "test-only-client-token", Protocols: []string{"quic"},
			}
			if scenario == "certificate" {
				remote.ServerName = "mismatch.invalid"
			}
			cfg := client.Config{DefaultOutbound: "edge", Outbounds: map[string]client.Remote{"edge": remote}, TUN: &device.Config{}}
			r, err := acquireClient(t.Name(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			// Retry must use the originally provisioned configuration.
			delete(cfg.Outbounds, "edge")
			local, host := device.Pipe(1)
			defer host.Close()
			defer local.Close()
			r.first.BackendFactory = func(context.Context, device.Config) (device.PacketConn, error) { return local, nil }
			core, logs := observer.New(zap.InfoLevel)
			app := &App{clientLeases: map[string]*clientRuntime{t.Name(): r}, logger: zap.New(core)}
			defer app.Cleanup()
			if err := app.Start(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			open := func() *quic.Stream {
				t.Helper()
				conn, err := listener.Accept(ctx)
				if err != nil {
					t.Fatal(err)
				}
				stream, err := conn.AcceptStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				deadline, _ := ctx.Deadline()
				_ = stream.SetDeadline(deadline)
				var request protocol.Open
				if err := protocol.ReadControl(stream, &request); err != nil || request.Mode != "ip" {
					t.Fatalf("expected IP Open: %v", err)
				}
				return stream
			}
			reject := func(stream *quic.Stream, code string) {
				t.Helper()
				if err := protocol.WriteControl(stream, protocol.Reply{Version: 1, Status: "error", Code: code, Message: "untrusted peer text"}); err != nil {
					t.Fatal(err)
				}
			}
			wantRetries := 0
			switch scenario {
			case "certificate":
				// TLS fails before the server can accept a stream.
			case "lost_reply":
				open().CancelWrite(1)
			case "device_failure":
				stream := open()
				if err := protocol.WriteControl(stream, protocol.Reply{Version: 1, Status: "ok", MTU: 1280, Addresses: []string{"10.77.0.2/32"}}); err != nil {
					t.Fatal(err)
				}
				_ = host.Close() // The first device read will fail after startup.
				reject(open(), "unauthorized")
				if logs.FilterMessage("VPN client ready").Len() != 1 {
					t.Fatal("device failure did not follow a successful startup")
				}
				wantRetries = 1
			case "lease_unavailable":
				reject(open(), scenario)
				reject(open(), "unauthorized")
				wantRetries = 1
			default:
				reject(open(), scenario)
			}
			select {
			case <-r.done:
			case <-ctx.Done():
				t.Fatal("terminal error triggered further automatic attempts")
			}
			for _, entry := range logs.All() {
				if strings.Contains(entry.Message+fmt.Sprint(entry.ContextMap()), "untrusted peer text") {
					t.Fatal("client lifecycle log contains the gateway's arbitrary message")
				}
			}
			if logs.FilterMessage("VPN client unavailable, retrying").Len() != wantRetries || logs.FilterLevelExact(zap.ErrorLevel).Len() != 1 {
				t.Fatalf("unexpected worker status: %v", logs.All())
			}
		})
	}
}
