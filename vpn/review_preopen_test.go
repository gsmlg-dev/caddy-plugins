package vpn

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestAcceptancePreOpenRetry(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	cert := fixture.Certificate()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: fixture.TLS.Certificates, NextProtos: []string{protocol.ALPN},
	}, &quic.Config{EnableDatagrams: true, MaxIncomingStreams: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	remote := client.Remote{
		Address: listener.Addr().String(), ServerName: cert.DNSNames[0], CAFile: ca,
		DialTimeoutMS: 500, Token: "test-only-client-token", Protocols: []string{"quic"},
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
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()

	first, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.CloseWithError(0, "done")
	// Accept the next handshake while the supervisor's retry timer runs.
	wait, stop := context.WithCancel(ctx)
	defer stop()
	result := make(chan error, 1)
	go func() {
		second, err := listener.Accept(wait)
		if err == nil {
			_ = second.CloseWithError(0, "done")
		}
		result <- err
	}()
	select {
	case <-r.done:
		stop()
		<-result
		t.Fatalf("worker exited before Open, retries %d, logs %v", logs.FilterMessage("VPN client unavailable, retrying").Len(), logs.All())
	case err := <-result:
		if err != nil {
			t.Fatal("expected retry for stream allocation failure", err)
		}
	}
}

func TestAcceptanceValidateListener(t *testing.T) {
	cfg := client.Config{HTTPListen: "127.0.0.1:65536", DefaultOutbound: "direct"}
	r, err := acquireClient(t.Name(), cfg)
	if err != nil {
		return
	}
	defer releaseClient(r)
	core, logs := observer.New(zap.InfoLevel)
	app := &App{clientLeases: map[string]*clientRuntime{t.Name(): r}, logger: zap.New(core)}
	if err := app.Start(); err != nil {
		return
	}
	for range 80 {
		if logs.FilterMessage("VPN client unavailable, retrying").Len() > 0 {
			t.Fatalf("app.Start succeeded and scheduled retry for port 65536: %v", logs.All())
		}
		time.Sleep(time.Millisecond * 10)
	}
	t.Error("accepted permanently invalid port")
}
