package integration_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func TestDialTCPHTTPAuthenticationFailure(t *testing.T) {
	for _, transport := range []string{"h2", "h3"} {
		t.Run(transport, func(t *testing.T) {
			remote := endpoint(t)
			remote.Protocols = []string{transport}
			remote.Token = "incorrect-token-1234567890"
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := client.DialTCP(ctx, remote, tcpEcho(t))
			if conn != nil {
				_ = conn.Close()
				t.Fatal("bad token accepted")
			}
			var remoteErr *protocol.RemoteError
			if !errors.As(err, &remoteErr) || remoteErr.Code != "http_401" {
				t.Fatalf("expected an authentication error, got %v", err)
			}
		})
	}
}

func untrustedFallback(t *testing.T, transport string) client.Config {
	t.Helper()
	remote := endpoint(t)
	remote.CAFile = ""
	remote.Protocols = []string{transport}
	return client.Config{
		Outbounds:       map[string]client.Remote{"edge": remote},
		Groups:          map[string]client.Group{"auto": {Type: "fallback", Members: []string{"edge", "direct"}}},
		DefaultOutbound: "auto",
	}
}

func TestCertificateFailureDoesNotPromoteDirect(t *testing.T) {
	for _, transport := range []string{"h2", "h3", "quic"} {
		t.Run(transport, func(t *testing.T) {
			c, err := client.New(untrustedFallback(t, transport))
			if err != nil {
				t.Fatal(err)
			}
			target := tcpEcho(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			for attempt := 1; attempt <= 2; attempt++ {
				conn, err := c.DialContext(ctx, "tcp", target, "socks")
				if err == nil {
					conn.Close()
					t.Fatalf("attempt %d reached a target despite an untrusted VPN certificate", attempt)
				}
				var verify *tls.CertificateVerificationError
				var retryable *client.BeforeOpenError
				if !errors.As(err, &verify) || errors.As(err, &retryable) {
					t.Fatalf("attempt %d expected a terminal certificate error, got %v", attempt, err)
				}
			}
		})
	}
}

func TestRustCertificateFailureStopsDirectFallback(t *testing.T) {
	binary := os.Getenv("VPN_RUST_CLIENT")
	if binary == "" {
		t.Skip("set VPN_RUST_CLIENT to the built Rust gsmlg-vpn binary")
	}
	for _, transport := range []string{"h2", "h3", "quic"} {
		t.Run(transport, func(t *testing.T) {
			cfg := untrustedFallback(t, transport)
			data, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "client.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "--config", path, "tcp-probe", "--target", tcpEcho(t), "--data", "0102")
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), "terminal VPN handshake failure") {
				t.Fatalf("untrusted certificate did not stop fallback: %v, %s", err, out)
			}

		})
	}
}
