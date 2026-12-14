package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go/http3"
)

func TestLegacyTCPPostPreservesRawResponse(t *testing.T) {
	remote := endpoint(t)
	ca, err := os.ReadFile(remote.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	tc := &tls.Config{ServerName: remote.ServerName, RootCAs: x509.NewCertPool()}
	if !tc.RootCAs.AppendCertsFromPEM(ca) {
		t.Fatal("invalid test CA")
	}
	path, err := protocol.TCPPath(tcpEcho(t))
	if err != nil {
		t.Fatal(err)
	}
	h2 := &http.Transport{TLSClientConfig: tc.Clone(), ForceAttemptHTTP2: true}
	defer h2.CloseIdleConnections()
	h3 := &http3.Transport{TLSClientConfig: tc.Clone()}
	defer h3.Close()
	for name, transport := range map[string]http.RoundTripper{"h2": h2, "h3": h3} {
		t.Run(name, func(t *testing.T) {
			payload := []byte("\x00\x00raw TCP data")
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+remote.Address+path, bytes.NewReader(payload))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = remote.ServerName
			req.Header.Set("Authorization", "Bearer "+testToken)
			req.Header.Set("Content-Type", protocol.TCPContentType)
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != 200 || resp.Header.Get(protocol.TCPFramingHeader) != "" || !bytes.Equal(got, payload) {
				t.Fatalf("legacy POST: %s, %q, %v", resp.Status, got, err)
			}
		})
	}
}

func TestTCPHalfClose(t *testing.T) {
	for _, transport := range []string{"quic", "h3", "h2"} {
		remote := endpoint(t)
		remote.Protocols = []string{transport}
		t.Run(transport+"/target-first", func(t *testing.T) {
			testTargetFIN(t, remote, client.DialTCP)
		})
		t.Run(transport+"/client-first", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			conn, err := client.DialTCP(ctx, remote, tcpEcho(t))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := io.WriteString(conn, "client-first"); err != nil {
				t.Fatal(err)
			}
			if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(conn); err != nil || string(got) != "client-first" {
				t.Fatalf("reply after client FIN: %q, %v", got, err)
			}
		})
	}
}

func testTargetFIN(t *testing.T, remote client.Remote, dial func(context.Context, client.Remote, string) (net.Conn, error)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline, _ := ctx.Deadline()
	listener.SetDeadline(deadline)
	conn, err := dial(ctx, remote, listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	target, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	target.SetDeadline(deadline)
	greeting := bytes.Repeat([]byte("response"), 10000)
	if _, err := target.Write(greeting); err != nil {
		t.Fatal(err)
	}
	if err := target.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(conn); err != nil || !bytes.Equal(got, greeting) {
		t.Fatalf("response before target FIN: %d bytes, %v", len(got), err)
	}

	// Upload only after seeing EOF. Exceed the flow-control windows and the
	// local proxy's buffers so a premature close cannot pass by buffering.
	payload := bytes.Repeat([]byte("upload-\x00"), 1<<17)
	written := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		if err == nil {
			err = conn.(interface{ CloseWrite() error }).CloseWrite()
		}
		written <- err
	}()
	got, err := io.ReadAll(target)
	if writeErr := <-written; writeErr != nil || err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("upload after target FIN: %d/%d bytes, write=%v read=%v", len(got), len(payload), writeErr, err)
	}
}

func TestProxyTargetFIN(t *testing.T) {
	for _, language := range []string{"go", "rust"} {
		for _, transport := range []string{"h3", "h2"} {
			t.Run(language+"/"+transport, func(t *testing.T) {
				remote := endpoint(t)
				remote.Protocols = []string{transport}
				testTargetFIN(t, remote, func(ctx context.Context, remote client.Remote, target string) (net.Conn, error) {
					cfg := client.Config{Outbounds: map[string]client.Remote{"edge": remote}, DefaultOutbound: "edge", HTTPListen: unusedTCPAddress(t)}
					if language == "rust" {
						startRustProxy(t, ctx, cfg)
					} else {
						core, err := client.New(cfg)
						if err != nil {
							t.Fatal(err)
						}
						if err = core.Start(ctx); err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = core.Close() })
					}
					return dialProxy(ctx, cfg.HTTPListen, target)
				})
			})
		}
	}
}

func startRustProxy(t *testing.T, ctx context.Context, cfg client.Config) {
	t.Helper()
	binary := os.Getenv("VPN_RUST_CLIENT")
	if binary == "" {
		t.Skip("set VPN_RUST_CLIENT to the built Rust gsmlg-vpn binary")
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "client.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binary, "--config", path, "run")
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Wait() })
}

func dialProxy(ctx context.Context, addr, target string) (net.Conn, error) {
	var conn net.Conn
	for {
		var err error
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("proxy CONNECT: %s", resp.Status)
	}
	return conn, nil
}
