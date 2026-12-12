package handler

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func tunnelTCPPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	upstream, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	origin, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { origin.Close() })
	for _, conn := range []net.Conn{upstream, origin} {
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	return upstream, origin
}

func readTunnelData(t *testing.T, r io.Reader, want string) {
	t.Helper()
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(r, buf); err != nil || string(buf) != want {
		t.Fatalf("read %q, err = %v, want %q", buf, err, want)
	}
}

func TestServeConnectHTTP1BufferedData(t *testing.T) {
	upstream, origin := tunnelTCPPair(t)
	done := make(chan error, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		done <- serveConnect(w, r, upstream)
	}))
	defer server.Close()
	conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	const request = "CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\nping"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	client := bufio.NewReader(conn)
	readTunnelData(t, client, "HTTP/1.1 200 Connection Established\r\n\r\n")
	readTunnelData(t, origin, "ping")
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if extra, err := io.ReadAll(origin); err != nil || len(extra) > 0 {
		t.Fatalf("expected FIN, got %q, err = %v", extra, err)
	}
	if _, err := io.WriteString(origin, "pong"); err != nil {
		t.Fatal(err)
	}
	origin.Close()
	readTunnelData(t, client, "pong")
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CONNECT did not finish")
	}
}

func TestServeConnectMultiplexedStreams(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		firstFIN string
	}{
		{"h2", "client"},
		{"h3", "client"},
		{"h2", "origin"},
		{"h3", "origin"},
	} {
		t.Run(tc.protocol+"/"+tc.firstFIN, func(t *testing.T) {
			upstream, origin := tunnelTCPPair(t)
			done := make(chan error, 1)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				done <- serveConnect(w, r, upstream)
			})
			server := httptest.NewUnstartedServer(handler)
			server.EnableHTTP2 = true
			server.StartTLS()
			defer server.Close()
			transport := server.Client().Transport
			if tc.protocol == "h3" {
				udp, err := net.ListenPacket("udp", server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer udp.Close()
				quicServer := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(server.TLS), Handler: handler}
				go func() { _ = quicServer.Serve(udp) }()
				defer quicServer.Close()
				h3 := &http3.Transport{TLSClientConfig: transport.(*http.Transport).TLSClientConfig.Clone()}
				defer h3.Close()
				transport = h3
			}

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer writer.Close()
			req, err := http.NewRequestWithContext(ctx, http.MethodConnect, server.URL, reader)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "target.test:443"
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK || resp.TLS.NegotiatedProtocol != tc.protocol {
				t.Fatalf("got %s over %s", resp.Status, resp.Proto)
			}

			// Both sides can exchange small messages before either sends FIN.
			if _, err := io.WriteString(writer, "ping"); err != nil {
				t.Fatal(err)
			}
			readTunnelData(t, origin, "ping")
			if _, err := io.WriteString(origin, "pong"); err != nil {
				t.Fatal(err)
			}
			readTunnelData(t, resp.Body, "pong")
			if tc.firstFIN == "client" {
				writer.Close()
				if extra, err := io.ReadAll(origin); err != nil || len(extra) > 0 {
					t.Fatalf("expected FIN, got %q, err = %v", extra, err)
				}
			}
			if _, err := io.WriteString(origin, "tail"); err != nil {
				t.Fatal(err)
			}
			origin.Close()
			if tail, err := io.ReadAll(resp.Body); err != nil || string(tail) != "tail" {
				t.Fatalf("response tail = %q, err = %v", tail, err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("CONNECT did not finish")
			}
		})
	}
}

func TestServeConnectCanceledStreamClosesOrigin(t *testing.T) {
	upstream, origin := net.Pipe()
	defer origin.Close()
	defer upstream.Close()
	if err := origin.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader, writer := io.Pipe()
	defer writer.Close()
	req := httptest.NewRequestWithContext(ctx, http.MethodConnect, "target.test:443", reader)
	req.ProtoMajor = 2
	done := make(chan error, 1)
	go func() { done <- serveConnect(httptest.NewRecorder(), req, upstream) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation did not unblock tunnel")
	}
	if _, err := origin.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("origin connection still open: %v", err)
	}
}
