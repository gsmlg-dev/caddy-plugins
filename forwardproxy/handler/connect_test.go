package handler

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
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

func streamEndpoint(t *testing.T, protocol string, handler http.HandlerFunc) (string, http.RoundTripper) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	server.Client().Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
	transport := server.Client().Transport
	if protocol == "h3" {
		udp, err := net.ListenPacket("udp", server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = udp.Close() })
		quicServer := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(server.TLS), Handler: handler}
		go func() { _ = quicServer.Serve(udp) }()
		t.Cleanup(func() { _ = quicServer.Close() })
		h3 := &http3.Transport{TLSClientConfig: transport.(*http.Transport).TLSClientConfig.Clone()}
		t.Cleanup(func() { _ = h3.Close() })
		transport = h3
	}
	return server.URL, transport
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
			endpoint, transport := streamEndpoint(t, tc.protocol, handler)

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer writer.Close()
			req, err := http.NewRequestWithContext(ctx, http.MethodConnect, endpoint, reader)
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
			// Once the response FIN arrives, finish the upload too. With a
			// native QUIC half-close the request stream is still writable.
			if tc.firstFIN == "origin" && tc.protocol == "h3" {
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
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

// A peer that has finished sending may still be waiting for a final upload.
// H2 uses the negotiated response framing. QUIC can send FIN independently.
func TestServeConnectUploadAfterOriginFIN(t *testing.T) {
	for _, proto := range []string{"h2", "h3"} {
		t.Run(proto, func(t *testing.T) {
			upstream, origin := tunnelTCPPair(t)
			done := make(chan error, 1)
			endpoint, transport := streamEndpoint(t, proto, func(w http.ResponseWriter, r *http.Request) {
				// Caddy's access logger wraps both the H2 and the H3 response writers.
				done <- serveConnect(caddyhttp.NewResponseRecorder(w, nil, nil), r, upstream)
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer writer.Close()
			req, err := http.NewRequestWithContext(ctx, http.MethodConnect, endpoint, reader)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "target.test:443"
			if proto == "h2" {
				req.Header.Set("Proxy-Tunnel-Framing", "chunked")
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var download io.Reader = resp.Body
			if proto == "h2" {
				if resp.Header.Get("Proxy-Tunnel-Framing") != "chunked" {
					t.Fatal("missing H2 framing acknowledgement")
				}
				download = httputil.NewChunkedReader(resp.Body)
			}
			if _, err := io.WriteString(origin, "ready"); err != nil {
				t.Fatal(err)
			}
			if err := origin.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if data, err := io.ReadAll(download); err != nil || string(data) != "ready" {
				t.Fatalf("download %q, err %v", data, err)
			}
			if _, err := io.WriteString(writer, "upload"); err != nil {
				t.Fatal(err)
			}
			writer.Close()
			if data, err := io.ReadAll(origin); err != nil || string(data) != "upload" {
				t.Fatalf("upload %q, err %v", data, err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("tunnel did not finish")
			}
		})
	}
}

func TestServeConnectOriginResetAbortsStream(t *testing.T) {
	for _, proto := range []string{"h2", "h3"} {
		t.Run(proto, func(t *testing.T) {
			upstream, origin := tunnelTCPPair(t)
			endpoint, transport := streamEndpoint(t, proto, func(w http.ResponseWriter, r *http.Request) {
				if err := serveConnect(w, r, upstream); err != nil {
					t.Error(err)
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer writer.Close()
			req, err := http.NewRequestWithContext(ctx, http.MethodConnect, endpoint, reader)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = "target.test:443"
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if _, err := io.WriteString(origin, "partial"); err != nil {
				t.Fatal(err)
			}
			readTunnelData(t, resp.Body, "partial")
			if err := origin.(*net.TCPConn).SetLinger(0); err != nil {
				t.Fatal(err)
			}
			origin.Close()
			if _, err := io.ReadAll(resp.Body); err == nil || ctx.Err() != nil {
				t.Fatalf("expected stream reset, got %v (context %v)", err, ctx.Err())
			}
		})
	}
}

// After an H3 send FIN, request cancellation no longer watches the upload.
// A peer that stops reading must not hold a blocked TCP write forever.
func TestDrainUploadReleasesStalledWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, writer := io.Pipe()
		defer writer.Close()
		upstream, origin := net.Pipe()
		defer origin.Close()
		uploaded := make(chan struct{})
		go func() {
			defer close(uploaded)
			if _, err := upstream.Write([]byte("blocked")); err == nil {
				t.Error("unexpected successful write")
			}
		}()
		synctest.Wait()
		drainUpload(nil, uploaded, client, upstream, time.Minute)
		<-uploaded
	})
}
