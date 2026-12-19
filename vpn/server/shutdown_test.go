package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func TestPacketHTTPResponseCancellation(t *testing.T) {
	for _, phase := range []string{"headers", "configuration", "data"} {
		for _, reason := range []string{"upload_eof", "control_then_upload_eof", "request_cancel", "association_close", "engine_close"} {
			t.Run(phase+"/"+reason, func(t *testing.T) {
				serverTLS, _ := testTLS(t)
				engine, err := New(testConfig(), serverTLS)
				if err != nil {
					t.Fatal(err)
				}
				a, b := device.Pipe(1)
				backendCreated := make(chan struct{})
				backendClosed := make(chan struct{})
				engine.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
					close(backendCreated)
					return &trackedPacketBackend{PacketConn: a, onClose: func() { close(backendClosed) }}, nil
				}
				reader, writer := io.Pipe()
				ctx, cancel := context.WithCancel(context.Background())
				request := httptest.NewRequest(http.MethodConnect, protocol.IPPath, reader).WithContext(ctx)
				// CONNECT's request-target parsing differs from ordinary URLs.
				// Set the service authority explicitly so this tests an association.
				request.Host = "vpn.test"
				request.ProtoMajor, request.ProtoMinor = 2, 0
				request.TLS = &tls.ConnectionState{ServerName: "vpn.test"}
				request.Header.Set(":protocol", "connect-ip")
				request.Header.Set("Capsule-Protocol", "?1")
				request.Header.Set("Authorization", "Bearer "+testConfig().Identities["alice"].Token)
				response := newBlockedResponse(phase == "headers")
				response.block.Store(phase == "configuration")
				wrapped := &httpDeadlineWrapper{blockedResponse: response}
				served := make(chan struct{})
				t.Cleanup(func() {
					cancel()
					_ = writer.Close()
					_ = response.SetWriteDeadline(time.Now())
					_ = b.Close()
					_ = engine.Close()
				})
				go func() { defer close(served); engine.ServeHTTP(wrapped, request) }()
				waitPacketHTTP(t, backendCreated, "packet backend creation")
				waitPacketHTTP(t, response.headerWritten, "HTTP status")
				if response.status != http.StatusOK {
					t.Fatalf("association status = %d, want 200", response.status)
				}
				if phase == "data" {
					waitPacketHTTP(t, response.configured, "initial IP configuration")
					response.block.Store(true)
					packet := ipv4Packet([4]byte{10, 1, 1, 1}, [4]byte{10, 77, 0, 2}, 53)
					if err := b.WritePacket(ctx, packet); err != nil {
						t.Fatal(err)
					}
				}
				waitPacketHTTP(t, response.writing, "blocked response output")
				closed := make(chan struct{})
				switch reason {
				case "upload_eof":
					_ = writer.Close()
				case "control_then_upload_eof":
					sendHTTPAddressRequest(t, writer)
					_ = writer.Close()
				case "request_cancel":
					cancel()
				case "association_close":
					// A replacement IP Open retires the old association even when
					// its request context and the gateway are still live.
					engine.mu.Lock()
					active := engine.ipSessions["alice"]
					engine.mu.Unlock()
					if active == nil {
						t.Fatal("no active IP association to replace")
					}
					if err := active.Close(); err != nil {
						t.Fatal(err)
					}
				case "engine_close":
					go func() { _ = engine.Close(); close(closed) }()
				}
				waitPacketHTTP(t, served, "handler exit after "+reason)
				waitPacketHTTP(t, backendClosed, "backend release")
				if wrapped.deadlines.Load() != 0 || response.writeDeadlines.Load() != 1 || response.readDeadlines.Load() != 1 {
					t.Fatalf("cancellation deadlines on wrapper/write/read = %d/%d/%d, want 0/1/1",
						wrapped.deadlines.Load(), response.writeDeadlines.Load(), response.readDeadlines.Load())
				}
				if reason == "engine_close" {
					waitPacketHTTP(t, closed, "engine shutdown")
				}
				engine.mu.Lock()
				defer engine.mu.Unlock()
				if engine.flows["alice"] != 0 || len(engine.ipSessions) != 0 || len(engine.httpRequests) != 0 {
					t.Fatalf("association leaked resources: flows=%v sessions=%d requests=%d", engine.flows, len(engine.ipSessions), len(engine.httpRequests))
				}
			})
		}
	}
}

func waitPacketHTTP(t *testing.T, done <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for " + description)
	}
}

// Like Caddy's idle timeout middleware, this writer keeps handler-owned
// deadline state. Cancellation must interrupt the stream below it.
type httpDeadlineWrapper struct {
	*blockedResponse
	deadlines atomic.Int32
}

func (w *httpDeadlineWrapper) Unwrap() http.ResponseWriter { return w.blockedResponse }
func (w *httpDeadlineWrapper) SetWriteDeadline(deadline time.Time) error {
	w.deadlines.Add(1)
	return w.blockedResponse.SetWriteDeadline(deadline)
}
func (w *httpDeadlineWrapper) SetReadDeadline(deadline time.Time) error {
	w.deadlines.Add(1)
	return w.blockedResponse.SetReadDeadline(deadline)
}

type blockedResponse struct {
	writeDeadlines, readDeadlines atomic.Int32

	headers                   http.Header
	headerWritten, configured chan struct{}
	writing, deadline         chan struct{}
	writingOnce, deadlineOnce sync.Once
	configuredOnce            sync.Once
	flushGate                 <-chan struct{}
	addressReplied            chan struct{}
	status                    int
	block                     atomic.Bool
	blockFlush                bool
	body                      bytes.Buffer
}

func newBlockedResponse(blockFlush bool) *blockedResponse {
	return &blockedResponse{
		headers: make(http.Header), headerWritten: make(chan struct{}), configured: make(chan struct{}), addressReplied: make(chan struct{}),
		writing: make(chan struct{}), deadline: make(chan struct{}), blockFlush: blockFlush,
	}
}

func (w *blockedResponse) Header() http.Header { return w.headers }
func (w *blockedResponse) WriteHeader(status int) {
	w.status = status
	close(w.headerWritten)
}
func (w *blockedResponse) FlushError() error {
	if !w.blockFlush {
		return nil
	}
	w.writingOnce.Do(func() { close(w.writing) })
	select {
	case <-w.deadline:
		return context.DeadlineExceeded
	case <-w.flushGate:
		return nil
	}
}
func (w *blockedResponse) Write(p []byte) (int, error) {
	if w.block.Load() {
		w.writingOnce.Do(func() { close(w.writing) })
		<-w.deadline
		return 0, context.DeadlineExceeded
	}
	n, _ := w.body.Write(p)
	reader := bytes.NewReader(w.body.Bytes())
	first, err := protocol.ReadCapsule(reader)
	if err == nil && first.Type == protocol.CapsuleAddressAssign {
		second, err := protocol.ReadCapsule(reader)
		if err == nil && second.Type == protocol.CapsuleRouteAdvertisement {
			w.configuredOnce.Do(func() { close(w.configured) })
			if third, err := protocol.ReadCapsule(reader); err == nil && third.Type == protocol.CapsuleAddressAssign {
				select {
				case <-w.addressReplied:
				default:
					close(w.addressReplied)
				}
			}
		}
	}
	return n, nil
}
func (w *blockedResponse) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		w.writeDeadlines.Add(1)
		w.deadlineOnce.Do(func() { close(w.deadline) })
	}
	return nil
}

func (w *blockedResponse) SetReadDeadline(deadline time.Time) error {
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		w.readDeadlines.Add(1)
	}
	return nil
}

func sendHTTPAddressRequest(t *testing.T, writer io.Writer) {
	t.Helper()
	encoded, err := protocol.EncodeAddresses([]protocol.Address{{RequestID: 9, Prefix: netip.MustParsePrefix("0.0.0.0/32")}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- protocol.WriteCapsule(writer, protocol.CapsuleAddressRequest, encoded) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upload reader stopped while response output was blocked")
	}
}

func TestPacketHTTPInitialConfigurationPrecedesQueuedAddressReply(t *testing.T) {
	serverTLS, _ := testTLS(t)
	engine, err := New(testConfig(), serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	a, b := device.Pipe(1)
	backendCreated := make(chan struct{})
	engine.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
		close(backendCreated)
		return a, nil
	}
	reader, writer := io.Pipe()
	request := httptest.NewRequest(http.MethodConnect, protocol.IPPath, reader)
	request.Host = "vpn.test"
	request.ProtoMajor, request.ProtoMinor = 2, 0
	request.TLS = &tls.ConnectionState{ServerName: "vpn.test"}
	request.Header.Set(":protocol", "connect-ip")
	request.Header.Set("Capsule-Protocol", "?1")
	request.Header.Set("Authorization", "Bearer "+testConfig().Identities["alice"].Token)
	response := newBlockedResponse(true)
	flushGate := make(chan struct{})
	response.flushGate = flushGate
	served := make(chan struct{})
	t.Cleanup(func() {
		_ = writer.Close()
		_ = response.SetWriteDeadline(time.Now())
		_ = b.Close()
		_ = engine.Close()
	})
	go func() { defer close(served); engine.ServeHTTP(response, request) }()
	waitPacketHTTP(t, backendCreated, "packet backend creation")
	waitPacketHTTP(t, response.writing, "initial response flush")
	if response.status != http.StatusOK {
		t.Fatalf("association status = %d, want 200", response.status)
	}
	sendHTTPAddressRequest(t, writer)
	close(flushGate)
	waitPacketHTTP(t, response.addressReplied, "queued address reply after initial configuration")
	_ = writer.Close()
	waitPacketHTTP(t, served, "association exit after upload EOF")
	output := bytes.NewReader(response.body.Bytes())
	for n, typ := range []uint64{protocol.CapsuleAddressAssign, protocol.CapsuleRouteAdvertisement, protocol.CapsuleAddressAssign} {
		capsule, err := protocol.ReadCapsule(output)
		if err != nil || capsule.Type != typ {
			t.Fatalf("capsule %d type=%d want=%d err=%v", n, capsule.Type, typ, err)
		}
		if n == 2 {
			addresses, err := protocol.DecodeAddresses(capsule.Data)
			if err != nil || len(addresses) != 2 || addresses[0].RequestID != 0 || addresses[1].RequestID != 9 || addresses[0].Prefix.String() != "10.77.0.2/32" || addresses[1].Prefix.String() != "10.77.0.2/32" {
				t.Fatalf("queued address reply=%+v err=%v", addresses, err)
			}
		}
	}
	if output.Len() != 0 {
		t.Fatalf("unexpected trailing response bytes: %d", output.Len())
	}
}
