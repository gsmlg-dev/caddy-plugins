package server

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func TestShutdownInterruptsBlockedHTTPResponse(t *testing.T) {
	serverTLS, _ := testTLS(t)
	engine, err := New(testConfig(), serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	a, b := device.Pipe(1)
	defer b.Close()
	engine.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) { return a, nil }
	reader, writer := io.Pipe()
	defer writer.Close()
	request := httptest.NewRequest(http.MethodConnect, "https://vpn.test"+protocol.IPPath, reader)
	request.ProtoMajor, request.ProtoMinor = 2, 0
	request.TLS = &tls.ConnectionState{ServerName: "vpn.test"}
	request.Header.Set(":protocol", "connect-ip")
	request.Header.Set("Capsule-Protocol", "?1")
	request.Header.Set("Authorization", "Bearer "+testConfig().Identities["alice"].Token)
	response := &blockedResponse{headers: make(http.Header), writing: make(chan struct{}), deadline: make(chan struct{})}
	defer response.SetWriteDeadline(time.Now())
	served := make(chan struct{})
	go func() { engine.ServeHTTP(response, request); close(served) }()
	select {
	case <-response.writing:
	case <-time.After(time.Second):
		t.Fatal("HTTP association did not start a response")
	}
	closed := make(chan struct{})
	go func() { _ = engine.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("shutdown was blocked by a peer that stopped reading")
	}
	<-served
}

type blockedResponse struct {
	headers           http.Header
	writing, deadline chan struct{}
	writingOnce       sync.Once
	deadlineOnce      sync.Once
}

func (w *blockedResponse) Header() http.Header { return w.headers }
func (w *blockedResponse) WriteHeader(int)     {}
func (w *blockedResponse) Flush()              {}
func (w *blockedResponse) Write([]byte) (int, error) {
	w.writingOnce.Do(func() { close(w.writing) })
	<-w.deadline
	return 0, context.DeadlineExceeded
}
func (w *blockedResponse) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		w.deadlineOnce.Do(func() { close(w.deadline) })
	}
	return nil
}
