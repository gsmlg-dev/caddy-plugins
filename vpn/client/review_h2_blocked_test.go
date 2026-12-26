package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// The peer keeps the tunnel open with no stream credit. A caller must be
// able to cancel its packet without waiting for the whole tunnel to stop.
func TestAcceptanceH2PacketWriteCancelledWhileWaitingForCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		life, stop := context.WithCancel(t.Context())
		defer stop()
		fr, result, stream := packetH2Peer(t, life)
		if err := fr.WriteSettings(http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
			t.Fatal(err)
		}
		if f, err := fr.ReadFrame(); err != nil || f.Header().Type != http2.FrameSettings || !f.(*http2.SettingsFrame).IsAck() {
			t.Fatalf("SETTINGS ACK: %T %v", f, err)
		}
		f, err := fr.ReadFrame()
		h, ok := f.(*http2.MetaHeadersFrame)
		if err != nil || !ok || h.StreamID != 1 || h.StreamEnded() || h.PseudoValue("protocol") != "connect-ip" {
			t.Fatalf("CONNECT-IP: %T %v", f, err)
		}
		var status bytes.Buffer
		if err := hpack.NewEncoder(&status).WriteField(hpack.HeaderField{Name: ":status", Value: "200"}); err != nil {
			t.Fatal(err)
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: status.Bytes()}); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		h2 := (<-stream).(*packetH2)
		s := &packetSession{
			ctx: life, cancel: stop, mode: "ip",
			conn:   &connection{protocol: "h2", h2: h2},
			stream: &httpStream{reader: h2, writer: h2, cancel: stop},
			info:   protocol.Reply{MTU: 1280},
		}
		defer s.Close()
		writeCtx, cancel := context.WithCancel(life)
		defer cancel()
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		done := make(chan error, 1)
		go func() { done <- s.WritePacket(writeCtx, packet) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("WritePacket did not wait for credit: %v", err)
		default:
		}
		// Waiting for the preceding writer to release the capsule lock
		// must be cancelable independently of that writer.
		queuedCtx, cancelQueued := context.WithCancel(life)
		queued := make(chan error, 1)
		go func() { queued <- s.WritePacket(queuedCtx, packet) }()
		synctest.Wait()
		cancelQueued()
		select {
		case err := <-queued:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("queued write: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("queued writer stayed blocked after cancellation")
		}

		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected caller cancellation, got %v", err)
			}
		case <-time.After(time.Second):
			_ = s.Close()
			t.Errorf("WritePacket still blocked 1s after caller cancellation with zero stream credit; closing the session returned %v", <-done)
		}

		// The zero-credit cancellation sent nothing. The same stream must
		// accept a new packet as soon as it gets credit again.
		if err := fr.WriteWindowUpdate(1, 1); err != nil {
			t.Fatal(err)
		}
		partial, cancelPartial := context.WithCancel(life)
		defer cancelPartial()
		go func() { done <- s.WritePacket(partial, packet) }()
		f, err = fr.ReadFrame()
		data, ok := f.(*http2.DataFrame)
		if err != nil || !ok || len(data.Data()) != 1 {
			t.Fatalf("expected a one-byte capsule prefix: %T %v", f, err)
		}
		synctest.Wait()
		cancelPartial()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("partial write: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("partial write stayed blocked after cancellation")
		}
		if _, err := fr.ReadFrame(); !errors.Is(err, io.EOF) {
			t.Fatalf("expected EOF after a partial capsule: %v", err)
		}
	})
}
