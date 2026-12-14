package client

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func TestTCPResponseFrames(t *testing.T) {
	payload := strings.Repeat("x", 65535)
	wire := "\xff\xff" + payload + "\x00\x02\x00\x00\x00\x00"
	r := &tcpResponse{ReadCloser: io.NopCloser(iotest.OneByteReader(strings.NewReader(wire))), cancel: func() {}}
	if n, err := r.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read = %d, %v", n, err)
	}
	if got, err := io.ReadAll(r); err != nil || string(got) != payload+"\x00\x00" {
		t.Fatalf("decoded %d bytes, err = %v", len(got), err)
	}
	if err := r.sentFIN(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read after FIN = %v, want EOF", err)
	}
}

func TestTCPResponseTruncated(t *testing.T) {
	for _, wire := range []string{"", "\x00", "\x00\x02x", "\x00\x01x"} {
		r := &tcpResponse{ReadCloser: io.NopCloser(strings.NewReader(wire))}
		if _, err := io.ReadAll(r); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("truncated stream %q: got %v, want unexpected EOF", wire, err)
		}
	}
}

func TestTCPResponseRejectsDataAfterFIN(t *testing.T) {
	for _, uploadFirst := range []bool{false, true} {
		r := &tcpResponse{ReadCloser: io.NopCloser(strings.NewReader("\x00\x00x")), cancel: func() {}}
		first, second := r.sentFIN, func() error { _, err := io.ReadAll(r); return err }
		if !uploadFirst {
			first, second = second, first
		}
		if err := first(); err != nil {
			t.Fatalf("first FIN: %v", err)
		}
		if err := second(); err == nil || err == io.EOF {
			t.Errorf("accepted trailing data with uploadFirst=%v", uploadFirst)
		}
	}
}

func TestTCPResponseCancelWhileWaitingForHTTPEOF(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	body, peer := io.Pipe()
	defer body.Close()
	context.AfterFunc(ctx, func() { _ = peer.CloseWithError(ctx.Err()) })
	r := &tcpResponse{ReadCloser: body, cancel: cancel}
	if err := r.sentFIN(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(r)
		done <- err
	}()
	// Deliver logical FIN, but keep the HTTP response open.
	if _, err := peer.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("read = %v, want cancellation", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation did not unblock the second FIN")
	}
}
