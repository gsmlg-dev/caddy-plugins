package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// The H2 peer does not advertise Extended CONNECT. No request can have
// reached it, so the caller should be free to select a different endpoint.
func TestAcceptanceH2MissingExtendedConnectIsBeforeOpen(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	remote := testRemote(t, fixture)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	limit := time.Now().Add(5 * time.Second)
	_ = listener.SetDeadline(limit)
	remote.Address = listener.Addr().String()
	remote.Protocols = []string{"h2"}
	remote.DialTimeoutMS = 2000
	serve := func() error {
		raw, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		defer raw.Close()
		_ = raw.SetDeadline(limit)
		conn := tls.Server(raw, &tls.Config{
			Certificates: fixture.TLS.Certificates,
			NextProtos:   []string{"h2"},
		})
		defer conn.Close()
		var preface [len(http2.ClientPreface)]byte
		if _, err := io.ReadFull(conn, preface[:]); err != nil {
			return err
		}
		if string(preface[:]) != http2.ClientPreface {
			return errors.New("missing client preface")
		}
		fr := http2.NewFramer(conn, conn)
		frame, err := fr.ReadFrame()
		if err != nil {
			return err
		}
		if frame.Header().Type != http2.FrameSettings {
			return fmt.Errorf("expected client SETTINGS, got %T", frame)
		}
		if err := fr.WriteSettings(); err != nil {
			return err
		}
		for {
			frame, err := fr.ReadFrame()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if frame.Header().StreamID != 0 {
				return fmt.Errorf("client opened stream %d despite missing support", frame.Header().StreamID)
			}
		}
	}
	served := make(chan error, 1)
	go func() { served <- serve() }()
	ctx, cancel := context.WithDeadline(t.Context(), limit)
	defer cancel()
	s, err := DialPacket(ctx, remote, "ip", "", 1280)
	if s != nil {
		_ = s.Close()
		t.Error("unexpected IP session")
	}
	if peerErr := <-served; peerErr != nil {
		t.Fatalf("H2 fixture: %v", peerErr)
	}
	var before *BeforeOpenError
	if !errors.As(err, &before) {
		t.Fatalf("peer omitted Extended CONNECT and saw no request stream, got %T (%v) instead of BeforeOpenError", err, err)
	}
}
