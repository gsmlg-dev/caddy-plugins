//go:build go1.27 && !http2legacy

package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// A pipe lets the test own the peer's settings and flow-control windows.
func packetH2Peer(t *testing.T, ctx context.Context) (*http2.Framer, <-chan error, <-chan io.WriteCloser) {
	t.Helper()
	local, peer := net.Pipe()
	t.Cleanup(func() { local.Close(); peer.Close() })
	if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	req, err := requestFor(ctx, Remote{ServerName: "vpn.test", Token: "session-test-only"}, protocol.Open{Mode: "ip", MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	stream := make(chan io.WriteCloser, 1)
	go func() {
		cc, err := newPacketH2(ctx, local)
		if err == nil {
			var resp *http.Response
			var w io.WriteCloser
			resp, w, err = cc.open(req)
			if err == nil && resp.StatusCode == http.StatusOK {
				stream <- w
				result <- nil
				return
			}
		}
		_ = local.Close()
		result <- err
	}()
	var preface [len(http2.ClientPreface)]byte
	if _, err := io.ReadFull(peer, preface[:]); err != nil || string(preface[:]) != http2.ClientPreface {
		t.Fatalf("client preface: %v", err)
	}
	fr := http2.NewFramer(peer, peer)
	fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	if f, err := fr.ReadFrame(); err != nil || f.Header().Type != http2.FrameSettings {
		t.Fatalf("client SETTINGS: %T %v", f, err)
	}
	return fr, result, stream
}

func TestPacketH2RequiresExtendedConnectBeforeSendingCredentials(t *testing.T) {
	for _, scenario := range []string{"cancel", "unsupported", "zero_streams", "small_headers"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			fr, result, _ := packetH2Peer(t, ctx)
			enabled := http2.Setting{ID: http2.SettingEnableConnectProtocol, Val: 1}
			var err error
			switch scenario {
			case "cancel":
				cancel()
			case "unsupported":
				err = fr.WriteSettings()
			case "zero_streams":
				err = fr.WriteSettings(enabled, http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: 0})
			case "small_headers":
				err = fr.WriteSettings(enabled, http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: 64})
			}
			if err != nil {
				t.Fatal(err)
			}
			for {
				f, err := fr.ReadFrame()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil || f.Header().Type != http2.FrameSettings || !f.(*http2.SettingsFrame).IsAck() {
					t.Fatalf("unexpected frame before CONNECT: %T %v", f, err)
				}
			}
			if err := <-result; err == nil || (scenario == "cancel" && !errors.Is(err, context.Canceled)) {
				t.Fatalf("unexpected handshake result: %v", err)
			}
		})
	}
}

func TestPacketH2HandlesControlFramesDuringBlockedUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fr, result, stream := packetH2Peer(t, t.Context())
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
		w := <-stream
		defer w.Close()
		written := make(chan error, 1)
		go func() {
			_, err := w.Write([]byte("abc"))
			written <- err
		}()
		synctest.Wait()
		ping := [8]byte{42}
		if err := fr.WritePing(false, ping); err != nil {
			t.Fatal(err)
		}
		f, err = fr.ReadFrame()
		p, ok := f.(*http2.PingFrame)
		if err != nil || !ok || !p.IsAck() || p.Data != ping {
			t.Fatalf("want PING ACK before DATA: %T %v", f, err)
		}
		if err := fr.WriteWindowUpdate(1, 2); err != nil {
			t.Fatal(err)
		}
		f, err = fr.ReadFrame()
		d, ok := f.(*http2.DataFrame)
		if err != nil || !ok || d.StreamID != 1 || string(d.Data()) != "ab" {
			t.Fatalf("expected only the credited bytes: %T %v", f, err)
		}
		if err := fr.WriteRSTStream(1, http2.ErrCodeCancel); err != nil {
			t.Fatal(err)
		}
		var reset http2.StreamError
		if err := <-written; !errors.As(err, &reset) || reset.Code != http2.ErrCodeCancel {
			t.Fatalf("blocked write did not observe stream reset: %v", err)
		}
	})
}
