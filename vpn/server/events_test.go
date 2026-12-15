package server

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
)

func TestSessionEventsFollowReadyAssociationAcrossReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hook")
	if err := os.WriteFile(path, []byte(`#!/bin/sh
echo "$VPN_EVENT/$VPN_SESSION_ID/$VPN_PROTOCOL/$VPN_CLIENT_ID/$VPN_CLIENT_IP/$VPN_INTERFACE/$VPN_REMOTE_ADDR/$VPN_DISCONNECT_REASON" >> "$0.log"
`), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	p := cfg.Identities["alice"]
	p.Device.Name = "vpn-test"
	p.OnConnect, p.OnDisconnect = path, path
	cfg.Identities["alice"] = p
	e, err := New(cfg, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
		a, b := device.Pipe(8)
		t.Cleanup(func() { b.Close() })
		return a, nil
	}
	if err = e.StartDevices(); err != nil {
		t.Fatal(err)
	}
	failed := openManagedAssociation(t, e)
	_ = failed.Close()
	var want []string
	for idx, reason := range []string{"replaced", "policy_revoked", "shutdown"} {
		a := openManagedAssociation(t, e)
		a.ready("quic", "127.0.0.1:9999")
		prefix := "/" + a.reply.SessionID + "/quic/alice/10.77.0.2/vpn-test/127.0.0.1:9999/"
		want = append(want, "connect"+prefix, "disconnect"+prefix+reason)
		if idx == 0 {
			if err = e.Configure(cfg, &tls.Config{}); err != nil || a.closed.Load() {
				t.Fatal("unrelated reload disrupted session", err)
			}
		}
		if idx == 1 {
			e.Revoke()
			_ = a.Close()
		}
	}
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path + ".log")
	if err != nil || strings.TrimSpace(string(got)) != strings.Join(want, "\n") {
		t.Fatalf("events: %s %v, want %v", got, err, want)
	}
}

// Silently discard both directions after authentication instead of closing
// either endpoint. Only the QUIC transport can detect this timeout.
type blackholeConn struct {
	net.PacketConn
	drop atomic.Bool
}

func (pc *blackholeConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := pc.PacketConn.ReadFrom(b)
		if !pc.drop.Load() || err != nil {
			return n, addr, err
		}
	}
}
func (pc *blackholeConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if pc.drop.Load() {
		return len(b), nil
	}
	return pc.PacketConn.WriteTo(b, addr)
}

func TestBlackholeTriggersOneTimeoutNotification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record")
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho \"$VPN_EVENT $VPN_DISCONNECT_REASON\" >> \"$0.log\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.IdleTimeout = time.Second
	person := cfg.Identities["alice"]
	person.OnConnect, person.OnDisconnect = path, path
	cfg.Identities["alice"] = person
	tc, cc := testTLS(t)
	e, err := New(cfg, tc)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	e.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
		a, b := device.Pipe(2)
		t.Cleanup(func() { b.Close() })
		return a, nil
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	wrapper := &blackholeConn{PacketConn: pc}
	go func() { _ = e.ServeQUIC(wrapper, nil) }()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	cc.NextProtos = []string{protocol.ALPN}
	q, err := quic.DialAddr(ctx, pc.LocalAddr().String(), cc, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400})
	if err != nil {
		t.Fatal(err)
	}
	defer q.CloseWithError(0, "")
	stream, err := q.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = protocol.WriteControl(stream, protocol.Open{Version: 1, Mode: "ip", Token: person.Token}); err != nil {
		t.Fatal(err)
	}
	var reply protocol.Reply
	if err = protocol.ReadControl(stream, &reply); err != nil || reply.Status != "ok" {
		t.Fatal(reply, err)
	}
	start := time.Now()
	wrapper.drop.Store(true)
	for {
		b, _ := os.ReadFile(path + ".log")
		if strings.Contains(string(b), "disconnect") {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("no timeout notification, got %s", b)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Logf("QUIC blackhole detected after %v", time.Since(start))
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path + ".log")
	if err != nil || string(b) != "connect \ndisconnect timeout\n" {
		t.Fatalf("wrong events %q: %v", b, err)
	}
}
