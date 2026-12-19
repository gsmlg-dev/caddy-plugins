package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/mdns"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
)

func TestTUNProactiveReconnectSharesPacketDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, peer := device.Pipe(1)
		defer peer.Close()
		release := make(chan struct{})
		var attempts atomic.Int32
		f.dial = func(ctx context.Context, _ Remote, _, _ string, _ int) (PacketSession, error) {
			attempts.Add(1)
			select {
			case <-release:
				return &tunTestSession{PacketConn: conn, addresses: []string{"10.77.0.2/32"}}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		result := make(chan error, 1)
		go func() { _, err := c.session("slow"); result <- err }()
		synctest.Wait()
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		if !f.enqueue(packet, tunTestBinding(c, "slow", packet)) {
			t.Fatal("packet waiting for proactive reconnect was rejected")
		}
		close(release)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		got, err := peer.ReadPacket(c.ctx)
		if err != nil || !bytes.Equal(got, packet) || attempts.Load() != 1 {
			t.Fatalf("proactive and packet setup diverged: %x, %v, attempts=%d", got, err, attempts.Load())
		}
	})
}

func TestTUNReconnectRequestCancelsWithForwarder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		f.dial = func(ctx context.Context, _ Remote, _, _ string, _ int) (PacketSession, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		result := make(chan error, 1)
		go func() { _, err := c.session("slow"); result <- err }()
		synctest.Wait()
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("reconnect request outlived cancellation: %v", err)
		}
	})
}

func TestTUNProactiveAmbiguousOpenDiscardsWaitingPackets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		release := make(chan struct{})
		var attempts atomic.Int32
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
			attempts.Add(1)
			<-release
			return nil, context.DeadlineExceeded
		}
		result := make(chan error, 1)
		go func() { _, err := c.session("slow"); result <- err }()
		synctest.Wait()
		for port := uint16(1234); port < 1236; port++ {
			packet := tunTestPacket(t, "192.0.2.1", port)
			if !f.enqueue(packet, tunTestBinding(c, "slow", packet)) {
				t.Fatal("packet waiting on proactive setup rejected")
			}
		}
		close(release)
		if err := <-result; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("ambiguous Open result changed: %v", err)
		}
		synctest.Wait()
		c.tunMu.Lock()
		retained := len(c.flows) != 0 || c.sessions["slow"] != nil
		c.tunMu.Unlock()
		c.mu.Lock()
		changedHealth := c.health["slow"].checked
		c.mu.Unlock()
		if attempts.Load() != 1 || c.dropped.Load() != 2 || retained || changedHealth {
			t.Fatalf("ambiguous proactive Open replayed queued data: attempts=%d, dropped=%d, retained=%v, health=%v", attempts.Load(), c.dropped.Load(), retained, changedHealth)
		}
	})
}

func TestTUNWrappedSessionDrainsConnectAndDisconnectHooks(t *testing.T) {
	c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
	f := newTUNForwarder(c)
	c.tunForwarder = f
	output := filepath.Join(t.TempDir(), "events")
	script := filepath.Join(t.TempDir(), "notify")
	quoted := "'" + strings.ReplaceAll(output, "'", "'\\''") + "'"
	program := "#!/bin/sh\nprintf '%s %s %s\\n' \"$VPN_EVENT\" \"$VPN_SESSION_ID\" \"$VPN_CLIENT_IP\" >> " + quoted + "\n"
	if err := os.WriteFile(script, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	events, err := c.hooks.Reserve("slow", script, script)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(c.ctx)
	local, peer := net.Pipe()
	defer peer.Close()
	session := &tunSession{events: events, packetSession: &packetSession{
		ctx: ctx, cancel: cancel, packets: make(chan []byte),
		conn: &connection{protocol: "h2", tcp: local},
		info: protocol.Reply{Version: 1, Status: "ok", MTU: 1280, SessionID: "test-session", Addresses: []string{"10.77.0.2/32"}},
	}}
	f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) { return session, nil }
	active, err := c.session("slow")
	if err != nil {
		t.Fatal(err)
	}
	if tunnelSession(active) != session {
		t.Fatal("forwarding lifetime wrapper lost its extension session")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(output)
	if err != nil || string(got) != "connect test-session 10.77.0.2\ndisconnect test-session 10.77.0.2\n" {
		t.Fatalf("shutdown did not drain ordered session hooks: %q, %v", got, err)
	}
}

type renewingTUN struct {
	*recordingTUN
	client *Client
}

func (d *renewingTUN) Reconfigure(ctx context.Context, old, next device.Config) error {
	// Observe the session registry during device I/O, before the worker returns.
	if !d.client.tunMu.TryLock() {
		return errors.New("TUN lock held during reconfiguration")
	}
	published := d.client.sessions[d.client.primary] != nil
	d.client.tunMu.Unlock()
	if published {
		return errors.New("primary session published before reconfiguration")
	}
	return d.recordingTUN.Reconfigure(ctx, old, next)
}

func TestTUNWorkerAppliesRenewedPrimaryBeforePublishing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		c.primary = "slow"
		c.cfg.TUN.Configure = true
		previous := device.Config{MTU: 1280, Configure: true, Addresses: []string{"10.77.0.2/32"}}
		c.applied = previous
		backend := &renewingTUN{
			recordingTUN: &recordingTUN{PacketConn: c.device, addresses: slices.Clone(previous.Addresses)},
			client:       c,
		}
		c.device = backend
		f := newTUNForwarder(c)
		c.tunForwarder = f
		local, peer := net.Pipe()
		defer peer.Close()
		ctx, cancel := context.WithCancel(c.ctx)
		session := &tunSession{packetSession: &packetSession{
			ctx: ctx, cancel: cancel, packets: make(chan []byte),
			conn: &connection{protocol: "h2", tcp: local},
			info: protocol.Reply{Version: 1, Status: "ok", MTU: 1280, SessionID: "renewed", Addresses: []string{"10.88.0.2/32"}, Capabilities: []string{"dhcpv4"}},
		}}
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) { return session, nil }
		active, err := c.session("slow")
		if err != nil {
			t.Fatal(err)
		}
		c.tunMu.Lock()
		published := active != nil && c.sessions["slow"] == active
		c.tunMu.Unlock()
		if !published || !slices.Equal(backend.addresses, []string{"10.88.0.2/32"}) || !slices.Equal(c.applied.Addresses, backend.addresses) {
			t.Fatalf("renewal did not publish a configured session: published=%v, backend=%v, applied=%v", published, backend.addresses, c.applied.Addresses)
		}
	})
}

type leasedTUNTestSession struct{ *tunTestSession }

func (s *leasedTUNTestSession) Info() protocol.Reply {
	info := s.tunTestSession.Info()
	info.Capabilities = []string{"dhcpv4"}
	return info
}

func TestIdlePrimaryRecoversWithoutReplacingDevice(t *testing.T) {
	for _, mode := range []string{"embedded", "dhcp", "standalone-static"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, host, first, peer := newTUNTestClient(t, "127.0.0.1:443")
				c.KeepPrimaryAlive = mode == "embedded"
				c.primary = "fast"
				if mode == "dhcp" {
					c.sessions[c.primary] = &leasedTUNTestSession{first}
				}
				f := newTUNForwarder(c)
				c.tunForwarder = f
				conn, recovered := device.Pipe(1)
				defer recovered.Close()
				var attempts atomic.Int32
				f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
					if attempts.Add(1) == 1 {
						return nil, &BeforeOpenError{Err: context.DeadlineExceeded}
					}
					return &tunTestSession{PacketConn: conn, addresses: first.addresses}, nil
				}
				s := c.sessions[c.primary]
				active := func() bool {
					c.tunMu.Lock()
					defer c.tunMu.Unlock()
					return c.sessions[c.primary] != nil
				}
				f.launch(f.maintainPrimary)
				f.launch(func() { c.readTunnel(c.primary, s) })
				f.launch(c.routePackets)
				_ = peer.Close()
				synctest.Wait()
				if active() || attempts.Load() != 0 {
					t.Fatal("lost primary was not retired before backoff")
				}
				if mode == "standalone-static" {
					time.Sleep(time.Minute)
					if attempts.Load() != 0 {
						t.Fatal("standalone static client should reconnect on demand")
					}
					return
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if attempts.Load() != 1 || active() {
					t.Fatal("expected one failed reconnect during the outage")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if attempts.Load() != 2 || !active() {
					t.Fatal("idle primary did not recover after backoff")
				}
				// A late read from the old generation must not retire the new session.
				c.readTunnel(c.primary, s)
				time.Sleep(time.Minute)
				synctest.Wait()
				packet := tunTestPacket(t, "198.51.100.1", 1234)
				ctx, cancel := context.WithTimeout(c.ctx, time.Second)
				defer cancel()
				if err := host.WritePacket(ctx, packet); err != nil {
					t.Fatal(err)
				}
				got, err := recovered.ReadPacket(ctx)
				if err != nil || !bytes.Equal(got, packet) || attempts.Load() != 2 {
					t.Fatalf("recovered session did not forward through the original device: %v, attempts=%d", err, attempts.Load())
				}
			})
		})
	}
}

func TestPrimaryMaintenanceStopsOnTerminalOpenOrShutdown(t *testing.T) {
	for _, failure := range []error{ErrTerminalOpen, &BeforeOpenError{Err: context.DeadlineExceeded}} {
		t.Run(failure.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, _, first, peer := newTUNTestClient(t, "127.0.0.1:443")
				c.primary, c.KeepPrimaryAlive = "fast", true
				f := newTUNForwarder(c)
				c.tunForwarder = f
				var attempts atomic.Int32
				f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
					attempts.Add(1)
					return nil, failure
				}
				f.launch(f.maintainPrimary)
				f.launch(func() { c.readTunnel(c.primary, first) })
				_ = peer.Close()
				synctest.Wait()
				time.Sleep(time.Second)
				synctest.Wait()
				if errors.Is(failure, ErrTerminalOpen) {
					time.Sleep(time.Minute)
					synctest.Wait()
				}
				start := time.Now()
				if err := c.Close(); err != nil || !time.Now().Equal(start) {
					t.Fatalf("shutdown waited on reconnect: %v", err)
				}
				time.Sleep(time.Minute)
				if attempts.Load() != 1 {
					t.Fatalf("unexpected automatic replay: %d attempts", attempts.Load())
				}
			})
		})
	}
}

func TestIdleReconnectDoesNotReplayTerminalPacketOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, first, peer := newTUNTestClient(t, "127.0.0.1:443")
		c.primary, c.KeepPrimaryAlive = "fast", true
		f := newTUNForwarder(c)
		c.tunForwarder = f
		var attempts atomic.Int32
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
			attempts.Add(1)
			return nil, ErrTerminalOpen
		}
		f.launch(f.maintainPrimary)
		f.launch(func() { c.readTunnel(c.primary, first) })
		_ = peer.Close()
		synctest.Wait()
		// New traffic arrives before the idle reconnect timer expires.
		packet := tunTestPacket(t, "198.51.100.1", 1234)
		if !f.enqueue(packet, tunTestBinding(c, c.primary, packet)) {
			t.Fatal("packet rejected before setup")
		}
		synctest.Wait()
		if attempts.Load() != 1 || c.dropped.Load() != 1 {
			t.Fatal("packet did not trigger a single failed Open")
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if attempts.Load() != 1 {
			t.Fatalf("background maintenance replayed a refused or ambiguous Open: %d attempts", attempts.Load())
		}
	})
}

func TestTUNQueuedOldLeaseSourceCannotEnterRenewedPrimary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		c.primary = "slow"
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, peer := device.Pipe(1)
		defer peer.Close()
		c.sessions["slow"] = &leasedTUNTestSession{&tunTestSession{PacketConn: conn, addresses: []string{"10.88.0.2/32"}}}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		binding := tunTestBinding(c, "slow", packet)
		if !f.enqueue(packet, binding) {
			t.Fatal("queued packet rejected")
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(c.ctx, time.Second)
		defer cancel()
		if _, err := peer.ReadPacket(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("old local lease was rewritten into the renewed session: %v", err)
		}
		c.tunMu.Lock()
		retained := c.flows[binding.key] != nil || len(c.reverse) != 0
		c.tunMu.Unlock()
		if retained || c.dropped.Load() != 1 {
			t.Fatal("old lease source retained a return mapping")
		}
	})
}

func TestNativeIPDiscoveryKeepsSingleControlReaderAndDatagrams(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	remote := testRemote(t, fixture)
	remote.Protocols = []string{"quic"}
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: fixture.TLS.Certificates, NextProtos: []string{protocol.ALPN},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	remote.Address = listener.Addr().String()
	offer := &mdns.Config{Interfaces: []string{"vpn0", "lan0"}, IPv4: true}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	request := make(chan protocol.Open, 1)
	control := make(chan struct{})
	serverResult := make(chan error, 1)
	packet := tunTestPacket(t, "192.0.2.1", 1234)
	go func() {
		conn, err := listener.Accept(ctx)
		if err != nil {
			serverResult <- err
			return
		}
		defer conn.CloseWithError(0, "test complete")
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			serverResult <- err
			return
		}
		var open protocol.Open
		if err = protocol.ReadControl(stream, &open); err != nil {
			serverResult <- err
			return
		}
		request <- open
		if err = protocol.WriteControl(stream, protocol.Reply{Version: 1, Status: "ok", MTU: 1280, Addresses: []string{"10.77.0.2/32"}, Capabilities: []string{offer.Offer()}}); err != nil {
			serverResult <- err
			return
		}
		data, err := protocol.EncodeDatagram(0, packet)
		if err == nil {
			err = conn.SendDatagram(data)
		}
		if err != nil {
			serverResult <- err
			return
		}
		select {
		case <-control:
		case <-ctx.Done():
			serverResult <- ctx.Err()
			return
		}
		changed, err := protocol.EncodeAddresses([]protocol.Address{{Prefix: netip.MustParsePrefix("10.88.0.2/32")}})
		if err == nil {
			err = protocol.WriteCapsule(stream, protocol.CapsuleAddressAssign, changed)
		}
		serverResult <- err
		<-ctx.Done() // Leave the control stream open while the client validates it.
	}()
	session, err := dialPacket(ctx, remote, "ip", "", 1280, offer)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	open := <-request
	if !slices.Contains(open.Capabilities, offer.Offer()) || !slices.Contains(open.Capabilities, protocol.DHCPOptionsCapability) {
		t.Fatalf("missing IP extension offers: %v", open.Capabilities)
	}
	got, err := session.ReadPacket(ctx)
	if err != nil || !bytes.Equal(got, packet) {
		t.Fatalf("native IP payload lost its DATAGRAM path: %x, %v", got, err)
	}
	close(control)
	if err := <-serverResult; err != nil {
		t.Fatal(err)
	}
	if _, err := session.ReadPacket(ctx); err == nil || !strings.Contains(err.Error(), "address capsule") {
		t.Fatalf("negotiated native control capsule was not validated: %v", err)
	}
	cancel()
}
