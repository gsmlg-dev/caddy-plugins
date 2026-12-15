package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/rules"
)

type tunTestSession struct {
	device.PacketConn
	addresses []string
	once      sync.Once
	closed    chan struct{}
	onClose   func()
}

func (s *tunTestSession) Info() protocol.Reply {
	return protocol.Reply{Version: 1, Status: "ok", MTU: 1280, Addresses: s.addresses}
}
func (s *tunTestSession) Protocol() string { return "test-packet" }
func (s *tunTestSession) Close() error {
	s.once.Do(func() {
		if s.onClose != nil {
			s.onClose()
		}
		_ = s.PacketConn.Close()
		if s.closed != nil {
			close(s.closed)
		}
	})
	return nil
}

func newTUNTestClient(t *testing.T, slowAddress string) (*Client, device.PacketConn, *tunTestSession, device.PacketConn) {
	t.Helper()
	remote := Remote{Address: slowAddress, ServerName: "vpn.test", Token: "test-token-long-enough", Protocols: []string{"h2"}, DialTimeoutMS: 3000}
	c, err := New(Config{
		Outbounds: map[string]Remote{"fast": remote, "slow": remote}, DefaultOutbound: "fast", TUN: &device.Config{MTU: 1280},
		Rules: []rules.Rule{{Type: "IP-CIDR", Value: "192.0.2.0/24", Outbound: "slow"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	// Keep the host-facing peer separately from the client interface.
	clientDevice, host := device.Pipe(32)
	c.device = clientDevice
	packet, peer := device.Pipe(32)
	fast := &tunTestSession{PacketConn: packet, addresses: []string{"10.77.0.2/32"}, closed: make(chan struct{})}
	c.sessions["fast"] = fast
	t.Cleanup(func() {
		_ = c.Close()
		_ = host.Close()
		_ = peer.Close()
	})
	return c, host, fast, peer
}

func tunTestBinding(c *Client, name string, packet []byte) *flowBinding {
	p, _ := protocol.ParseIPPacket(packet)
	b := &flowBinding{key: keyFor(p), outbound: name, last: time.Now()}
	c.tunMu.Lock()
	c.flows[b.key] = b
	c.tunMu.Unlock()
	return b
}

func tunTestPacket(t *testing.T, destination string, port uint16) []byte {
	t.Helper()
	return dnsTestPacket(t, netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr(destination), port, 8080, dnsTestQuery(t, port, "flow.example."))
}

func TestTUNDeduplicatesDialAndBoundsOutboundQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, host, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, peer := device.Pipe(maxTUNOutboundPackets + 1)
		defer peer.Close()
		session := &tunTestSession{PacketConn: conn, addresses: []string{"10.88.0.2/32"}, closed: make(chan struct{})}
		ready := make(chan struct{})
		var attempts atomic.Int32
		f.dial = func(ctx context.Context, _ Remote, _, _ string, _ int) (PacketSession, error) {
			attempts.Add(1)
			select {
			case <-ready:
				return session, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		binding := tunTestBinding(c, "slow", packet)
		if !f.enqueue(packet, binding) {
			t.Fatal("first packet rejected")
		}
		synctest.Wait()
		for i := range maxTUNOutboundPackets {
			if !f.enqueue(packet, binding) {
				t.Fatalf("queue rejected packet %d before its limit", i)
			}
		}
		if f.enqueue(packet, binding) {
			t.Fatal("outbound queue exceeded its limit")
		}
		if attempts.Load() != 1 {
			t.Fatalf("concurrent outbound setup attempts = %d", attempts.Load())
		}
		f.mu.Lock()
		pending := f.pending
		f.mu.Unlock()
		if pending != maxTUNOutboundPackets {
			t.Fatalf("queued packets = %d", pending)
		}
		close(ready)
		synctest.Wait()
		for range maxTUNOutboundPackets + 1 {
			got, err := peer.ReadPacket(c.ctx)
			if err != nil {
				t.Fatal(err)
			}
			p, err := protocol.ParseIPPacket(got)
			if err != nil || p.SrcIP.String() != "10.88.0.2" {
				t.Fatalf("queued packet lost address translation: %+v, %v", p, err)
			}
		}
		time.Sleep(2 * tunDialBudget(c.cfg.Outbounds["slow"]))
		select {
		case <-session.closed:
			t.Fatal("completed setup timer closed an active session")
		default:
		}
		if attempts.Load() != 1 {
			t.Fatal("successful queued packets triggered another dial")
		}
		reply := dnsTestPacket(t, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("10.88.0.2"), 8080, 1234, dnsTestQuery(t, 1234, "flow.example."))
		if err := peer.WritePacket(c.ctx, reply); err != nil {
			t.Fatal(err)
		}
		got, err := host.ReadPacket(c.ctx)
		if err != nil {
			t.Fatal(err)
		}
		p, err := protocol.ParseIPPacket(got)
		if err != nil || p.DstIP.String() != "10.77.0.2" {
			t.Fatalf("return mapping was not restored: %+v, %v", p, err)
		}
	})
}

func TestTUNParentCancellationInterruptsPendingDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		canceled := make(chan struct{})
		f.dial = func(ctx context.Context, _ Remote, _, _ string, _ int) (PacketSession, error) {
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		if !f.enqueue(packet, tunTestBinding(c, "slow", packet)) {
			t.Fatal("first packet rejected")
		}
		synctest.Wait()
		started := time.Now()
		c.cancel()
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if time.Since(started) != 0 {
			t.Fatal("parent cancellation waited for the setup timeout")
		}
		select {
		case <-canceled:
		default:
			t.Fatal("pending dial did not receive cancellation")
		}
	})
}

func TestTUNBoundsGlobalQueueAndWorkers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		f.dial = func(ctx context.Context, _ Remote, _, _ string, _ int) (PacketSession, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		// Keep every worker busy establishing its first association.
		for i := range maxTUNForwarders {
			name := fmt.Sprintf("edge%d", i)
			c.cfg.Outbounds[name] = c.cfg.Outbounds["slow"]
		}
		for i := range maxTUNForwarders {
			name := fmt.Sprintf("edge%d", i)
			if !f.enqueue(packet, &flowBinding{outbound: name}) {
				t.Fatalf("worker %d rejected before its limit", i)
			}
		}
		synctest.Wait()
		if f.enqueue(packet, &flowBinding{outbound: "overflow"}) {
			t.Fatal("worker budget exceeded")
		}
		for i := range maxTUNQueuedPackets {
			name := fmt.Sprintf("edge%d", i/maxTUNOutboundPackets)
			if !f.enqueue(packet, &flowBinding{outbound: name}) {
				t.Fatalf("global queue rejected packet %d before its limit", i)
			}
		}
		if f.enqueue(packet, &flowBinding{outbound: "edge63"}) {
			t.Fatal("global queue budget exceeded")
		}
		f.mu.Lock()
		pending, workers := f.pending, len(f.workers)
		f.mu.Unlock()
		if pending != maxTUNQueuedPackets || workers != maxTUNForwarders {
			t.Fatalf("queue/workers = %d/%d", pending, workers)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		f.mu.Lock()
		pending, workers = f.pending, len(f.workers)
		f.mu.Unlock()
		if pending != 0 || workers != 0 {
			t.Fatalf("shutdown retained %d queued packets and %d workers", pending, workers)
		}
	})
}

func TestTUNQueueTimeoutDiscardsWholePacketsAndKeepsReadySession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		remote := c.cfg.Outbounds["slow"]
		remote.DialTimeoutMS = 120000
		c.cfg.Outbounds["slow"] = remote
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, peer := device.Pipe(1)
		defer peer.Close()
		session := &tunTestSession{PacketConn: conn, addresses: []string{"10.77.0.2/32"}}
		release := make(chan struct{})
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
			<-release
			return session, nil
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		binding := tunTestBinding(c, "slow", packet)
		if !f.enqueue(packet, binding) || !f.enqueue(packet, binding) {
			t.Fatal("queue rejected test packets")
		}
		time.Sleep(tunPacketQueueLifetime + time.Second)
		close(release)
		synctest.Wait()
		if c.dropped.Load() != 2 {
			t.Fatalf("expired packets dropped = %d", c.dropped.Load())
		}
		binding = tunTestBinding(c, "slow", packet)
		if !f.enqueue(packet, binding) {
			t.Fatal("ready session rejected fresh packet")
		}
		got, err := peer.ReadPacket(c.ctx)
		if err != nil || !bytes.Equal(got, packet) {
			t.Fatalf("ready session did not send a complete fresh packet: %x, %v", got, err)
		}
	})
}

func TestTUNExpiredPacketKeepsNewerPendingFlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		remote := c.cfg.Outbounds["slow"]
		remote.DialTimeoutMS = 120000
		c.cfg.Outbounds["slow"] = remote
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, peer := device.Pipe(1)
		defer peer.Close()
		release := make(chan struct{})
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
			<-release
			return &tunTestSession{PacketConn: conn, addresses: []string{"10.77.0.2/32"}}, nil
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		binding := tunTestBinding(c, "slow", packet)
		if !f.enqueue(packet, binding) {
			t.Fatal("first packet rejected")
		}
		time.Sleep(tunPacketQueueLifetime - time.Second)
		if !f.enqueue(packet, binding) {
			t.Fatal("retransmission rejected")
		}
		time.Sleep(2 * time.Second)
		close(release)
		synctest.Wait()
		ctx, cancel := context.WithTimeout(c.ctx, time.Second)
		defer cancel()
		got, err := peer.ReadPacket(ctx)
		if err != nil || !bytes.Equal(got, packet) || c.dropped.Load() != 1 {
			t.Fatalf("fresh retransmission lost with expired packet: %x, %v, dropped=%d", got, err, c.dropped.Load())
		}
	})
}

func TestTUNBackpressuredWriteHasBoundedLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, session, _ := newTUNTestClient(t, "127.0.0.1:443")
		// Replace the normal session's pipe with a single-packet queue.
		old := session.PacketConn
		defer old.Close()
		conn, peer := device.Pipe(1)
		defer peer.Close()
		session.PacketConn = conn
		f := newTUNForwarder(c)
		c.tunForwarder = f
		packet := tunTestPacket(t, "198.51.100.1", 1234)
		binding := tunTestBinding(c, "fast", packet)
		if !f.enqueue(packet, binding) || !f.enqueue(packet, binding) {
			t.Fatal("queue rejected test packets")
		}
		synctest.Wait()
		time.Sleep(tunPacketQueueLifetime)
		synctest.Wait()
		select {
		case <-session.closed:
		default:
			t.Fatal("backpressured write retained the association")
		}
		if c.dropped.Load() == 0 {
			t.Fatal("timed out write was not counted as dropped")
		}
	})
}

func TestTUNPendingFlowKeepsChosenOutbound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, host, fast, fastPeer := newTUNTestClient(t, "127.0.0.1:443")
		c.cfg.Groups = map[string]Group{"both": {Type: "fallback", Members: []string{"slow", "fast"}}}
		var err error
		c.engine, err = rules.Compile(nil, nil, "both")
		if err != nil {
			t.Fatal(err)
		}
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, slowPeer := device.Pipe(4)
		defer slowPeer.Close()
		slow := &tunTestSession{PacketConn: conn, addresses: []string{"10.77.0.2/32"}}
		release := make(chan struct{})
		var attempts atomic.Int32
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
			attempts.Add(1)
			<-release
			return slow, nil
		}
		f.launch(func() { c.readTunnel("fast", fast) })
		f.launch(c.routePackets)
		packet := tunTestPacket(t, "198.51.100.1", 1234)
		if err = host.WritePacket(c.ctx, packet); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		c.recordHealth("slow", &BeforeOpenError{Err: errors.New("unavailable")}, 0)
		if err = host.WritePacket(c.ctx, packet); err != nil {
			t.Fatal(err)
		}
		other := tunTestPacket(t, "198.51.100.1", 1235)
		if err = host.WritePacket(c.ctx, other); err != nil {
			t.Fatal(err)
		}
		got, err := fastPeer.ReadPacket(c.ctx)
		if err != nil || !bytes.Equal(got, other) {
			t.Fatalf("new flow did not use the healthy member: %x, %v", got, err)
		}
		close(release)
		for range 2 {
			got, err = slowPeer.ReadPacket(c.ctx)
			if err != nil || !bytes.Equal(got, packet) {
				t.Fatalf("pending flow changed exits: %x, %v", got, err)
			}
		}
		if attempts.Load() != 1 {
			t.Fatalf("pending flow dialed %d times", attempts.Load())
		}
	})
}

func TestTUNCloseDoesNotHoldForwardingLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, session, _ := newTUNTestClient(t, "127.0.0.1:443")
		var closed atomic.Bool
		session.onClose = func() {
			_ = c.Status() // Requires tunMu and would deadlock under Close's lock.
			closed.Store(true)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if !closed.Load() {
			t.Fatal("session was not closed")
		}
	})
}

func TestTUNDialTimeoutDropsAttemptAndAllowsReconnect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, peer := device.Pipe(1)
		defer peer.Close()
		session := &tunTestSession{PacketConn: conn, addresses: []string{"10.77.0.2/32"}}
		var attempts atomic.Int32
		f.dial = func(ctx context.Context, _ Remote, _, _ string, _ int) (PacketSession, error) {
			if attempts.Add(1) == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return session, nil
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		binding := tunTestBinding(c, "slow", packet)
		if !f.enqueue(packet, binding) {
			t.Fatal("first packet rejected")
		}
		time.Sleep(tunDialBudget(c.cfg.Outbounds["slow"]))
		synctest.Wait()
		c.tunMu.Lock()
		retained := c.flows[binding.key] != nil || c.sessions["slow"] != nil
		c.tunMu.Unlock()
		if retained || c.dropped.Load() != 1 {
			t.Fatalf("failed attempt retained state or lost discard: retained=%v, dropped=%d", retained, c.dropped.Load())
		}
		binding = tunTestBinding(c, "slow", packet)
		if !f.enqueue(packet, binding) {
			t.Fatal("reconnect packet rejected")
		}
		got, err := peer.ReadPacket(c.ctx)
		if err != nil || !bytes.Equal(got, packet) || attempts.Load() != 2 {
			t.Fatalf("reconnect failed: %x, %v, attempts=%d", got, err, attempts.Load())
		}
	})
}

func TestTUNFailedOpenDiscardsWaitingPacketsWithoutReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		release := make(chan struct{})
		var attempts atomic.Int32
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
			attempts.Add(1)
			<-release
			return nil, &protocol.RemoteError{Code: "denied", Message: "policy denied"}
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		if !f.enqueue(packet, tunTestBinding(c, "slow", packet)) {
			t.Fatal("first packet rejected")
		}
		synctest.Wait()
		for i := range maxTUNOutboundPackets {
			packet := tunTestPacket(t, "192.0.2.1", uint16(2000+i))
			if !f.enqueue(packet, tunTestBinding(c, "slow", packet)) {
				t.Fatal("waiting packet rejected")
			}
		}
		close(release)
		synctest.Wait()
		if attempts.Load() != 1 || c.dropped.Load() != maxTUNOutboundPackets+1 {
			t.Fatalf("failed Open was replayed or retained data: attempts=%d, dropped=%d", attempts.Load(), c.dropped.Load())
		}
		c.tunMu.Lock()
		retained := len(c.flows) != 0 || c.sessions["slow"] != nil
		c.tunMu.Unlock()
		c.mu.Lock()
		markedUnhealthy := c.health["slow"].checked
		c.mu.Unlock()
		if retained || markedUnhealthy {
			t.Fatal("policy denial retained pending flows or promoted fallback")
		}
	})
}

func TestTUNAmbiguousOpenDoesNotPromoteDirect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		c.cfg.Groups = map[string]Group{"auto": {Type: "fallback", Members: []string{"slow", "direct"}}}
		f := newTUNForwarder(c)
		c.tunForwarder = f
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
			// No BeforeOpenError: the peer may already have accepted the IP Open.
			return nil, context.DeadlineExceeded
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		if !f.enqueue(packet, tunTestBinding(c, "slow", packet)) {
			t.Fatal("first packet rejected")
		}
		synctest.Wait()
		if selected, err := c.choose("auto"); err != nil || selected != "slow" {
			t.Fatalf("ambiguous IP Open changed retransmission route to %q, %v", selected, err)
		}
	})
}

func TestTUNStaleQueuedPacketDoesNotDialReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, old, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		var attempts atomic.Int32
		f.dial = func(context.Context, Remote, string, string, int) (PacketSession, error) {
			attempts.Add(1)
			return nil, &BeforeOpenError{Err: net.ErrClosed}
		}
		packet := tunTestPacket(t, "198.51.100.1", 1234)
		binding := tunTestBinding(c, "fast", packet)
		binding.session = old
		// Model readTunnel retiring the session before the worker dequeues.
		delete(c.sessions, "fast")
		c.removeFlow(binding)
		_ = old.Close()
		if !f.enqueue(packet, binding) {
			t.Fatal("queued packet rejected")
		}
		synctest.Wait()
		if attempts.Load() != 0 || c.dropped.Load() != 1 {
			t.Fatalf("stale packet triggered %d dials, dropped=%d", attempts.Load(), c.dropped.Load())
		}
	})
}

func TestTUNShutdownRejectsLateDialCompletion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, peer := device.Pipe(1)
		defer peer.Close()
		session := &tunTestSession{PacketConn: conn, addresses: []string{"10.77.0.2/32"}, closed: make(chan struct{})}
		release := make(chan struct{})
		f.dial = func(ctx context.Context, _ Remote, _, _ string, _ int) (PacketSession, error) {
			<-release // Model an I/O implementation completing after cancellation.
			return session, nil
		}
		packet := tunTestPacket(t, "192.0.2.1", 1234)
		if !f.enqueue(packet, tunTestBinding(c, "slow", packet)) {
			t.Fatal("first packet rejected")
		}
		synctest.Wait()
		done := make(chan error, 1)
		go func() { done <- c.Close() }()
		synctest.Wait()
		if f.ctx.Err() == nil {
			t.Fatal("shutdown did not cancel pending setup")
		}
		if f.enqueue(packet, &flowBinding{outbound: "slow"}) {
			t.Fatal("shutdown accepted another packet")
		}
		close(release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		select {
		case <-session.closed:
		default:
			t.Fatal("late successful session was leaked")
		}
		c.tunMu.Lock()
		retained := len(c.sessions) != 0 || len(c.flows) != 0 || len(c.reverse) != 0
		c.tunMu.Unlock()
		if retained {
			t.Fatal("late completion republished tunnel state")
		}
	})
}

func TestTUNQueuedPacketsKeepSessionGeneration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, old, _ := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		conn, peer := device.Pipe(1)
		defer peer.Close()
		replacement := &tunTestSession{PacketConn: conn, addresses: []string{"10.88.0.2/32"}}
		c.sessions["fast"] = replacement
		defer old.Close()
		packet := tunTestPacket(t, "198.51.100.1", 1234)
		binding := tunTestBinding(c, "fast", packet)
		binding.session = old
		if !f.enqueue(packet, binding) {
			t.Fatal("packet rejected")
		}
		synctest.Wait()
		ctx, cancel := context.WithTimeout(c.ctx, time.Millisecond)
		defer cancel()
		if _, err := peer.ReadPacket(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stale flow reached replacement session: %v", err)
		}
		c.tunMu.Lock()
		retained := c.flows[binding.key] != nil
		c.tunMu.Unlock()
		if retained || c.dropped.Load() != 1 {
			t.Fatal("stale flow was retained")
		}
	})
}

func TestTUNPendingOutboundDoesNotBlockEstablishedTraffic(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	c, host, fast, peer := newTUNTestClient(t, listener.Addr().String())
	c.tunForwarder = newTUNForwarder(c)
	c.tunForwarder.launch(func() { c.readTunnel("fast", fast) })
	c.tunForwarder.launch(c.routePackets)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	packet := tunTestPacket(t, "198.51.100.1", 1234)
	if err = host.WritePacket(ctx, packet); err != nil {
		t.Fatal(err)
	}
	if got, err := peer.ReadPacket(ctx); err != nil || !bytes.Equal(got, packet) {
		t.Fatalf("establish fast flow: %x, %v", got, err)
	}
	if err = host.WritePacket(ctx, tunTestPacket(t, "192.0.2.1", 1235)); err != nil {
		t.Fatal(err)
	}
	select {
	case stalled := <-accepted:
		defer stalled.Close()
	case <-ctx.Done():
		t.Fatal("slow outbound did not start its handshake")
	}
	if err = host.WritePacket(ctx, packet); err != nil {
		t.Fatal(err)
	}
	quick, stop := context.WithTimeout(ctx, 500*time.Millisecond)
	defer stop()
	if got, err := peer.ReadPacket(quick); err != nil || !bytes.Equal(got, packet) {
		t.Fatalf("pending outbound blocked established upload: %x, %v", got, err)
	}
	reply := dnsTestPacket(t, netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("10.77.0.2"), 8080, 1234, dnsTestQuery(t, 1234, "flow.example."))
	if err = peer.WritePacket(ctx, reply); err != nil {
		t.Fatal(err)
	}
	if got, err := host.ReadPacket(quick); err != nil || !bytes.Equal(got, reply) {
		t.Fatalf("pending outbound blocked established download: %x, %v", got, err)
	}
}
