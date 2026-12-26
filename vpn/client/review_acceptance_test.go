package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"golang.org/x/net/dns/dnsmessage"
)

// A caller canceling a pending UDP Open must not change route health
// for the next, unrelated flow in the same group.
func TestAcceptanceCancelledUDPHealth(t *testing.T) {
	certs := httptest.NewTLSServer(nil)
	defer certs.Close()
	remote := testRemote(t, certs)
	remote.Protocols = []string{"quic", "h2"}
	remote.DialTimeoutMS = 10000
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: certs.TLS.Certificates, NextProtos: []string{protocol.ALPN},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	remote.Address = listener.Addr().String()
	c, err := New(Config{
		Outbounds:       map[string]Remote{"edge": remote},
		Groups:          map[string]Group{"auto": {Type: "fallback", Members: []string{"edge", "direct"}}},
		DefaultOutbound: "auto",
		SOCKSListen:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got, err := c.choose("auto"); err != nil || got != "edge" {
		t.Fatal(got, err)
	}

	guard, done := context.WithTimeout(t.Context(), 5*time.Second)
	defer done()
	ctx, cancel := context.WithCancel(guard)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		session, err := c.DialUDP(ctx, "example.test:53", "socks")
		if session != nil {
			_ = session.Close()
		}
		result <- err
	}()
	conn, err := listener.Accept(guard)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "test done")
	stream, err := conn.AcceptStream(guard)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetReadDeadline(time.Now().Add(2 * time.Second))
	var open protocol.Open
	if err := protocol.ReadControl(stream, &open); err != nil || open.Mode != "udp" {
		t.Fatalf("expected UDP Open, got mode %q and error %v", open.Mode, err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected cancellation, got %v", err)
		}
	case <-guard.Done():
		t.Fatal("Open did not stop on cancellation")
	}
	if got, err := c.choose("auto"); err != nil || got != "edge" {
		t.Errorf("after caller canceled Open next selection was %s, err=%v; want edge", got, err)
	}
}

func TestAcceptanceDNSCompression(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("sizes.test.", dns.TypeA)
	m.Response = true
	m.Compress = false
	for i := range 20 {
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: "sizes.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.IPv4(192, 0, 2, byte(i+1))})
	}
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var a dnsmessage.Message
	if err := a.Unpack(wire); err != nil {
		t.Fatal(err)
	}
	out, err := truncateDNS(wire, a, 512)
	if err != nil {
		t.Fatal(err)
	}
	var got dns.Msg
	if err := got.Unpack(out); err != nil {
		t.Fatal(err)
	}
	if len(wire) <= 512 {
		t.Fatal("fixture should require compression")
	}
	m.Truncate(512)
	t.Logf("original=%d returned=%d, answers=%d/20, library TC=%v, returned TC=%v", len(wire), len(out), len(got.Answer), m.Truncated, got.Truncated)
	if got.Truncated || len(got.Answer) != 20 || len(out) > 512 {
		t.Error("expected the complete answer within 512 bytes with TC clear")
	}
}

// Advance a fake clock while the worker is still dialing.
func TestAcceptanceQueueExpiry(t *testing.T) {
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

		if !f.enqueue(packet, binding) {
			t.Fatal("priming")
		}
		synctest.Wait()
		for i := 0; i < maxTUNOutboundPackets; i++ {
			if !f.enqueue(packet, binding) {
				t.Fatalf("queue fill failed at %d", i)
			}
		}
		time.Sleep(tunPacketQueueLifetime + time.Second)
		synctest.Wait()
		fresh := f.enqueue(packet, binding)
		f.mu.Lock()
		t.Logf("after 31s with dial pending, queued=%d/%d accepted_fresh=%v", f.pending, maxTUNOutboundPackets, fresh)
		f.mu.Unlock()
		close(release)
		synctest.Wait()
		if !fresh {
			t.Fatalf("new packet rejected while all queued packets expired; dropped after dial=%d", c.dropped.Load())
		}
		ctx, cancel := context.WithTimeout(c.ctx, time.Second)
		defer cancel()
		if got, err := peer.ReadPacket(ctx); err != nil || !bytes.Equal(got, packet) {
			t.Fatalf("fresh retransmission was lost after expiry: %x, %v", got, err)
		}
		if dropped := c.dropped.Load(); dropped != maxTUNOutboundPackets+1 {
			t.Fatalf("expired packet count = %d", dropped)
		}
	})
}

func TestTUNGlobalExpiryDoesNotBlockReadyOutbound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, _, _, peer := newTUNTestClient(t, "127.0.0.1:443")
		f := newTUNForwarder(c)
		c.tunForwarder = f
		f.dial = func(ctx context.Context, _ Remote, _, _ string, _ int) (PacketSession, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		remote := c.cfg.Outbounds["slow"]
		remote.DialTimeoutMS = 120000
		var bindings []*flowBinding
		var packets [][]byte
		for i := range maxTUNQueuedPackets / maxTUNOutboundPackets {
			name := fmt.Sprintf("slow-%d", i)
			c.cfg.Outbounds[name] = remote
			packet := tunTestPacket(t, "192.0.2.1", uint16(1000+i))
			bindings = append(bindings, tunTestBinding(c, name, packet))
			packets = append(packets, packet)
		}
		for i, b := range bindings {
			if !f.enqueue(packets[i], b) {
				t.Fatal("failed to start dial")
			}
		}
		synctest.Wait()
		for i, b := range bindings {
			for range maxTUNOutboundPackets {
				if !f.enqueue(packets[i], b) {
					t.Fatal("failed to fill global queue")
				}
			}
		}
		ready := tunTestPacket(t, "192.0.2.2", 2345)
		fast := tunTestBinding(c, "fast", ready)
		if f.enqueue(ready, fast) {
			t.Fatal("global queue limit not enforced")
		}
		time.Sleep(tunPacketQueueLifetime + time.Second)
		if !f.enqueue(ready, fast) {
			t.Fatal("expired queues blocked a healthy outbound")
		}
		ctx, cancel := context.WithTimeout(c.ctx, time.Second)
		defer cancel()
		if got, err := peer.ReadPacket(ctx); err != nil || !bytes.Equal(got, ready) {
			t.Fatalf("ready outbound lost fresh packet: %x, %v", got, err)
		}
		if dropped := c.dropped.Load(); dropped != maxTUNQueuedPackets {
			t.Fatalf("expired packet count = %d", dropped)
		}
	})
}

func TestAcceptanceDNSPort(t *testing.T) {
	c, err := New(Config{DNSListen: "127.0.0.1:0", DNSUpstream: "127.0.0.1:53", DefaultOutbound: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	ua := c.resources[0].(net.PacketConn).LocalAddr().String()
	ta := c.resources[1].(net.Listener).Addr().String()
	if ua != ta {
		t.Errorf("UDP address %s differs from TCP address %s", ua, ta)
	}
}
