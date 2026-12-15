package client

import (
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func TestPeerPingRequiresExactLocalAndAssignedAddress(t *testing.T) {
	peer := netip.MustParseAddr("10.100.24.1")
	local := netip.MustParseAddr("10.100.24.17")
	c := &Client{cfg: Config{
		Outbounds: map[string]Remote{"edge": {AllowPingFrom: peer}},
		TUN:       &device.Config{Addresses: []string{"10.100.24.17/24", "fd00::17/64"}},
	}}
	s := &localPacketSession{cfg: device.Config{Addresses: []string{"10.100.24.17/32", "fd00::17/128"}}}
	echo := protocol.IPPacket{Version: 4, HeaderLength: 20, Protocol: 1, SrcIP: peer, DstIP: local, Payload: []byte{8, 0, 0, 0, 0, 0, 0, 0}}
	if !c.allowPeerPing("edge", s, echo) || c.allowPeerPing("other", s, echo) {
		t.Fatal("peer exception must be specific to its configured outbound")
	}
	for name, modify := range map[string]func(*protocol.IPPacket){
		"source":            func(p *protocol.IPPacket) { p.SrcIP = peer.Next() },
		"other subnet host": func(p *protocol.IPPacket) { p.DstIP = local.Next() },
		"reply":             func(p *protocol.IPPacket) { p.Payload = make([]byte, 8) },
		"code":              func(p *protocol.IPPacket) { p.Payload = []byte{8, 1, 0, 0, 0, 0, 0, 0} },
		"truncated":         func(p *protocol.IPPacket) { p.Payload = p.Payload[:7] },
		"UDP":               func(p *protocol.IPPacket) { p.Protocol = 17 },
		"options":           func(p *protocol.IPPacket) { p.HeaderLength = 24 },
		"fragment":          func(p *protocol.IPPacket) { p.Fragmented = true },
	} {
		p := echo
		modify(&p)
		if c.allowPeerPing("edge", s, p) {
			t.Errorf("passed invalid echo: %s", name)
		}
	}
	for _, addr := range []string{"10.100.24.18/32", "10.100.24.0/24", "10.100.24.17/24"} {
		other := &localPacketSession{cfg: device.Config{Addresses: []string{addr}}}
		if c.allowPeerPing("edge", other, echo) {
			t.Errorf("accepted mismatched assignment %s", addr)
		}
	}
	c.cfg.Outbounds["edge"] = Remote{AllowPingFrom: netip.MustParseAddr("fd00::1")}
	v6 := protocol.IPPacket{Version: 6, HeaderLength: 40, Protocol: 58, SrcIP: netip.MustParseAddr("fd00::1"), DstIP: netip.MustParseAddr("fd00::17"), Payload: []byte{128, 0, 0, 0, 0, 0, 0, 0}}
	if !c.allowPeerPing("edge", s, v6) {
		t.Fatal("IPv6 echo request denied")
	}
	v6.HeaderLength += 8
	if c.allowPeerPing("edge", s, v6) {
		t.Fatal("IPv6 extension header accepted")
	}
}

func TestPeerPingWithoutReverseFlow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tun, host := device.Pipe(2)
	in, peer := device.Pipe(2)
	defer tun.Close()
	defer host.Close()
	defer peer.Close()
	s := &localPacketSession{PacketConn: in, cfg: device.Config{Addresses: []string{"10.100.24.17/32"}}}
	c := &Client{ctx: ctx, device: tun, sessions: map[string]PacketSession{"edge": s}, cfg: Config{
		TUN:       &device.Config{Addresses: []string{"10.100.24.17/24"}},
		Outbounds: map[string]Remote{"edge": {AllowPingFrom: netip.MustParseAddr("10.100.24.1")}},
	}}
	done := make(chan struct{})
	go func() { defer close(done); c.readTunnel("edge", s) }()
	packet := make([]byte, 28)
	packet[0], packet[8], packet[9], packet[20] = 0x45, 64, 1, 8
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], []byte{10, 100, 24, 2, 10, 100, 24, 17})
	if err := peer.WritePacket(ctx, packet); err != nil {
		t.Fatal(err)
	}
	packet[15] = 1
	if err := peer.WritePacket(ctx, packet); err != nil {
		t.Fatal(err)
	}
	got, err := host.ReadPacket(ctx)
	if err != nil || got[15] != 1 || c.dropped.Load() != 1 {
		t.Fatalf("unexpected peer ping %x, dropped %d, err %v", got, c.dropped.Load(), err)
	}
	cancel()
	<-done
}

func TestPeerPingRequiresUnicastSource(t *testing.T) {
	for _, raw := range []string{"0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "::1", "::ffff:10.1.2.3", "fd00::1%eth0"} {
		r := Remote{Address: "127.0.0.1:443", ServerName: "vpn.test", Token: "test-token-long-enough", AllowPingFrom: netip.MustParseAddr(raw)}
		if _, _, err := r.prepare(); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
