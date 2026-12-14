package integration_test

import (
	"net"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"golang.org/x/net/dns/dnsmessage"
)

func TestDNSDefaultTimeoutAllowsH2Fallback(t *testing.T) {
	remote := startEndpoint(t, false)
	remote.DialTimeoutMS = 0
	// Silently drop QUIC and H3 instead of receiving a fast ICMP refusal.
	blackhole, err := net.ListenPacket("udp", remote.Address)
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	resolver, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	go func() {
		var packet [512]byte
		n, peer, err := resolver.ReadFrom(packet[:])
		if err == nil && n >= 12 {
			packet[2] |= 0x80 // QR = response
			_, _ = resolver.WriteTo(packet[:n], peer)
		}
	}()
	addr := unusedTCPAddress(t)
	c, err := client.New(client.Config{
		Outbounds: map[string]client.Remote{"edge": remote}, DefaultOutbound: "edge",
		DNSListen: addr, DNSUpstream: resolver.LocalAddr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 42},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("fallback.example."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
	request, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Write(request); err != nil {
		t.Fatal(err)
	}
	var response [512]byte
	n, err := conn.Read(response[:])
	if err != nil {
		t.Fatal(err)
	}
	var reply dnsmessage.Message
	if err = reply.Unpack(response[:n]); err != nil {
		t.Fatal(err)
	}
	if !reply.Response || reply.ID != query.ID || reply.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("DNS after H2 fallback: %+v", reply.Header)
	}
}
