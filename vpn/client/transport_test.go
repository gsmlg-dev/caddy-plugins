package client

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/mdns"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
)

func TestAddressCapsuleComparesParsedPrefixes(t *testing.T) {
	data, err := protocol.EncodeAddresses([]protocol.Address{
		{Prefix: netip.MustParsePrefix("fd77::2/128")},
		{Prefix: netip.MustParsePrefix("10.77.0.2/32")},
	})
	if err != nil {
		t.Fatal(err)
	}
	capsule := protocol.Capsule{Type: protocol.CapsuleAddressAssign, Data: data}
	for _, tc := range []struct {
		address string
		valid   bool
	}{
		{"FD77:0000:0000:0000:0000:0000:0000:0002/128", true},
		{"fd77::3/128", false},
		{"fd77::2/127", false},
		{"invalid", false},
	} {
		s := packetSession{info: protocol.Reply{Addresses: []string{"10.77.0.2/32", tc.address}}}
		if err := s.validateConfiguration(capsule); (err == nil) != tc.valid {
			t.Errorf("validateConfiguration(%q) = %v, want valid=%t", tc.address, err, tc.valid)
		}
	}
}

func TestMDNSOfferOnlyOnTUN(t *testing.T) {
	cfg := &mdns.Config{Interfaces: []string{"vpn0", "eth0"}, IPv4: true}
	remote := Remote{ServerName: "vpn.test", Address: "127.0.0.1:4444", Token: "local-test-token-123", MDNS: cfg}
	o := protocol.Open{Mode: "ip", Version: 1}
	req, err := requestFor(t.Context(), remote, o)
	if err != nil || req.Header.Get("X-VPN-MDNS") != "" {
		t.Fatal("unsolicited mDNS", err)
	}
	o.Capabilities = []string{cfg.Offer()}
	req, err = requestFor(t.Context(), remote, o)
	if err != nil || req.Header.Get("X-VPN-MDNS") != "mdns-v1/4/*" {
		t.Fatal("missing mDNS negotiation", err)
	}
	cfg.Services = []string{}
	if _, err = New(Config{Outbounds: map[string]Remote{"edge": remote}, DefaultOutbound: "edge", TUN: &device.Config{Name: "vpn0"}}); err == nil {
		t.Fatal("JSON copy broadened empty service allowlist")
	}
}

func TestCancelPendingNativeIPHandshake(t *testing.T) {
	// Hold the authenticated Open without a reply, as during DHCP acquisition.
	test := httptest.NewTLSServer(nil)
	defer test.Close()
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: test.TLS.Certificates, NextProtos: []string{protocol.ALPN}}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: test.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	remote := Remote{ServerName: "example.com", Address: listener.Addr().String(), CAFile: ca, Token: "local-test-token-123", Protocols: []string{"quic"}, DialTimeoutMS: 5000}
	result := make(chan error, 1)
	go func() { _, err := DialPacket(ctx, remote, "ip", "", 1280); result <- err }()
	conn, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var open protocol.Open
	if err = protocol.ReadControl(stream, &open); err != nil {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("accepted incomplete handshake")
		}
	case <-time.After(time.Second):
		t.Fatal("cancellation left the native Open blocked")
	}
}

func TestRejectedDialReturnsNilPacketSession(t *testing.T) {
	session, err := DialPacket(t.Context(), Remote{}, "ip", "", 1280)
	if err == nil || session != nil {
		t.Fatalf("invalid remote returned a usable session: %v, %v", session, err)
	}
}
