package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"testing"
)

func testConfig() Config {
	return Config{ServerNames: []string{"vpn.test"}, MTU: 1280, Identities: map[string]Identity{"alice": {Token: "test-secret-at-least-32-characters", Modes: []string{"ip", "udp", "tcp"}, AllowedCIDRs: []string{"10.0.0.0/8", "127.0.0.0/8"}, Addresses: []string{"10.77.0.2/32"}, Routes: []string{"10.0.0.0/8"}}}}
}

func TestConfigRequiresExplicitAuthenticationAndEgress(t *testing.T) {
	cfg := testConfig()
	p := cfg.Identities["alice"]
	p.Token = ""
	cfg.Identities["alice"] = p
	if cfg.Validate() == nil {
		t.Fatal("anonymous identity accepted")
	}
	cfg = testConfig()
	p = cfg.Identities["alice"]
	p.AllowedCIDRs = nil
	cfg.Identities["alice"] = p
	if cfg.Validate() == nil {
		t.Fatal("implicit unrestricted egress accepted")
	}
	cfg = testConfig()
	p = cfg.Identities["alice"]
	p.Addresses = []string{"10.77.0.2/24"}
	cfg.Identities["alice"] = p
	if cfg.Validate() == nil {
		t.Fatal("ambiguous multi-host source assignment accepted")
	}
}

func ipv4Packet(src, dst [4]byte, port uint16) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8] = 64
	p[9] = 17
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	binary.BigEndian.PutUint16(p[20:22], 12345)
	binary.BigEndian.PutUint16(p[22:24], port)
	binary.BigEndian.PutUint16(p[24:26], 8)
	return p
}

func TestPacketPolicyRejectsSpoofingDeniedDestinationsAndFragments(t *testing.T) {
	cfg := testConfig()
	p := cfg.Identities["alice"]
	p.AllowedPorts = []uint16{53}
	cfg.Identities["alice"] = p
	c, err := compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	i := c.identities["alice"]
	valid := ipv4Packet([4]byte{10, 77, 0, 2}, [4]byte{10, 1, 1, 1}, 53)
	if err = i.checkPacket(valid, 1280); err != nil {
		t.Fatal(err)
	}
	for name, modify := range map[string]func([]byte){"source": func(p []byte) { p[15] = 3 }, "destination": func(p []byte) { p[16] = 8 }, "port": func(p []byte) { p[23] = 80 }, "fragment": func(p []byte) { p[6] = 0x20 }, "length": func(p []byte) { p[3]-- }} {
		t.Run(name, func(t *testing.T) {
			bad := append([]byte(nil), valid...)
			modify(bad)
			if i.checkPacket(bad, 1280) == nil {
				t.Fatal("forbidden packet accepted")
			}
		})
	}
}

func TestResolvedDestinationIsNumericAndACLChecked(t *testing.T) {
	c, err := compile(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	i := c.identities["alice"]
	if _, err = i.resolve(context.Background(), net.DefaultResolver, "192.0.2.1:443"); err == nil {
		t.Fatal("denied destination resolved")
	}
	got, err := i.resolve(context.Background(), net.DefaultResolver, "127.0.0.1:443")
	if err != nil || got != "127.0.0.1:443" {
		t.Fatalf("checked target=%q err=%v", got, err)
	}
}

func TestRejectExplicitlyEmptyAllowedPorts(t *testing.T) {
	cfg := testConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("omitted allowed_ports: %v", err)
	}
	p := cfg.Identities["alice"]
	p.AllowedPorts = []uint16{}
	cfg.Identities["alice"] = p
	// The Caddyfile adapter re-encodes identities loaded from JSON before
	// provisioning. An explicitly empty array must survive that round trip.
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Config
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if cfg.Validate() == nil || decoded.Validate() == nil {
		t.Fatal("empty port list silently allowed every port")
	}
}
