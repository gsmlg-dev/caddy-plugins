package client

import (
	"net/netip"
	"testing"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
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
