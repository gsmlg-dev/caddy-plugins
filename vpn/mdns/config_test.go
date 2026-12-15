package mdns

import "testing"

func TestConfigAndNegotiation(t *testing.T) {
	local := &Config{Interfaces: []string{"vpn0", "lan0"}, IPv4: true, IPv6: true, Services: []string{"_ssh._tcp", "_ipp._tcp"}}
	if err := local.Validate("vpn0"); err != nil {
		t.Fatal(err)
	}
	if got := local.Offer(); got != "mdns-v1/46/_ipp._tcp,_ssh._tcp" {
		t.Fatal(got)
	}
	got, err := Negotiate(local, []string{"ipv4", "mdns-v1/4/_airplay._tcp,_ssh._tcp"})
	if err != nil || got != "mdns-v1/4/_ssh._tcp" {
		t.Fatalf("%q %v", got, err)
	}
	for _, caps := range [][]string{nil, {"mdns-v1/6/_airplay._tcp"}} {
		if got, err := Negotiate(local, caps); err != nil || got != "" {
			t.Fatalf("%q %v", got, err)
		}
	}
	for _, raw := range []string{"mdns-v1/46/*", "mdns-v1/4/_airplay._tcp", "mdns-v1/44/*", "mdns-v1/4/", "mdns-v1/4/_SSH._tcp"} {
		if _, err := Selected(local, []string{raw}); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
	if _, err := Negotiate(local, []string{local.Offer(), local.Offer()}); err == nil {
		t.Fatal("accepted duplicate offer")
	}
	if got, err := Negotiate(nil, []string{"mdns-v1/4/*"}); err != nil || got != "" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestConfigRejectsUnsafeCombinations(t *testing.T) {
	for _, cfg := range []Config{
		{Interfaces: []string{"vpn0", "lan0"}},
		{Interfaces: []string{"vpn0", "vpn0"}, IPv4: true},
		{Interfaces: []string{"lan0", "vpn0"}, IPv4: true},
		{Interfaces: []string{"vpn0", "lan0"}, IPv4: true, Services: []string{}},
		{Interfaces: []string{"vpn0", "lan0"}, IPv4: true, Services: []string{"_ssh._tcp", "_ssh._tcp"}},
		{Interfaces: []string{"vpn0", "lan0"}, IPv4: true, Services: []string{"_ssh._tcp.local"}},
	} {
		if err := cfg.Validate("vpn0"); err == nil {
			t.Errorf("accepted %#v", cfg)
		}
	}
}
