package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/rules"
	"golang.org/x/net/dns/dnsmessage"
)

func TestInvalidConfigurationFailsBeforeNetwork(t *testing.T) {
	valid := func() Config {
		return Config{Outbounds: map[string]Remote{"edge": {Address: "127.0.0.1:443", ServerName: "vpn.test", Token: "test-token-long-enough"}}, DefaultOutbound: "edge"}
	}
	for _, modify := range []func(*Config){func(c *Config) { c.DefaultOutbound = "missing" }, func(c *Config) { c.SOCKSListen = "0.0.0.0:1080" }, func(c *Config) { c.Groups = map[string]Group{"cycle": {Type: "select", Members: []string{"cycle"}}} }, func(c *Config) { c.Groups = map[string]Group{"auto": {Type: "url-test", Members: []string{"edge"}}} }, func(c *Config) { c.TUN = &device.Config{}; c.Rules = []rules.Rule{{Type: "MATCH", Outbound: "DIRECT"}} }} {
		cfg := valid()
		modify(&cfg)
		if _, err := New(cfg); err == nil {
			t.Fatal("invalid configuration accepted", cfg)
		}
	}
}

func TestNewOwnsConfiguration(t *testing.T) {
	cfg := Config{
		Outbounds:       map[string]Remote{"edge": {Address: "127.0.0.1:443", ServerName: "vpn.test", Token: "test-token-long-enough", Protocols: []string{"h2"}}},
		Groups:          map[string]Group{"chosen": {Type: "select", Members: []string{"edge"}}},
		DefaultOutbound: "chosen",
		TUN:             &device.Config{Routes: []string{"192.0.2.0/24"}},
		Rules:           []rules.Rule{{Type: "DOMAIN", Value: "vpn.test", Outbound: "chosen"}},
		RuleSets:        map[string][]rules.Rule{"local": {{Type: "DOMAIN", Value: "host.test"}}},
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if g := cfg.Groups["chosen"]; g.Selected != "" || g.IntervalSeconds != 0 {
		t.Error("New applied group defaults to the caller's configuration")
	}
	cfg.Groups["chosen"].Members[0] = "direct"
	cfg.Outbounds["edge"].Protocols[0] = "quic"
	cfg.TUN.Routes[0] = "0.0.0.0/0"
	cfg.Rules[0].Outbound = "direct"
	cfg.RuleSets["local"][0].Value = "other.test"
	delete(cfg.Groups, "chosen")
	delete(cfg.Outbounds, "edge")
	g := c.cfg.Groups["chosen"]
	protocols := c.cfg.Outbounds["edge"].Protocols
	if g.Selected != "edge" || len(g.Members) != 1 || g.Members[0] != "edge" || len(protocols) != 1 || protocols[0] != "h2" ||
		c.cfg.TUN.Routes[0] != "192.0.2.0/24" || c.cfg.Rules[0].Outbound != "chosen" || c.cfg.RuleSets["local"][0].Value != "host.test" {
		t.Fatal("the client retained caller-owned configuration")
	}
}

func TestPolicyDeniedTargetDoesNotMarkServerUnhealthy(t *testing.T) {
	c := &Client{health: map[string]health{}, cfg: Config{Outbounds: map[string]Remote{"one": {}, "two": {}}, Groups: map[string]Group{"fallback": {Type: "fallback", Members: []string{"one", "two"}}}}}
	c.recordHealth("one", &protocol.RemoteError{Code: "denied", Message: "target denied"}, 0)
	selected, err := c.choose("fallback")
	if err != nil || selected != "one" {
		t.Fatal("policy rejection triggered failover")
	}
	c.recordHealth("one", errors.New("connection refused"), 0)
	selected, err = c.choose("fallback")
	if err != nil || selected != "two" {
		t.Fatal("unhealthy endpoint not skipped")
	}
	c.health["one"] = health{checked: true, healthy: false, checkedAt: time.Now().Add(-time.Minute)}
	selected, err = c.choose("fallback")
	if err != nil || selected != "one" {
		t.Fatal("endpoint never became eligible after cooldown")
	}
}

func TestURLTestPrefersHealthyOverExpiredFailureLatency(t *testing.T) {
	c := &Client{cfg: Config{Groups: map[string]Group{"auto": {Type: "url-test", Members: []string{"bad", "good"}}}}, health: map[string]health{"bad": {checked: true, healthy: false, checkedAt: time.Now().Add(-time.Minute), latency: time.Millisecond}, "good": {checked: true, healthy: true, checkedAt: time.Now(), latency: 100 * time.Millisecond}}}
	chosen, err := c.choose("auto")
	if err != nil || chosen != "good" {
		t.Fatal("failure latency outranked healthy member", chosen, err)
	}
}

func TestDNSCacheDoesNotGuessSharedAddressDomain(t *testing.T) {
	c := &Client{domains: map[netip.Addr]domainEntry{}}
	ip := netip.MustParseAddr("192.0.2.10")
	remember := func(name string) {
		n, _ := dnsmessage.NewName(name + ".")
		query := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
		answer := dnsmessage.Message{Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: ip.As4()}}}}
		c.rememberDNS(query, answer)
	}
	remember("one.example")
	if c.domainFor(ip) != "one.example" {
		t.Fatal("DNS domain missing")
	}
	remember("two.example")
	if c.domainFor(ip) != "" {
		t.Fatal("ambiguous shared IP incorrectly selected a domain")
	}
	c.domains[ip].names["two.example"] = time.Now().Add(-time.Second)
	if c.domainFor(ip) != "one.example" {
		t.Fatal("expired DNS mapping retained")
	}
}

func TestDirectDatagramCancellationAndDeadlineReset(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	conn, err := net.Dial("udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	session := &directUDP{Conn: conn}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := session.ReadPacket(ctx); done <- err }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled read blocked")
	}
	go func() {
		p := make([]byte, 10)
		n, addr, err := server.ReadFrom(p)
		if err == nil {
			_, _ = server.WriteTo(p[:n], addr)
		}
	}()
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err = session.WritePacket(ctx, []byte("after")); err != nil {
		t.Fatal(err)
	}
	p, err := session.ReadPacket(ctx)
	if err != nil || string(p) != "after" {
		t.Fatal("stale deadline affected later read", err)
	}
}
