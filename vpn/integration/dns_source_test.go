package integration_test

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/rules"
	"github.com/miekg/dns"
)

func TestDNSPeerRouting(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var requests atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		requests.Add(1)
		_ = w.WriteMsg(new(dns.Msg).SetReply(q))
	})
	for _, server := range []*dns.Server{{Listener: tcp}, {PacketConn: udp}} {
		server.Handler = handler
		done := make(chan error, 1)
		go func() { done <- server.ActivateAndServe() }()
		defer func() {
			if err := server.Shutdown(); err != nil {
				t.Error(err)
			}
			if err := <-done; err != nil {
				t.Error(err)
			}
		}()
	}

	for _, language := range []string{"go", "rust"} {
		for _, tc := range []struct {
			name, prefix, override string
			allowed                bool
		}{
			{"match", "127.0.0.1/32", "", true},
			{"miss", "192.0.2.1/32", "", false},
			{"override-reject", "127.0.0.1/32", "REJECT", false},
			{"override-direct", "192.0.2.1/32", "DIRECT", true},
		} {
			t.Run(language+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
				defer cancel()
				cfg := client.Config{
					Outbounds: map[string]client.Remote{}, DefaultOutbound: "REJECT",
					Rules:     []rules.Rule{{Type: "SRC-IP-CIDR", Value: tc.prefix, Outbound: "DIRECT"}},
					DNSListen: unusedTCPAddress(t), DNSUpstream: tcp.Addr().String(), DNSOutbound: tc.override,
				}
				if language == "rust" {
					startRustProxy(t, ctx, cfg)
				} else {
					c, err := client.New(cfg)
					if err != nil {
						t.Fatal(err)
					}
					if err = c.Start(ctx); err != nil {
						t.Fatal(err)
					}
					defer c.Close()
				}
				// Both clients start UDP before TCP. Wait for the actual listener.
				for {
					conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", cfg.DNSListen)
					if err == nil {
						_ = conn.Close()
						break
					}
					select {
					case <-ctx.Done():
						t.Fatalf("DNS listener did not start: %v", err)
					case <-time.After(10 * time.Millisecond):
					}
				}
				for _, network := range []string{"udp", "tcp"} {
					t.Run(network, func(t *testing.T) {
						before := requests.Load()
						q := new(dns.Msg).SetQuestion("peer.example.", dns.TypeA)
						resolver := dns.Client{Net: network, Timeout: 2 * time.Second}
						answer, _, err := resolver.ExchangeContext(ctx, q, cfg.DNSListen)
						if err != nil {
							t.Fatal(err)
						}
						wantCode, wantRequests := dns.RcodeServerFailure, int32(0)
						if tc.allowed {
							wantCode, wantRequests = dns.RcodeSuccess, 1
						}
						if got := requests.Load() - before; answer.Rcode != wantCode || got != wantRequests {
							t.Fatalf("RCode=%d, upstream requests=%d, want %d and %d", answer.Rcode, got, wantCode, wantRequests)
						}
					})
				}
			})
		}
	}
}
