package client

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/rules"
)

func TestRoutingMetadataPreservesPeerPortAndNormalizesAddress(t *testing.T) {
	c := &Client{}
	for _, peer := range []netip.AddrPort{
		netip.MustParseAddrPort("[::ffff:127.0.0.1]:12345"),
		netip.MustParseAddrPort("[::1]:54321"),
		{}, // The existing public DialContext and DialUDP APIs have no peer.
	} {
		meta, err := c.metadata("udp", "192.0.2.1:53", "dns", peer)
		if err != nil || meta.SrcIP != peer.Addr().Unmap() || meta.SrcPort != peer.Port() || meta.DstPort != 53 {
			t.Fatalf("metadata for %s = %+v, %v", peer, meta, err)
		}
	}
}

func TestLocalProxySourceRules(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		var data [512]byte
		for {
			n, peer, err := udp.ReadFrom(data[:])
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(data[:n], peer)
		}
	}()

	// Each case requires a successful exchange. Missing metadata fails the
	// first case, and an unconditional match fails the second.
	for _, tc := range []struct{ name, prefix, outbound, fallback string }{
		{"match", "127.0.0.1/32", "DIRECT", "REJECT"},
		{"miss", "192.0.2.1/32", "REJECT", "DIRECT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(Config{
				DefaultOutbound: tc.fallback,
				Rules:           []rules.Rule{{Type: "SRC-IP-CIDR", Value: tc.prefix, Outbound: tc.outbound}},
			})
			if err != nil {
				t.Fatal(err)
			}
			socks := startLocalProxy(t, "socks", c)
			proxy := startLocalProxy(t, "http", c)
			addr := target.Listener.Addr().String()
			t.Run("socks-tcp", func(t *testing.T) {
				conn := socksGreeting(t, socks)
				address, err := encodeSOCKSAddress(addr)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Write(append([]byte{5, 1, 0}, address...)); err != nil {
					t.Fatal(err)
				}
				readSOCKSBound(t, conn)
			})
			t.Run("socks-udp", func(t *testing.T) {
				conn := socksGreeting(t, socks)
				if _, err := conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
					t.Fatal(err)
				}
				relay, err := net.Dial("udp", readSOCKSBound(t, conn))
				if err != nil {
					t.Fatal(err)
				}
				defer relay.Close()
				_ = relay.SetDeadline(time.Now().Add(2 * time.Second))
				address, err := encodeSOCKSAddress(udp.LocalAddr().String())
				if err != nil {
					t.Fatal(err)
				}
				frame := append(append([]byte{0, 0, 0}, address...), "peer"...)
				if _, err = relay.Write(frame); err != nil {
					t.Fatal(err)
				}
				var reply [512]byte
				n, err := relay.Read(reply[:])
				if err != nil || !bytes.Equal(reply[:n], frame) {
					t.Fatalf("UDP reply %x, %v", reply[:n], err)
				}
			})
			for _, method := range []string{"CONNECT", "GET"} {
				t.Run("http-"+method, func(t *testing.T) {
					conn, err := net.Dial("tcp", proxy)
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
					uri, status := addr, http.StatusOK
					if method == "GET" {
						uri, status = target.URL, http.StatusNoContent
					}
					if _, err := fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n", method, uri, addr); err != nil {
						t.Fatal(err)
					}
					response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
					if err != nil {
						t.Fatal(err)
					}
					defer response.Body.Close()
					if response.StatusCode != status {
						body, _ := io.ReadAll(response.Body)
						t.Fatalf("%s returned %s: %s", method, response.Status, body)
					}
				})
			}
		})
	}
}

func TestPublicDialPeerRouting(t *testing.T) {
	c, err := New(Config{DefaultOutbound: "reject", Rules: []rules.Rule{
		{Type: "SRC-IP-CIDR", Value: "192.0.2.0/24", Outbound: "direct"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	peer := netip.MustParseAddrPort("[::ffff:192.0.2.1]:5353")
	ctx := t.Context()
	target := ln.Addr().String()
	tcp, err := c.DialContextFrom(ctx, "tcp", target, "embedded", peer)
	if err != nil {
		t.Fatal(err)
	}
	tcp.Close()
	udp, err := c.DialUDPFrom(ctx, target, "embedded", peer)
	if err != nil {
		t.Fatal(err)
	}
	udp.Close()
	if tcp, err := c.DialContext(ctx, "tcp", target, "embedded"); err == nil {
		tcp.Close()
		t.Fatal("missing TCP peer matched source CIDR")
	}
	if udp, err := c.DialUDP(ctx, target, "embedded"); err == nil {
		udp.Close()
		t.Fatal("missing UDP peer matched source CIDR")
	}
}

func TestValidateLocalListenerPorts(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:65536", "127.0.0.1:", "127.0.0.1:-1", "[::ffff:127.0.0.1]:10001"} {
		if c, err := New(Config{DefaultOutbound: "direct", HTTPListen: addr, SOCKSListen: "127.0.0.1:10001"}); err == nil {
			c.Close()
			t.Errorf("accepted invalid/conflicting %q", addr)
		}
	}
	c, err := New(Config{DefaultOutbound: "direct", HTTPListen: "127.0.0.1:0", SOCKSListen: "127.0.0.1:0"})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
