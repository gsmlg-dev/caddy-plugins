//go:build linux

package mdns

import (
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

func networkPeer(t *testing.T, name string, family byte) *socketHub {
	t.Helper()
	peerNamespace, err := os.Open(os.Getenv("VPN_MDNS_" + strings.ToUpper(name) + "_NS"))
	if err != nil {
		t.Fatal(err)
	}
	defer peerNamespace.Close()
	originalNamespace, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer originalNamespace.Close()
	runtime.LockOSThread()
	if err = unix.Setns(int(peerNamespace.Fd()), unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	iface, interfaceErr := net.InterfaceByName(name)
	var h *socketHub
	if interfaceErr == nil {
		h, err = openSocket(iface, family)
	} else {
		err = interfaceErr
	}
	if restoreErr := unix.Setns(int(originalNamespace.Fd()), unix.CLONE_NEWNET); restoreErr != nil {
		panic(restoreErr)
	}
	runtime.UnlockOSThread()
	if err != nil {
		t.Fatal(err)
	}
	// Numeric zones refer to the socket's namespace, independent of net's
	// process-wide interface-name cache in the reflector namespace.
	h.iface.Name = strconv.Itoa(h.iface.Index)
	t.Cleanup(func() { _ = h.conn.Close() })
	return h
}
func readPeer(t *testing.T, h *socketHub, want string, unicast ...bool) *dns.Msg {
	t.Helper()
	if err := h.conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, MaxDNSSize+1)
	for {
		var n, ttl, index int
		var dst net.IP
		var err error
		if h.family == 4 {
			var cm *ipv4.ControlMessage
			n, cm, _, err = h.v4.ReadFrom(b)
			if cm != nil {
				ttl, index, dst = cm.TTL, cm.IfIndex, cm.Dst
			}
		} else {
			var cm *ipv6.ControlMessage
			n, cm, _, err = h.v6.ReadFrom(b)
			if cm != nil {
				ttl, index, dst = cm.HopLimit, cm.IfIndex, cm.Dst
			}
		}
		if err != nil {
			t.Fatalf("waiting on IPv%d %s for %s: %v", h.family, h.iface.Name, want, err)
		}
		if index != h.iface.Index {
			continue
		}
		p := new(dns.Msg)
		if err = p.Unpack(b[:n]); err != nil {
			continue
		}
		if strings.Contains(p.String(), want) {
			if ttl != 255 {
				t.Fatalf("mDNS TTL %d", ttl)
			}
			wantUnicast := len(unicast) != 0 && unicast[0]
			if dst.IsMulticast() == wantUnicast {
				continue
			}
			return p
		}
	}
}
func TestNetworkBidirectionalFamiliesAndIsolation(t *testing.T) {
	if os.Getenv("VPN_MDNS_NETWORK_TEST") != "1" {
		t.Skip("run ./vpn/mdns/test-network.sh in isolated network namespace")
	}
	for _, family := range []byte{4, 6} {
		t.Run(string(rune('0'+family)), func(t *testing.T) {
			cfg := func(vpn, lan string) *Config {
				return &Config{Interfaces: []string{vpn, lan}, IPv4: family == 4, IPv6: family == 6, Services: []string{"_ssh._tcp"}}
			}
			// Model an existing local responder such as Avahi sharing port
			// 5353. The interface-bound reflector must still receive QU replies.
			network, address := "udp4", "0.0.0.0:5353"
			if family == 6 {
				network, address = "udp6", "[::]:5353"
			}
			lc := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
				var socketErr error
				err := raw.Control(func(fd uintptr) {
					socketErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
					if socketErr == nil {
						socketErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
					}
				})
				if err != nil {
					return err
				}
				return socketErr
			}}
			responder, err := lc.ListenPacket(context.Background(), network, address)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = responder.Close() })
			leftCfg, rightCfg := cfg("vpn0", "lan0"), cfg("vpn1", "lan1")
			left, err := Open(leftCfg, leftCfg.Offer())
			if err != nil {
				t.Fatal(err)
			}
			defer left.Close()
			right, err := Open(rightCfg, rightCfg.Offer())
			if err != nil {
				t.Fatal(err)
			}
			defer right.Close()
			// A responder starting after the reflector must not take its QU
			// replies either. Keep both listener orders active during the test.
			lateResponder, err := lc.ListenPacket(context.Background(), network, address)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = lateResponder.Close() })
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("left stats %+v, right stats %+v", left.Stats(), right.Stats())
					_ = responder.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
					buffer := make([]byte, 9100)
					for {
						n, source, readErr := responder.ReadFrom(buffer)
						if readErr != nil {
							break
						}
						msg := new(dns.Msg)
						if unpackErr := msg.Unpack(buffer[:n]); unpackErr == nil {
							t.Logf("wildcard socket from %s received %s", source, msg)
						}
					}
				}
			})
			bridgeDone := make(chan struct{})
			go func() {
				for b := range left.Outgoing() {
					right.Receive(b)
				}
				close(bridgeDone)
			}()
			go func() {
				for b := range right.Outgoing() {
					left.Receive(b)
				}
			}()
			lp, rp := networkPeer(t, "peer0", family), networkPeer(t, "peer1", family)
			response := func(host string) *dns.Msg {
				m := new(dns.Msg)
				m.Response = true
				m.Answer = []dns.RR{rr(t, "_ssh._tcp.local. 120 IN PTR "+host+"._ssh._tcp.local."), rr(t, "_ipp._tcp.local. 120 IN PTR forbidden._ipp._tcp.local.")}
				m.Extra = []dns.RR{rr(t, host+"._ssh._tcp.local. 120 IN SRV 0 0 22 "+host+".local."), rr(t, host+".local. 120 IN A 192.0.2.22"), rr(t, "forbidden._ipp._tcp.local. 120 IN SRV 0 0 631 forbidden.local."), rr(t, "forbidden.local. 120 IN A 192.0.2.99")}
				return m
			}
			if err = lp.write(wire(t, response("left")), nil); err != nil {
				t.Fatal(err)
			}
			received := readPeer(t, rp, "left._ssh._tcp.local.")
			if strings.Contains(received.String(), "forbidden") || strings.Contains(received.String(), "_ipp") {
				t.Fatalf("service leak %s", received)
			}
			if err = rp.write(wire(t, response("right")), nil); err != nil {
				t.Fatal(err)
			}
			received = readPeer(t, lp, "right._ssh._tcp.local.")
			if strings.Contains(received.String(), "forbidden") {
				t.Fatalf("service leak %s", received)
			}
			// A QU query crosses the VPN without disclosing a forwarding target.
			// Its reply may return only to the saved source on the origin LAN.
			query := new(dns.Msg)
			query.Question = []dns.Question{{Name: "quhost._ssh._tcp.local.", Qtype: dns.TypeSRV, Qclass: dns.ClassINET | 0x8000}}
			if err = lp.write(wire(t, query), nil); err != nil {
				t.Fatal(err)
			}
			readPeer(t, rp, "quhost._ssh._tcp.local.")
			target := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 5353}
			if family == 6 {
				target.IP, target.Zone = net.ParseIP("fe80::3"), strconv.Itoa(rp.iface.Index)
			}
			if err = rp.write(wire(t, response("quhost")), target); err != nil {
				t.Fatal(err)
			}
			received = readPeer(t, lp, "quhost._ssh._tcp.local.", true)
			if strings.Contains(received.String(), "forbidden") {
				t.Fatalf("QU service leak %s", received)
			}
			goodbye := response("goodbye")
			for _, records := range [][]dns.RR{goodbye.Answer, goodbye.Extra} {
				for _, record := range records {
					record.Header().Ttl = 0
				}
			}
			if err = lp.write(wire(t, goodbye), nil); err != nil {
				t.Fatal(err)
			}
			received = readPeer(t, rp, "goodbye._ssh._tcp.local.")
			if received.Answer[0].Header().Ttl != 0 {
				t.Fatal("goodbye TTL changed")
			}
			// A second authenticated identity on the same LAN must never receive
			// packets re-emitted by another session into that shared LAN socket.
			observer, err := Open(leftCfg, leftCfg.Offer())
			if err != nil {
				t.Fatal(err)
			}
			left.Receive(encodeFrame(family, 0, 0, wire(t, response("isolated"))))
			readPeer(t, lp, "isolated._ssh._tcp.local.")
			select {
			case b := <-observer.Outgoing():
				t.Fatalf("cross-identity reflection %x", b)
			case <-time.After(150 * time.Millisecond):
			}
			if err = left.Close(); err != nil {
				t.Fatal(err)
			}
			<-bridgeDone
			if err = lp.write(wire(t, response("survivor")), nil); err != nil {
				t.Fatal(err)
			}
			select {
			case packet := <-observer.Outgoing():
				frame, decodeErr := decodeFrame(packet)
				if decodeErr != nil || !strings.Contains(string(frame.data), "survivor") {
					t.Fatalf("remaining subscriber lost LAN socket: %x %v", packet, decodeErr)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("remaining subscriber lost LAN socket")
			}
			if err = observer.Close(); err != nil {
				t.Fatal(err)
			}
			if err = right.Close(); err != nil {
				t.Fatal(err)
			}
			sockets.Lock()
			n := len(sockets.hubs)
			sockets.Unlock()
			if n != 0 {
				t.Fatalf("%d leaked multicast sockets", n)
			}
			_ = responder.Close()
			_ = lateResponder.Close()
			// An exclusive bind proves the last session released kernel socket
			// ownership as well as the package's shared-socket registry.
			exclusive, err := net.ListenPacket(network, address)
			if err != nil {
				t.Fatalf("UDP 5353 remains owned after final session close: %v", err)
			}
			_ = exclusive.Close()
		})
	}
}
