package client

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func localDNSQuery(t *testing.T, c *Client, network string, query dnsmessage.Message) (dnsmessage.Message, int) {
	t.Helper()
	raw, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	addr := c.resources[0].(net.PacketConn).LocalAddr()
	if network == "tcp" {
		addr = c.resources[1].(net.Listener).Addr()
		raw = append(binary.BigEndian.AppendUint16(nil, uint16(len(raw))), raw...)
	}
	conn, err := net.Dial(network, addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write(raw); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 65535)
	var n int
	if network == "tcp" {
		if _, err = io.ReadFull(conn, buffer[:2]); err != nil {
			t.Fatal(err)
		}
		n, err = io.ReadFull(conn, buffer[:binary.BigEndian.Uint16(buffer[:2])])
	} else {
		n, err = conn.Read(buffer)
	}
	if err != nil {
		t.Fatal(err)
	}
	var answer dnsmessage.Message
	if err := answer.Unpack(buffer[:n]); err != nil || !validDNSResponse(query, answer) {
		t.Fatalf("invalid %d-byte %s response: %v", n, network, err)
	}
	return answer, n
}

func TestDNSRetryRespectsOriginalUDPSizeAndCachesFullAnswer(t *testing.T) {
	for _, capacity := range []int{0, 128, 768, 1232, 4096} {
		t.Run(fmt.Sprintf("EDNS_%d", capacity), func(t *testing.T) {
			tcp, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			udp, err := net.ListenPacket("udp", tcp.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			query := dnsTestQuery(t, 123, "sizes.test.")
			if capacity != 0 {
				query.Additionals = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{
					Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: dnsmessage.Class(capacity),
				}, Body: &dnsmessage.OPTResource{}}}
			}
			answer := query
			answer.Response = true
			for i := 1; i <= 100; i++ {
				answer.Answers = append(answer.Answers, dnsTestA(t, "sizes.test.", fmt.Sprintf("192.0.2.%d", i), 60))
			}
			full, err := answer.Pack()
			if err != nil {
				t.Fatal(err)
			}
			var tcpRequests atomic.Int32
			go func() {
				for {
					conn, err := tcp.Accept()
					if err != nil {
						return
					}
					_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
					var n uint16
					if binary.Read(conn, binary.BigEndian, &n) == nil {
						if _, err = io.CopyN(io.Discard, conn, int64(n)); err == nil {
							tcpRequests.Add(1)
							_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(full))), full...))
						}
					}
					_ = conn.Close()
				}
			}()
			var offered atomic.Int32
			go func() {
				var data [2048]byte
				n, peer, err := udp.ReadFrom(data[:])
				if err != nil {
					return
				}
				var q dnsmessage.Message
				if q.Unpack(data[:n]) != nil {
					return
				}
				if len(q.Additionals) > 0 {
					offered.Store(int32(q.Additionals[0].Header.Class))
				}
				q.Response, q.Truncated = true, true
				truncated, _ := q.Pack()
				_, _ = udp.WriteTo(truncated, peer)
			}()
			c, err := New(Config{DNSListen: "127.0.0.1:0", DNSUpstream: tcp.Addr().String(), DefaultOutbound: "direct"})
			if err != nil {
				t.Fatal(err)
			}
			if err = c.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			reply, n := localDNSQuery(t, c, "udp", query)
			limit := max(512, capacity)
			if n > limit || reply.Truncated != (len(full) > limit) || len(reply.Answers) == 0 || reply.RCode != dnsmessage.RCodeSuccess {
				t.Fatalf("limit %d: got %d bytes, TC=%v, %d complete answers, code %v", limit, n, reply.Truncated, len(reply.Answers), reply.RCode)
			}
			if len(full) <= limit && len(reply.Answers) != 100 {
				t.Fatalf("lost answers despite client capacity: %d", len(reply.Answers))
			}
			if offered.Load() != int32(min(capacity, 1232)) || tcpRequests.Load() != 1 {
				t.Fatalf("UDP offered %d, TCP retries %d", offered.Load(), tcpRequests.Load())
			}
			if got := c.domainFor(netip.MustParseAddr("192.0.2.100")); got != "sizes.test" {
				t.Fatalf("last answer was not cached: %q", got)
			}
			reply, n = localDNSQuery(t, c, "tcp", query)
			if reply.Truncated || len(reply.Answers) != 100 || n != len(full) || tcpRequests.Load() != 2 {
				t.Fatalf("local TCP got %d bytes, TC=%v, %d answers, %d TCP requests", n, reply.Truncated, len(reply.Answers), tcpRequests.Load())
			}
		})
	}
}

func TestTruncateDNSOversizedEDNSOptions(t *testing.T) {
	query := dnsTestQuery(t, 42, "padded.test.")
	answer := query
	answer.Response = true
	answer.Additionals = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232},
		Body:   &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 12, Data: make([]byte, 2048)}}},
	}}
	wire, err := answer.Pack()
	if err != nil {
		t.Fatal(err)
	}
	got, err := truncateDNS(wire, answer, 512)
	if err != nil {
		t.Fatal(err)
	}
	var decoded dnsmessage.Message
	if err = decoded.Unpack(got); err != nil || len(got) > 512 || !decoded.Truncated || !validDNSResponse(query, decoded) ||
		len(decoded.Additionals) != 1 || decoded.Additionals[0].Header.Type != dnsmessage.TypeOPT {
		t.Fatalf("truncated EDNS reply: %d bytes, header %+v, %v", len(got), decoded.Header, err)
	}
}
