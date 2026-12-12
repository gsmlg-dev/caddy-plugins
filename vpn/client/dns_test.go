package client

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"golang.org/x/net/dns/dnsmessage"
)

func dnsTestName(t *testing.T, value string) dnsmessage.Name {
	t.Helper()
	name, err := dnsmessage.NewName(value)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func dnsTestQuery(t *testing.T, id uint16, name string) dnsmessage.Message {
	t.Helper()
	return dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsTestName(t, name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}
}

func dnsTestA(t *testing.T, name, address string, ttl uint32) dnsmessage.Resource {
	t.Helper()
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsTestName(t, name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.AResource{A: netip.MustParseAddr(address).As4()},
	}
}

func dnsTestCNAME(t *testing.T, from, to string, ttl uint32) dnsmessage.Resource {
	t.Helper()
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsTestName(t, from), Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.CNAMEResource{CNAME: dnsTestName(t, to)},
	}
}

func TestDNSCacheUsesMinimumCNAMEPathTTL(t *testing.T) {
	for _, test := range []struct {
		name                  string
		first, second, record uint32
		wantTTL               uint32
	}{
		{"first alias expires", 1, 120, 3600, 1},
		{"later alias expires", 60, 2, 3600, 2},
		{"address expires", 60, 120, 3, 3},
		{"cache cap", 7200, 8000, 10000, 3600},
		{"zero alias", 0, 60, 3600, 0},
		{"zero intermediate alias", 60, 0, 3600, 0},
		{"zero address", 60, 60, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &Client{}
			query := dnsTestQuery(t, 1, "entry.example.")
			answer := dnsmessage.Message{Answers: []dnsmessage.Resource{
				// Reverse ordering checks that TTL propagation does not depend
				// on the order in which answer records appear on the wire.
				dnsTestA(t, "final.example.", "203.0.113.9", test.record),
				dnsTestCNAME(t, "middle.example.", "final.example.", test.second),
				dnsTestCNAME(t, "entry.example.", "middle.example.", test.first),
				dnsTestA(t, "unrelated.example.", "203.0.113.10", 3600),
			}}
			before := time.Now()
			client.rememberDNS(query, answer)
			after := time.Now()
			address := netip.MustParseAddr("203.0.113.9")
			if test.wantTTL == 0 {
				if name := client.domainFor(address); name != "" {
					t.Fatal("zero-TTL path was cached", name)
				}
				return
			}
			if name := client.domainFor(address); name != "entry.example" {
				t.Fatal("missing alias association", name)
			}
			expires := client.domains[address].names["entry.example"]
			lifetime := time.Duration(test.wantTTL) * time.Second
			if expires.Before(before.Add(lifetime)) || expires.After(after.Add(lifetime)) {
				t.Fatalf("wrong association expiry: %v; expected TTL %d", expires, test.wantTTL)
			}
			if name := client.domainFor(netip.MustParseAddr("203.0.113.10")); name != "" {
				t.Fatal("unrelated answer was cached", name)
			}
		})
	}
}

func dnsTestPacket(t *testing.T, src, dst netip.Addr, srcPort, dstPort uint16, message dnsmessage.Message) []byte {
	t.Helper()
	payload, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	pseudo := append(append([]byte(nil), src.AsSlice()...), dst.AsSlice()...)
	var packet []byte
	if src.Is4() {
		packet = make([]byte, 20)
		packet[0], packet[8], packet[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)+len(udp)))
		copy(packet[12:16], src.AsSlice())
		copy(packet[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(packet[10:12], protocol.InternetChecksum(packet))
		pseudo = append(pseudo, 0, 17)
		pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(udp)))
	} else {
		packet = make([]byte, 40)
		packet[0], packet[6], packet[7] = 0x60, 17, 64
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(udp)))
		copy(packet[8:24], src.AsSlice())
		copy(packet[24:40], dst.AsSlice())
		pseudo = binary.BigEndian.AppendUint32(pseudo, uint32(len(udp)))
		pseudo = append(pseudo, 0, 0, 0, 17)
	}
	checksum := protocol.InternetChecksum(append(pseudo, udp...))
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], checksum)
	return append(packet, udp...)
}

func TestTUNDNSRequiresMatchingQueryAndConsumesResponseOnce(t *testing.T) {
	for _, family := range []struct {
		name, client, resolver, otherResolver string
	}{
		{"IPv4", "10.77.0.2", "1.1.1.1", "1.0.0.1"},
		{"IPv6", "fd00::2", "2606:4700:4700::1111", "2606:4700:4700::1001"},
	} {
		t.Run(family.name, func(t *testing.T) {
			client := &Client{}
			local, resolver := netip.MustParseAddr(family.client), netip.MustParseAddr(family.resolver)
			query := dnsTestQuery(t, 0x1234, "policy.example.")
			answer := dnsmessage.Message{Header: dnsmessage.Header{ID: query.Header.ID, Response: true}, Questions: query.Questions, Answers: []dnsmessage.Resource{dnsTestA(t, "policy.example.", "203.0.113.9", 60)}}
			queryPacket := dnsTestPacket(t, local, resolver, 53001, 53, query)
			responsePacket := dnsTestPacket(t, resolver, local, 53, 53001, answer)
			address := netip.MustParseAddr("203.0.113.9")
			client.observeDNSPacket(responsePacket)
			if client.domainFor(address) != "" {
				t.Fatal("unsolicited DNS response changed routing")
			}
			client.observeDNSQuery(queryPacket)
			wrongID := answer
			wrongID.Header.ID++
			wrongQuestion := answer
			wrongQuestion.Questions = dnsTestQuery(t, 1, "other.example.").Questions
			wrongLength := append([]byte(nil), responsePacket...)
			head := 20
			if local.Is6() {
				head = 40
			}
			binary.BigEndian.PutUint16(wrongLength[head+4:head+6], uint16(len(wrongLength)-head-1))
			for _, invalid := range [][]byte{
				dnsTestPacket(t, resolver, local, 53, 53001, wrongID),
				dnsTestPacket(t, resolver, local, 53, 53001, wrongQuestion),
				dnsTestPacket(t, netip.MustParseAddr(family.otherResolver), local, 53, 53001, answer),
				dnsTestPacket(t, resolver, local, 53, 53002, answer),
				dnsTestPacket(t, resolver, local, 54, 53001, answer),
				wrongLength,
				responsePacket[:len(responsePacket)-1],
			} {
				client.observeDNSPacket(invalid)
				if client.domainFor(address) != "" {
					t.Fatal("unmatched or malformed DNS response changed routing")
				}
			}
			client.observeDNSPacket(responsePacket)
			if client.domainFor(address) != "policy.example" {
				t.Fatal("matched response did not populate routing metadata")
			}
			if len(client.dnsTracker.pending) != 0 {
				t.Fatal("matched query retained")
			}
			client.domains = nil
			client.observeDNSPacket(responsePacket)
			if client.domainFor(address) != "" {
				t.Fatal("replayed DNS response changed routing")
			}
		})
	}
}

func TestTUNDNSPendingExpiryForgetAndTruncation(t *testing.T) {
	local, resolver := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("1.1.1.1")
	query := dnsTestQuery(t, 7, "policy.example.")
	answer := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, Response: true}, Questions: query.Questions, Answers: []dnsmessage.Resource{dnsTestA(t, "policy.example.", "203.0.113.9", 60)}}
	queryPacket := dnsTestPacket(t, local, resolver, 53001, 53, query)
	address := netip.MustParseAddr("203.0.113.9")
	for _, mode := range []string{"expired", "forgotten", "truncated"} {
		t.Run(mode, func(t *testing.T) {
			client := &Client{}
			client.observeDNSQuery(queryPacket)
			reply := answer
			switch mode {
			case "expired":
				for key, pending := range client.dnsTracker.pending {
					pending.expires = time.Now().Add(-time.Second)
					client.dnsTracker.pending[key] = pending
				}
			case "forgotten":
				client.forgetDNSQuery(queryPacket)
			case "truncated":
				reply.Header.Truncated = true
			}
			client.observeDNSPacket(dnsTestPacket(t, resolver, local, 53, 53001, reply))
			if client.domainFor(address) != "" || len(client.dnsTracker.pending) != 0 {
				t.Fatal("inactive/truncated query produced a retained association")
			}
		})
	}
}

func TestTUNDNSPendingQueriesAreBoundedAndExpire(t *testing.T) {
	client := &Client{}
	local, resolver := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("1.1.1.1")
	for i := 0; i <= maxPendingDNSQueries; i++ {
		query := dnsTestQuery(t, uint16(i), "policy.example.")
		client.observeDNSQuery(dnsTestPacket(t, local, resolver, 53001, 53, query))
	}
	if len(client.dnsTracker.pending) != maxPendingDNSQueries {
		t.Fatal("pending DNS limit not enforced", len(client.dnsTracker.pending))
	}
	for key, pending := range client.dnsTracker.pending {
		pending.expires = time.Now().Add(-time.Second)
		client.dnsTracker.pending[key] = pending
	}
	client.dnsTracker.nextSweep = time.Time{}
	client.observeDNSQuery(dnsTestPacket(t, local, resolver, 53001, 53, dnsTestQuery(t, 5000, "next.example.")))
	if len(client.dnsTracker.pending) != 1 {
		t.Fatal("expired pending DNS metadata was not reclaimed", len(client.dnsTracker.pending))
	}
}
