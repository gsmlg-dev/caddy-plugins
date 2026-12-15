package mdns

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestSessionFramesQUExpiryAndIsolation(t *testing.T) {
	cfg := &Config{Interfaces: []string{"vpn0", "lan0"}, IPv4: true, Services: []string{"_ssh._tcp"}}
	var sent [][]byte
	var targets []*net.UDPAddr
	s := newSession(cfg, "mdns-v1/4/_ssh._tcp", func(_ byte, b []byte, target *net.UDPAddr) error {
		sent = append(sent, append([]byte(nil), b...))
		targets = append(targets, target)
		return nil
	})
	q := new(dns.Msg)
	q.Question = []dns.Question{{Name: "_ssh._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET | 0x8000}}
	now := time.Now()
	src := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 5353}
	s.handleLocal(localPacket{data: wire(t, q), source: src, multicast: true, family: 4}, now)
	offer := <-s.outgoing
	frame, e := decodeFrame(offer)
	if e != nil || frame.kind != 1 || frame.id == 0 {
		t.Fatalf("%+v %v", frame, e)
	}
	answer := new(dns.Msg)
	answer.Response = true
	answer.Answer = []dns.RR{rr(t, "_ssh._tcp.local. 120 IN PTR laptop._ssh._tcp.local.")}
	response := encodeFrame(4, 2, frame.id, wire(t, answer))
	other := newSession(cfg, "mdns-v1/4/_ssh._tcp", func(_ byte, _ []byte, _ *net.UDPAddr) error { t.Fatal("cross-session QU accepted"); return nil })
	other.handleRemote(response, now)
	s.handleRemote(response, now)
	if len(sent) != 1 || targets[0] == nil || !targets[0].IP.Equal(src.IP) || targets[0].Port != 5353 {
		t.Fatalf("wrong QU destination %#v", targets)
	}
	// A different response after the query lifetime must not be sent.
	answer.Answer = []dns.RR{rr(t, "_ssh._tcp.local. 120 IN PTR other._ssh._tcp.local.")}
	s.handleRemote(encodeFrame(4, 2, frame.id, wire(t, answer)), now.Add(6*time.Second))
	if len(sent) != 1 {
		t.Fatal("expired response forwarded")
	}
	// An empty or wrong-family message cannot allocate forwarding state.
	s.handleRemote([]byte{4}, now)
	s.handleRemote(encodeFrame(6, 0, 0, wire(t, answer)), now)
	if len(sent) != 1 {
		t.Fatal("invalid frame forwarded")
	}
}

func TestRemoteQUAnswersAreBoundToQuestions(t *testing.T) {
	cfg := &Config{Interfaces: []string{"vpn0", "lan0"}, IPv4: true}
	s := newSession(cfg, "mdns-v1/4/*", func(_ byte, _ []byte, _ *net.UDPAddr) error { return nil })
	now := time.Now()
	q := new(dns.Msg)
	q.Question = []dns.Question{{Name: "_ssh._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET | 0x8000}}
	s.handleRemote(encodeFrame(4, 1, 123, wire(t, q)), now)
	a := new(dns.Msg)
	a.Response = true
	a.Answer = []dns.RR{rr(t, "_ipp._tcp.local. 120 IN PTR printer._ipp._tcp.local.")}
	p := localPacket{data: wire(t, a), source: &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 5353}, family: 4}
	s.handleLocal(p, now)
	select {
	case <-s.outgoing:
		t.Fatal("unrelated unicast response forwarded")
	default:
	}
	a.Answer = []dns.RR{rr(t, "_ssh._tcp.local. 120 IN PTR laptop._ssh._tcp.local.")}
	p.data = wire(t, a)
	s.handleLocal(p, now)
	select {
	case b := <-s.outgoing:
		f, e := decodeFrame(b)
		if e != nil || f.id != 123 || f.kind != 2 {
			t.Fatalf("%+v %v", f, e)
		}
	default:
		t.Fatal("missing related QU response")
	}
}

func TestSessionRateAndDuplicateBounds(t *testing.T) {
	cfg := &Config{Interfaces: []string{"vpn0", "lan0"}, IPv4: true}
	n := 0
	s := newSession(cfg, "mdns-v1/4/*", func(_ byte, _ []byte, _ *net.UDPAddr) error { n++; return nil })
	now := time.Now()
	q := new(dns.Msg)
	q.SetQuestion("host.local.", dns.TypeA)
	q.Id = 0
	b := encodeFrame(4, 0, 0, wire(t, q))
	s.handleRemote(b, now)
	s.handleRemote(b, now)
	if n != 1 {
		t.Fatalf("duplicate count %d", n)
	}
	for i := 0; i < 200; i++ {
		q.Id = uint16(i + 1)
		s.handleRemote(encodeFrame(4, 0, 0, wire(t, q)), now)
	}
	if n > 80 {
		t.Fatalf("rate exceeded %d", n)
	}
	if len(s.seen) > 512 {
		t.Fatal("unbounded cache")
	}
	for _, kind := range []byte{0, 1, 2, 3} {
		raw := encodeFrame(4, kind, 0, wire(t, q))
		if kind == 1 || kind == 2 || kind == 3 {
			if _, e := decodeFrame(raw); e == nil {
				t.Fatal("invalid kind/id accepted")
			}
		}
	}
	bad := encodeFrame(4, 0, 0, wire(t, q))
	binary.BigEndian.PutUint64(bad[2:10], 99)
	if _, e := decodeFrame(bad); e == nil {
		t.Fatal("multicast request id accepted")
	}
}

func TestDistinctQURequestersReceiveTheSameAnswer(t *testing.T) {
	cfg := &Config{Interfaces: []string{"vpn0", "lan0"}, IPv4: true}
	var targets []string
	s := newSession(cfg, "mdns-v1/4/*", func(_ byte, _ []byte, target *net.UDPAddr) error {
		targets = append(targets, target.String())
		return nil
	})
	now := time.Now()
	q := new(dns.Msg)
	q.Question = []dns.Question{{Name: "_ssh._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET | 0x8000}}
	var requests []message
	for _, ip := range []string{"192.0.2.2", "192.0.2.3"} {
		s.handleLocal(localPacket{data: wire(t, q), source: &net.UDPAddr{IP: net.ParseIP(ip), Port: 5353}, multicast: true, family: 4}, now)
		select {
		case b := <-s.outgoing:
			f, e := decodeFrame(b)
			if e != nil {
				t.Fatal(e)
			}
			requests = append(requests, f)
		default:
			t.Fatal("second QU requester was suppressed")
		}
	}
	a := new(dns.Msg)
	a.Response = true
	a.Answer = []dns.RR{rr(t, "_ssh._tcp.local. 120 IN PTR laptop._ssh._tcp.local.")}
	for _, request := range requests {
		s.handleRemote(encodeFrame(4, 2, request.id, wire(t, a)), now)
	}
	if len(targets) != 2 || targets[0] == targets[1] {
		t.Fatalf("QU replies lost %#v", targets)
	}
}

func TestInvalidQUCannotAuthorizeHosts(t *testing.T) {
	cfg := &Config{Interfaces: []string{"vpn0", "lan0"}, IPv4: true, Services: []string{"_ssh._tcp"}}
	s := newSession(cfg, "mdns-v1/4/_ssh._tcp", func(_ byte, _ []byte, _ *net.UDPAddr) error { t.Fatal("invalid QU forwarded"); return nil })
	m := new(dns.Msg)
	m.Response = true
	m.Answer = []dns.RR{rr(t, "laptop._ssh._tcp.local. 120 IN SRV 0 0 22 arbitrary.local.")}
	now := time.Now()
	s.handleRemote(encodeFrame(4, 2, 42, wire(t, m)), now)
	if len(s.filter.hosts) != 0 {
		t.Fatal("unsolicited QU response learned host")
	}
	s.localQueries[42] = pendingQuery{4, []dns.Question{{Name: "laptop._ssh._tcp.local.", Qtype: dns.TypeSRV, Qclass: dns.ClassINET}}, &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 5353}, now.Add(-time.Second)}
	s.handleRemote(encodeFrame(4, 2, 42, wire(t, m)), now)
	if len(s.filter.hosts) != 0 {
		t.Fatal("expired QU response learned host")
	}
	s.handleLocal(localPacket{data: wire(t, m), source: &net.UDPAddr{IP: net.ParseIP("192.0.2.3"), Port: 5353}, family: 4}, now)
	if len(s.filter.hosts) != 0 {
		t.Fatal("unsolicited LAN unicast learned host")
	}
}
