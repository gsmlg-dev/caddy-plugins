package mdns

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, e := dns.NewRR(s)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func wire(t *testing.T, m *dns.Msg) []byte {
	t.Helper()
	b, e := m.Pack()
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestFilterMixedRecordsAndAssociatedHostQueries(t *testing.T) {
	f := newFilter([]string{"_ssh._tcp"})
	m := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}}
	m.Answer = []dns.RR{rr(t, "_ssh._tcp.local. 120 IN PTR laptop._ssh._tcp.local."), rr(t, "_ipp._tcp.local. 120 IN PTR printer._ipp._tcp.local.")}
	m.Ns = []dns.RR{rr(t, "printer._ipp._tcp.local. 120 IN TXT forbidden"), rr(t, "laptop._ssh._tcp.local. 120 IN TXT allowed")}
	m.Extra = []dns.RR{rr(t, "laptop._ssh._tcp.local. 120 IN SRV 0 0 22 laptop.local."), rr(t, "laptop.local. 120 IN A 192.0.2.10"), rr(t, "printer._ipp._tcp.local. 120 IN SRV 0 0 631 printer.local."), rr(t, "printer.local. 120 IN A 192.0.2.20")}
	out, e := f.apply(wire(t, m), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	parsed := new(dns.Msg)
	if e = parsed.Unpack(out); e != nil {
		t.Fatal(e)
	}
	if len(parsed.Answer) != 1 || len(parsed.Ns) != 1 || len(parsed.Extra) != 2 {
		t.Fatalf("leaked records %s", parsed)
	}
	for _, raw := range []string{"laptop.local.", "printer.local."} {
		q := new(dns.Msg)
		q.SetQuestion(raw, dns.TypeA)
		b, e := f.apply(wire(t, q), time.Now())
		if e != nil {
			t.Fatal(e)
		}
		if (len(b) > 0) != (raw == "laptop.local.") {
			t.Fatalf("host authorization %s %x", raw, b)
		}
	}
	goodbye := m.Copy()
	goodbye.Answer = nil
	goodbye.Ns = nil
	goodbye.Extra = []dns.RR{rr(t, "laptop._ssh._tcp.local. 0 IN SRV 0 0 22 laptop.local."), rr(t, "laptop.local. 0 IN A 192.0.2.10")}
	out, e = f.apply(wire(t, goodbye), time.Now())
	if e != nil || len(out) == 0 {
		t.Fatalf("goodbye %x %v", out, e)
	}
	q := new(dns.Msg)
	q.SetQuestion("laptop.local.", dns.TypeA)
	if b, _ := f.apply(wire(t, q), time.Now()); len(b) != 0 {
		t.Fatal("goodbye retained host authorization")
	}
}
func TestFilterAllSectionsAndEnumeration(t *testing.T) {
	f := newFilter([]string{"_ssh._tcp"})
	m := new(dns.Msg)
	m.Response = true
	m.Question = []dns.Question{{Name: "printer.local.", Qtype: dns.TypeANY, Qclass: dns.ClassINET}, {Name: "_ssh._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET}}
	m.Answer = []dns.RR{rr(t, "_services._dns-sd._udp.local. 120 IN PTR _ssh._tcp.local."), rr(t, "_services._dns-sd._udp.local. 120 IN PTR _ipp._tcp.local.")}
	m.Ns = []dns.RR{rr(t, "printer.local. 120 IN A 192.0.2.5")}
	b, e := f.apply(wire(t, m), time.Now())
	if e != nil {
		t.Fatal(e)
	}
	p := new(dns.Msg)
	if e = p.Unpack(b); e != nil {
		t.Fatal(e)
	}
	if len(p.Question) != 1 || len(p.Answer) != 1 || len(p.Ns) != 0 || strings.Contains(p.String(), "printer") || strings.Contains(p.String(), "_ipp") {
		t.Fatal(p)
	}
}
func TestFilterRejectsMalformedAndBoundsHostLifetime(t *testing.T) {
	f := newFilter([]string{"_ssh._tcp"})
	now := time.Now()
	m := new(dns.Msg)
	m.Response = true
	m.Answer = []dns.RR{rr(t, "laptop._ssh._tcp.local. 86400 IN SRV 0 0 22 laptop.local.")}
	if _, e := f.apply(wire(t, m), now); e != nil {
		t.Fatal(e)
	}
	q := new(dns.Msg)
	q.SetQuestion("laptop.local.", dns.TypeA)
	if b, _ := f.apply(wire(t, q), now.Add(121*time.Second)); len(b) != 0 {
		t.Fatal("stale host authorization")
	}
	for _, b := range [][]byte{{}, make([]byte, 9001), {1, 2, 3}} {
		if _, e := f.apply(b, now); e == nil {
			t.Fatal("accepted malformed input")
		}
	}
}

func TestQueryKnownAnswersCannotAuthorizeHostQueries(t *testing.T) {
	f := newFilter([]string{"_ssh._tcp"})
	now := time.Now()
	m := new(dns.Msg)
	m.Question = []dns.Question{{Name: "_ssh._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET}}
	m.Answer = []dns.RR{rr(t, "laptop._ssh._tcp.local. 120 IN SRV 0 0 22 arbitrary.local.")}
	m.Extra = []dns.RR{rr(t, "arbitrary.local. 120 IN A 192.0.2.25")}
	b, e := f.apply(wire(t, m), now)
	if e != nil {
		t.Fatal(e)
	}
	parsed := new(dns.Msg)
	if e = parsed.Unpack(b); e != nil {
		t.Fatal(e)
	}
	if len(parsed.Extra) != 0 || len(f.hosts) != 0 {
		t.Fatal("query records learned a host")
	}
	q := new(dns.Msg)
	q.SetQuestion("arbitrary.local.", dns.TypeA)
	if b, _ = f.apply(wire(t, q), now); len(b) != 0 {
		t.Fatal("known-answer poisoning authorized host query")
	}
}
func TestHostAuthorizationTracksInstanceExpiryAndGoodbye(t *testing.T) {
	f := newFilter([]string{"_ssh._tcp"})
	now := time.Now()
	m := new(dns.Msg)
	m.Response = true
	m.Answer = []dns.RR{rr(t, "one._ssh._tcp.local. 120 IN SRV 0 0 22 shared.local."), rr(t, "two._ssh._tcp.local. 120 IN SRV 0 0 22 shared.local.")}
	if _, e := f.apply(wire(t, m), now); e != nil {
		t.Fatal(e)
	}
	m.Answer = []dns.RR{rr(t, "one._ssh._tcp.local. 0 IN SRV 0 0 22 shared.local.")}
	if _, e := f.apply(wire(t, m), now); e != nil {
		t.Fatal(e)
	}
	q := new(dns.Msg)
	q.SetQuestion("shared.local.", dns.TypeA)
	if b, _ := f.apply(wire(t, q), now); len(b) == 0 {
		t.Fatal("one instance goodbye revoked another instance's host")
	}
	m.Answer = []dns.RR{rr(t, "two._ssh._tcp.local. 120 IN SRV 0 0 22 replacement.local.")}
	if _, e := f.apply(wire(t, m), now); e != nil {
		t.Fatal(e)
	}
	if b, _ := f.apply(wire(t, q), now); len(b) != 0 {
		t.Fatal("old SRV target retained authorization")
	}
}

func TestFilterServiceSubtypesAndInstanceBoundaries(t *testing.T) {
	f := newFilter([]string{"_ssh._tcp"})
	now := time.Now()
	m := new(dns.Msg)
	m.Question = []dns.Question{{Name: "_secure._sub._ssh._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET}, {Name: "_color._sub._ipp._tcp.local.", Qtype: dns.TypePTR, Qclass: dns.ClassINET}}
	b, e := f.apply(wire(t, m), now)
	if e != nil {
		t.Fatal(e)
	}
	p := new(dns.Msg)
	if e = p.Unpack(b); e != nil {
		t.Fatal(e)
	}
	if len(p.Question) != 1 || p.Question[0].Name != "_secure._sub._ssh._tcp.local." {
		t.Fatal(p)
	}
	m = new(dns.Msg)
	m.Response = true
	m.Answer = []dns.RR{rr(t, "_secure._sub._ssh._tcp.local. 120 IN PTR laptop._ssh._tcp.local."), rr(t, "_secure._sub._ssh._tcp.local. 120 IN SRV 0 0 22 forbidden.local."), rr(t, "extra.label._ssh._tcp.local. 120 IN SRV 0 0 22 forbidden.local.")}
	b, e = f.apply(wire(t, m), now)
	if e != nil {
		t.Fatal(e)
	}
	if e = p.Unpack(b); e != nil {
		t.Fatal(e)
	}
	if len(p.Answer) != 1 || len(f.hosts) != 0 {
		t.Fatal(p)
	}
}

func TestHostAndGoodbyeStateIsBounded(t *testing.T) {
	f := newFilter([]string{"_ssh._tcp"})
	now := time.Now()
	for i := 0; i < maxState+40; i++ {
		m := new(dns.Msg)
		m.Response = true
		m.Answer = []dns.RR{rr(t, fmt.Sprintf("host%d._ssh._tcp.local. 120 IN SRV 0 0 22 host%d.local.", i, i))}
		if _, e := f.apply(wire(t, m), now); e != nil {
			t.Fatal(e)
		}
		if len(f.hosts) > maxState || len(f.bindings) > maxState {
			t.Fatal("unbounded SRV cache")
		}
	}
	for i := 0; i < maxState+40; i++ {
		m := new(dns.Msg)
		m.Response = true
		m.Answer = []dns.RR{rr(t, fmt.Sprintf("other%d._ssh._tcp.local. 0 IN SRV 0 0 22 other%d.local.", i, i))}
		if _, e := f.apply(wire(t, m), now); e != nil {
			t.Fatal(e)
		}
		if len(f.hosts) > maxState || len(f.bindings) > maxState {
			t.Fatal("unbounded goodbye cache")
		}
	}
}

func TestLocalSuffixRequiresSeparateDNSLabel(t *testing.T) {
	f := newFilter(nil)
	for _, name := range []string{"host.local.", "host.LOCAL.", `host\.local.`} {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		got, err := f.apply(wire(t, q), time.Now())
		if err != nil || (len(got) > 0) != (name != `host\.local.`) {
			t.Fatalf("incorrect .local label check for %s: %x %v", name, got, err)
		}
	}
}
