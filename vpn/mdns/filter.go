package mdns

import (
	"errors"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const maxState = 512

type filter struct {
	services map[string]bool
	hosts    map[string]time.Time
	bindings map[string]hostBinding
}

type hostBinding struct {
	host    string
	expires time.Time
}

func newFilter(services []string) *filter {
	f := &filter{hosts: make(map[string]time.Time), bindings: make(map[string]hostBinding)}
	if services != nil {
		f.services = make(map[string]bool)
		for _, s := range services {
			f.services[s+".local."] = true
		}
	}
	return f
}
func localName(name string) bool {
	labels := dns.SplitDomainName(name)
	return len(labels) > 1 && strings.EqualFold(labels[len(labels)-1], "local")
}
func (f *filter) instance(name string) bool {
	labels := dns.SplitDomainName(strings.ToLower(name))
	return len(labels) == 4 && f.services[strings.Join(labels[1:], ".")+"."]
}
func (f *filter) serviceOwner(name string) string {
	n := strings.ToLower(name)
	if f.services[n] {
		return n
	}
	labels := dns.SplitDomainName(n)
	if len(labels) == 5 && strings.HasPrefix(labels[0], "_") && labels[1] == "_sub" {
		base := strings.Join(labels[2:], ".") + "."
		if f.services[base] {
			return base
		}
	}
	return ""
}

func (f *filter) allowedName(name string, now time.Time) bool {
	n := strings.ToLower(name)
	if !localName(n) {
		return false
	}
	if f.services == nil {
		return true
	}
	return f.serviceOwner(n) != "" || f.instance(n) || f.hosts[n].After(now) || n == "_services._dns-sd._udp.local."
}
func (f *filter) apply(data []byte, now time.Time) ([]byte, error) {
	if len(data) < 12 || len(data) > MaxDNSSize {
		return nil, errors.New("invalid mDNS message size")
	}
	m := new(dns.Msg)
	if err := m.Unpack(data); err != nil {
		return nil, err
	}
	if m.Opcode != dns.OpcodeQuery || m.Rcode != dns.RcodeSuccess || len(m.Question)+len(m.Answer)+len(m.Ns)+len(m.Extra) > 512 {
		return nil, errors.New("invalid mDNS message")
	}
	for name, binding := range f.bindings {
		if !binding.expires.After(now) {
			delete(f.bindings, name)
		}
	}
	// Queries and known answers never grant host authorization. Each live
	// authorized SRV instance owns its own target and expiry. Goodbyes may
	// carry related address records in this packet without persisting a grant.
	goodbyeHosts := make(map[string]bool)
	if m.Response && f.services != nil {
		for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
			for _, r := range section {
				srv, ok := r.(*dns.SRV)
				if !ok || srv.Hdr.Class&0x7fff != dns.ClassINET || !localName(srv.Target) || !f.allowedServiceInstance(srv.Hdr.Name) {
					continue
				}
				instance, host := strings.ToLower(srv.Hdr.Name), strings.ToLower(srv.Target)
				if srv.Hdr.Ttl == 0 {
					delete(f.bindings, instance)
					if len(goodbyeHosts) < maxState {
						goodbyeHosts[host] = true
					}
				} else if _, exists := f.bindings[instance]; exists || len(f.bindings) < maxState {
					f.bindings[instance] = hostBinding{host, now.Add(time.Duration(min(srv.Hdr.Ttl, 120)) * time.Second)}
				}
			}
		}
	}
	f.rebuildHosts()
	for host := range goodbyeHosts {
		if len(f.hosts) < maxState || !f.hosts[host].IsZero() {
			f.hosts[host] = now.Add(time.Second)
		}
	}
	questions := m.Question[:0]
	for _, q := range m.Question {
		if q.Qclass&0x7fff == dns.ClassINET && f.allowedName(q.Name, now) && f.allowedQuestion(q, now) {
			questions = append(questions, q)
		}
	}
	m.Question = questions
	clean := func(records []dns.RR) []dns.RR {
		out := records[:0]
		for _, r := range records {
			if r.Header().Class&0x7fff == dns.ClassINET && f.allowedRecord(r, now) {
				out = append(out, r)
			}
		}
		return out
	}
	m.Answer = clean(m.Answer)
	m.Ns = clean(m.Ns)
	m.Extra = clean(m.Extra)
	f.rebuildHosts()
	if len(m.Question)+len(m.Answer)+len(m.Ns)+len(m.Extra) == 0 {
		return nil, nil
	}
	m.Compress = true
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	if len(b) > MaxDNSSize {
		return nil, errors.New("filtered mDNS exceeds size limit")
	}
	return b, nil
}
func (f *filter) allowedServiceInstance(name string) bool {
	return localName(name) && (f.services == nil || f.instance(name))
}
func (f *filter) allowedQuestion(q dns.Question, now time.Time) bool {
	n := strings.ToLower(q.Name)
	if f.services == nil {
		return true
	}
	switch q.Qtype {
	case dns.TypePTR:
		return f.serviceOwner(n) != "" || n == "_services._dns-sd._udp.local."
	case dns.TypeSRV, dns.TypeTXT:
		return f.instance(n)
	case dns.TypeA, dns.TypeAAAA:
		return f.hosts[n].After(now)
	case dns.TypeANY:
		return f.serviceOwner(n) != "" || f.instance(n) || f.hosts[n].After(now)
	default:
		return false
	}
}
func (f *filter) allowedRecord(r dns.RR, now time.Time) bool {
	name := strings.ToLower(r.Header().Name)
	if !f.allowedName(name, now) {
		return false
	}
	switch x := r.(type) {
	case *dns.PTR:
		target := strings.ToLower(x.Ptr)
		if !localName(target) {
			return false
		}
		if f.services == nil {
			return true
		}
		if name == "_services._dns-sd._udp.local." {
			return f.services[target]
		}
		base := f.serviceOwner(name)
		return base != "" && f.instance(target) && strings.HasSuffix(target, "."+base)
	case *dns.SRV:
		return f.allowedServiceInstance(name) && localName(x.Target)
	case *dns.TXT:
		return f.services == nil || f.instance(name)
	case *dns.A, *dns.AAAA:
		return f.services == nil || f.hosts[name].After(now)
	case *dns.NSEC:
		return strings.EqualFold(x.NextDomain, r.Header().Name) && (f.services == nil || f.instance(name) || f.hosts[name].After(now))
	default:
		return false
	}
}

func (f *filter) rebuildHosts() {
	clear(f.hosts)
	for _, binding := range f.bindings {
		if binding.expires.After(f.hosts[binding.host]) {
			f.hosts[binding.host] = binding.expires
		}
	}
}
