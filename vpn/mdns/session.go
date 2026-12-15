package mdns

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type message struct {
	family, kind byte
	id           uint64
	data         []byte
}

func encodeFrame(family, kind byte, id uint64, data []byte) []byte {
	b := make([]byte, 10, len(data)+10)
	b[0] = family
	b[1] = kind
	binary.BigEndian.PutUint64(b[2:10], id)
	return append(b, data...)
}
func decodeFrame(b []byte) (message, error) {
	if len(b) < 22 || len(b) > MaxDNSSize+10 {
		return message{}, errors.New("invalid mDNS frame size")
	}
	f := message{b[0], b[1], binary.BigEndian.Uint64(b[2:10]), b[10:]}
	if (f.family != 4 && f.family != 6) || f.kind > 2 || (f.kind == 0) != (f.id == 0) {
		return message{}, errors.New("invalid mDNS frame fields")
	}
	return f, nil
}

type localPacket struct {
	data      []byte
	source    *net.UDPAddr
	multicast bool
	family    byte
}
type pendingQuery struct {
	family    byte
	questions []dns.Question
	source    *net.UDPAddr
	expires   time.Time
}
type Stats struct{ Forwarded, Received, Dropped uint64 }

// Session owns all discovery state for one authenticated IP association.
// Receive and Outgoing never block packet forwarding. Close releases its LAN
// socket subscription and the final subscriber closes the shared socket.
type Session struct {
	policy                       *Config
	filter                       *filter
	incoming                     chan []byte
	local                        chan localPacket
	outgoing                     chan []byte
	done                         chan struct{}
	stopped                      chan struct{}
	once                         sync.Once
	hubs                         []*socketHub
	send                         func(byte, []byte, *net.UDPAddr) error
	localQueries                 map[uint64]pendingQuery
	remoteQueries                map[uint64]pendingQuery
	seen                         map[[32]byte]time.Time
	tokens                       float64
	refill                       time.Time
	forwarded, received, dropped atomic.Uint64
}

func newSession(cfg *Config, selection string, send func(byte, []byte, *net.UDPAddr) error) *Session {
	p, _ := parseOffer(selection)
	return &Session{policy: p, filter: newFilter(p.Services), incoming: make(chan []byte, 64), local: make(chan localPacket, 64), outgoing: make(chan []byte, 64), done: make(chan struct{}), stopped: make(chan struct{}), send: send, localQueries: make(map[uint64]pendingQuery), remoteQueries: make(map[uint64]pendingQuery), seen: make(map[[32]byte]time.Time), tokens: 80}
}
func Open(cfg *Config, selection string) (*Session, error) {
	if cfg == nil {
		return nil, errors.New("mDNS configuration is required")
	}
	if err := cfg.Validate(""); err != nil {
		return nil, err
	}
	chosen, err := Selected(cfg, []string{selection})
	if err != nil || chosen == "" {
		if err == nil {
			err = errors.New("missing mDNS selection")
		}
		return nil, err
	}
	if _, err = net.InterfaceByName(cfg.Interfaces[0]); err != nil {
		return nil, errors.New("mDNS VPN interface does not exist: " + cfg.Interfaces[0])
	}
	lan, err := net.InterfaceByName(cfg.Interfaces[1])
	if err != nil {
		return nil, err
	}
	if lan.Flags&net.FlagUp == 0 || lan.Flags&net.FlagMulticast == 0 {
		return nil, errors.New("mDNS LAN interface must be up and support multicast")
	}
	s := newSession(cfg, chosen, nil)
	for _, family := range []byte{4, 6} {
		if family == 4 && !s.policy.IPv4 || family == 6 && !s.policy.IPv6 {
			continue
		}
		h, err := subscribe(lan, family, s)
		if err != nil {
			for _, h := range s.hubs {
				unsubscribe(h, s)
			}
			return nil, err
		}
		s.hubs = append(s.hubs, h)
	}
	s.send = func(family byte, b []byte, target *net.UDPAddr) error {
		for _, h := range s.hubs {
			if h.family == family {
				return h.write(b, target)
			}
		}
		return errors.New("unselected mDNS family")
	}
	go s.run()
	return s, nil
}
func (s *Session) Receive(data []byte) {
	if len(data) < 22 || len(data) > MaxDNSSize+10 {
		s.dropped.Add(1)
		return
	}
	select {
	case <-s.done:
		return
	default:
	}
	select {
	case s.incoming <- append([]byte(nil), data...):
	default:
		s.dropped.Add(1)
	}
}
func (s *Session) Outgoing() <-chan []byte { return s.outgoing }
func (s *Session) Stats() Stats {
	return Stats{s.forwarded.Load(), s.received.Load(), s.dropped.Load()}
}
func (s *Session) Close() error {
	s.once.Do(func() {
		close(s.done)
		<-s.stopped
		for _, h := range s.hubs {
			unsubscribe(h, s)
		}
	})
	return nil
}
func (s *Session) run() {
	defer close(s.stopped)
	defer close(s.outgoing)
	for {
		select {
		case <-s.done:
			return
		case b := <-s.incoming:
			s.handleRemote(b, time.Now())
		case p := <-s.local:
			s.handleLocal(p, time.Now())
		}
	}
}
func (s *Session) allow(now time.Time) bool {
	if !s.refill.IsZero() {
		s.tokens = min(80, s.tokens+max(0, now.Sub(s.refill).Seconds())*40)
	}
	s.refill = now
	if s.tokens < 1 {
		s.dropped.Add(1)
		return false
	}
	s.tokens--
	return true
}
func digest(family byte, b []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{family})
	h.Write(b)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
func (s *Session) duplicate(family byte, b []byte, now time.Time) bool {
	key := digest(family, b)
	if s.seen[key].After(now) {
		return true
	}
	for k, t := range s.seen {
		if !t.After(now) {
			delete(s.seen, k)
		}
	}
	if len(s.seen) >= maxState {
		return true
	}
	s.seen[key] = now.Add(2 * time.Second)
	return false
}
func expireQueries(qs map[uint64]pendingQuery, now time.Time) {
	for id, q := range qs {
		if !q.expires.After(now) {
			delete(qs, id)
		}
	}
}
func hasQU(m *dns.Msg) bool {
	for _, q := range m.Question {
		if q.Qclass&0x8000 != 0 {
			return true
		}
	}
	return false
}
func matches(m *dns.Msg, questions []dns.Question) bool {
	for _, section := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, r := range section {
			for _, q := range questions {
				if strings.EqualFold(r.Header().Name, q.Name) && (q.Qtype == dns.TypeANY || q.Qtype == r.Header().Rrtype) {
					return true
				}
			}
		}
	}
	return false
}
func (s *Session) emit(family, kind byte, id uint64, b []byte) {
	select {
	case s.outgoing <- encodeFrame(family, kind, id, b):
		s.forwarded.Add(1)
	default:
		s.dropped.Add(1)
	}
}
func (s *Session) handleLocal(p localPacket, now time.Time) {
	if !s.allow(now) || !s.family(p.family) {
		return
	}
	if !p.multicast {
		m := new(dns.Msg)
		if err := m.Unpack(p.data); err != nil || !m.Response {
			s.dropped.Add(1)
			return
		}
		expireQueries(s.remoteQueries, now)
		matched := false
		for _, q := range s.remoteQueries {
			if q.family == p.family && matches(m, q.questions) {
				matched = true
				break
			}
		}
		if !matched {
			s.dropped.Add(1)
			return
		}
	}
	b, err := s.filter.apply(p.data, now)
	if err != nil || len(b) == 0 {
		s.dropped.Add(1)
		return
	}
	m := new(dns.Msg)
	if err = m.Unpack(b); err != nil {
		s.dropped.Add(1)
		return
	}
	cacheData := b
	if !m.Response && hasQU(m) && p.source != nil {
		cacheData = append(append([]byte(nil), b...), p.source.String()...)
	}
	if s.duplicate(p.family, cacheData, now) {
		s.dropped.Add(1)
		return
	}
	expireQueries(s.remoteQueries, now)
	expireQueries(s.localQueries, now)
	if m.Response {
		count := 0
		for id, q := range s.remoteQueries {
			if q.family == p.family && matches(m, q.questions) {
				s.emit(p.family, 2, id, b)
				count++
				if count == 4 {
					break
				}
			}
		}
		if !p.multicast {
			if count == 0 {
				s.dropped.Add(1)
			}
			return
		}
	} else if hasQU(m) {
		if len(s.localQueries) >= 128 || p.source == nil || p.source.Port != 5353 {
			s.dropped.Add(1)
			return
		}
		var key [8]byte
		if _, err = rand.Read(key[:]); err != nil {
			s.dropped.Add(1)
			return
		}
		id := binary.BigEndian.Uint64(key[:])
		if id == 0 {
			id = 1
		}
		source := *p.source
		source.IP = append(net.IP(nil), p.source.IP...)
		s.localQueries[id] = pendingQuery{p.family, append([]dns.Question(nil), m.Question...), &source, now.Add(5 * time.Second)}
		s.emit(p.family, 1, id, b)
		return
	}
	if p.multicast {
		s.emit(p.family, 0, 0, b)
	}
}
func (s *Session) family(f byte) bool { return f == 4 && s.policy.IPv4 || f == 6 && s.policy.IPv6 }
func (s *Session) handleRemote(raw []byte, now time.Time) {
	if !s.allow(now) {
		return
	}
	f, err := decodeFrame(raw)
	if err != nil || !s.family(f.family) {
		s.dropped.Add(1)
		return
	}
	// Validate query provenance before a response can update DNS-SD state.
	original := new(dns.Msg)
	if err := original.Unpack(f.data); err != nil {
		s.dropped.Add(1)
		return
	}
	expireQueries(s.remoteQueries, now)
	expireQueries(s.localQueries, now)
	switch f.kind {
	case 0:
		if !original.Response && hasQU(original) {
			s.dropped.Add(1)
			return
		}
	case 1:
		_, exists := s.remoteQueries[f.id]
		if original.Response || !hasQU(original) || len(s.remoteQueries) >= 128 || exists {
			s.dropped.Add(1)
			return
		}
	case 2:
		q, ok := s.localQueries[f.id]
		if !ok || !original.Response || q.family != f.family || !matches(original, q.questions) {
			s.dropped.Add(1)
			return
		}
	}
	b, err := s.filter.apply(f.data, now)
	if err != nil || len(b) == 0 {
		s.dropped.Add(1)
		return
	}
	m := new(dns.Msg)
	if err = m.Unpack(b); err != nil {
		s.dropped.Add(1)
		return
	}
	expireQueries(s.remoteQueries, now)
	expireQueries(s.localQueries, now)
	var target *net.UDPAddr
	switch f.kind {
	case 0:
		if !m.Response && hasQU(m) {
			s.dropped.Add(1)
			return
		}
	case 1:
		if m.Response || !hasQU(m) || len(s.remoteQueries) >= 128 {
			s.dropped.Add(1)
			return
		}
		// A repeated ID cannot replace an existing outstanding query.
		if _, exists := s.remoteQueries[f.id]; exists {
			s.dropped.Add(1)
			return
		}
		s.remoteQueries[f.id] = pendingQuery{f.family, append([]dns.Question(nil), m.Question...), nil, now.Add(5 * time.Second)}
	case 2:
		q, ok := s.localQueries[f.id]
		if !ok || !m.Response || q.family != f.family || !matches(m, q.questions) {
			s.dropped.Add(1)
			return
		}
		target = q.source
	}
	cacheData := b
	if f.kind == 2 {
		cacheData = binary.BigEndian.AppendUint64(append([]byte(nil), b...), f.id)
	}
	if s.duplicate(f.family, cacheData, now) {
		s.dropped.Add(1)
		return
	}
	if err = s.send(f.family, b, target); err != nil {
		s.dropped.Add(1)
		return
	}
	s.received.Add(1)
}
