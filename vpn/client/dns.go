package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/miekg/dns"
	"golang.org/x/net/dns/dnsmessage"
)

const (
	maxPendingDNSQueries = 4096
	pendingDNSLifetime   = 30 * time.Second
	dnsResponseTimeout   = 5 * time.Second
	maxNamesPerAddress   = 16
)

type dnsQueryKey struct {
	client, server         netip.Addr
	clientPort, serverPort uint16
	id                     uint16
}

type pendingDNSQuery struct {
	question dnsmessage.Question
	expires  time.Time
}

// dnsTracker is zero-value ready and owns only bounded query metadata, never
// packet buffers. It is separate from the domain-cache lock.
type dnsTracker struct {
	mu        sync.Mutex
	pending   map[dnsQueryKey]pendingDNSQuery
	nextSweep time.Time
}

func parseDNSPacket(packet []byte) (protocol.IPPacket, dnsmessage.Message, bool) {
	ip, err := protocol.ParseIPPacket(packet)
	if err != nil || ip.Fragmented || ip.Protocol != 17 || len(ip.Payload) < 8 || int(binary.BigEndian.Uint16(ip.Payload[4:6])) != len(ip.Payload) {
		return ip, dnsmessage.Message{}, false
	}
	var message dnsmessage.Message
	if err = message.Unpack(ip.Payload[8:]); err != nil || message.Header.OpCode != 0 || len(message.Questions) != 1 || message.Questions[0].Class != dnsmessage.ClassINET {
		return ip, message, false
	}
	return ip, message, true
}

// observeDNSQuery sees the original, pre-translation TUN packet after a flow
// has been selected, immediately before transmission. A failed write must call
// forgetDNSQuery; registering first avoids racing a fast inbound response.
func (c *Client) observeDNSQuery(packet []byte) {
	ip, query, ok := parseDNSPacket(packet)
	if !ok || query.Header.Response || query.Header.Truncated || ip.DstPort != 53 || ip.SrcPort == 0 {
		return
	}
	key := dnsQueryKey{client: ip.SrcIP, server: ip.DstIP, clientPort: ip.SrcPort, serverPort: ip.DstPort, id: query.Header.ID}
	now := time.Now()
	tracker := &c.dnsTracker
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if tracker.pending == nil {
		tracker.pending = make(map[dnsQueryKey]pendingDNSQuery)
	}
	if !now.Before(tracker.nextSweep) {
		for key, pending := range tracker.pending {
			if !pending.expires.After(now) {
				delete(tracker.pending, key)
			}
		}
		tracker.nextSweep = now.Add(time.Second)
	}
	if _, exists := tracker.pending[key]; !exists && len(tracker.pending) >= maxPendingDNSQueries {
		return
	}
	tracker.pending[key] = pendingDNSQuery{question: query.Questions[0], expires: now.Add(pendingDNSLifetime)}
}

func (c *Client) forgetDNSQuery(packet []byte) {
	ip, query, ok := parseDNSPacket(packet)
	if !ok || query.Header.Response || ip.DstPort != 53 {
		return
	}
	key := dnsQueryKey{client: ip.SrcIP, server: ip.DstIP, clientPort: ip.SrcPort, serverPort: ip.DstPort, id: query.Header.ID}
	tracker := &c.dnsTracker
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if pending, exists := tracker.pending[key]; exists && pending.question == query.Questions[0] {
		delete(tracker.pending, key)
	}
}

// observeDNSPacket is called only after the inbound packet has matched an
// active flow and reverse address translation has restored local addresses.
// The exact peer tuple, transaction ID and question must match an unexpired
// outbound query before this response can influence domain routing.
func (c *Client) observeDNSPacket(packet []byte) {
	ip, answer, ok := parseDNSPacket(packet)
	if !ok || !answer.Header.Response || ip.SrcPort != 53 || ip.DstPort == 0 {
		return
	}
	key := dnsQueryKey{client: ip.DstIP, server: ip.SrcIP, clientPort: ip.DstPort, serverPort: ip.SrcPort, id: answer.Header.ID}
	tracker := &c.dnsTracker
	tracker.mu.Lock()
	pending, exists := tracker.pending[key]
	if exists && !pending.expires.After(time.Now()) {
		delete(tracker.pending, key)
		exists = false
	}
	if !exists || pending.question != answer.Questions[0] {
		tracker.mu.Unlock()
		return
	}
	delete(tracker.pending, key)
	tracker.mu.Unlock()
	query := dnsmessage.Message{Header: dnsmessage.Header{ID: answer.Header.ID}, Questions: []dnsmessage.Question{pending.question}}
	c.rememberDNS(query, answer)
}

// A resolver retries a truncated UDP reply over TCP at the same address.
// When the kernel allocates a UDP port already in use by TCP, try a fresh pair.
func listenDNS(addr string) (net.PacketConn, net.Listener, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, nil, err
	}
	for attempt := 0; ; attempt++ {
		udp, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, err
		}
		tcp, err := net.Listen("tcp", udp.LocalAddr().String())
		if err == nil {
			return udp, tcp, nil
		}
		_ = udp.Close()
		if ap.Port() != 0 || attempt >= 7 || !errors.Is(err, syscall.EADDRINUSE) {
			return nil, nil, err
		}
	}
}

func (c *Client) startDNS() error {
	udp, tcp, err := listenDNS(c.cfg.DNSListen)
	if err != nil {
		return err
	}
	c.resources = append(c.resources, udp, tcp)
	limit := make(chan struct{}, 128)
	go func() {
		for {
			buffer := make([]byte, 65535)
			n, addr, err := udp.ReadFrom(buffer)
			if err != nil {
				return
			}
			select {
			case limit <- struct{}{}:
				go func(query []byte, peer net.Addr) {
					defer func() { <-limit }()
					response, err := c.exchangeDNS(c.ctx, "udp", query, peer.(*net.UDPAddr).AddrPort())
					if err == nil {
						_, _ = udp.WriteTo(response, peer)
					}
				}(buffer[:n], addr)
			default:
			}
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			select {
			case limit <- struct{}{}:
				go func() {
					defer conn.Close()
					defer func() { <-limit }()
					stop := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
					defer stop()
					var size [2]byte
					for {
						_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
						if _, err := io.ReadFull(conn, size[:]); err != nil {
							return
						}
						n := int(binary.BigEndian.Uint16(size[:]))
						if n < 12 {
							return
						}
						query := make([]byte, n)
						if _, err := io.ReadFull(conn, query); err != nil {
							return
						}
						response, err := c.exchangeDNS(c.ctx, "tcp", query, conn.RemoteAddr().(*net.TCPAddr).AddrPort())
						if err != nil {
							return
						}
						_ = conn.SetWriteDeadline(time.Now().Add(dnsResponseTimeout))
						binary.BigEndian.PutUint16(size[:], uint16(len(response)))
						if _, err = conn.Write(append(size[:], response...)); err != nil {
							return
						}
					}
				}()
			default:
				_ = conn.Close()
			}
		}
	}()
	return nil
}

func (c *Client) exchangeDNS(parent context.Context, network string, raw []byte, peer netip.AddrPort) ([]byte, error) {
	var query dnsmessage.Message
	if err := query.Unpack(raw); err != nil || query.Header.Response || len(query.Questions) != 1 {
		return nil, errors.New("invalid DNS question")
	}
	outbound := c.cfg.DNSOutbound
	if outbound == "" {
		meta, err := c.metadata(network, c.cfg.DNSUpstream, "dns", peer)
		if err != nil {
			return dnsFailure(query), nil
		}
		meta.Domain = query.Questions[0].Name.String()
		outbound = c.engine.Match(meta).Outbound
	}
	name, err := c.choose(outbound)
	if err != nil {
		return dnsFailure(query), nil
	}
	// The client's receive capacity is independent of the upstream DATAGRAM
	// limit. A TCP retry can yield more than either of them.
	udpSize := dns.MinMsgSize
	if network == "udp" {
		for i := range query.Additionals {
			h := &query.Additionals[i].Header
			if h.Type == dnsmessage.TypeOPT {
				udpSize = min(65507, max(dns.MinMsgSize, int(h.Class)))
				h.Class = min(h.Class, 1232)
			}
		}
	}
	request, err := query.Pack()
	if err != nil {
		return nil, err
	}
	var response []byte
	var answer dnsmessage.Message
	if network == "udp" {
		ctx, cancel := c.dnsExchangeContext(parent, name)
		defer cancel()
		session, err := c.dialUDPOutbound(ctx, name, c.cfg.DNSUpstream)
		if err != nil {
			return dnsFailure(query), nil
		}
		defer session.Close()
		replyCtx, stop := context.WithTimeout(ctx, dnsResponseTimeout)
		defer stop()
		if err = session.WritePacket(replyCtx, request); err != nil {
			return dnsFailure(query), nil
		}
		response, err = session.ReadPacket(replyCtx)
		if err != nil || answer.Unpack(response) != nil || !validDNSResponse(query, answer) {
			return dnsFailure(query), nil
		}
	}
	if network == "tcp" || answer.Header.Truncated {
		ctx, cancel := c.dnsExchangeContext(parent, name)
		defer cancel()
		conn, err := c.dialTCPOutbound(ctx, name, c.cfg.DNSUpstream)
		if err != nil {
			return dnsFailure(query), nil
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		_ = conn.SetDeadline(time.Now().Add(dnsResponseTimeout))
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(request)))
		frame = append(frame, request...)
		if _, err = conn.Write(frame); err != nil {
			return dnsFailure(query), nil
		}
		var size [2]byte
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			return dnsFailure(query), nil
		}
		response = make([]byte, int(binary.BigEndian.Uint16(size[:])))
		if _, err = io.ReadFull(conn, response); err != nil {
			return dnsFailure(query), nil
		}
		if err = answer.Unpack(response); err != nil || !validDNSResponse(query, answer) {
			return dnsFailure(query), nil
		}
	}
	c.rememberDNS(query, answer)
	if network == "udp" && len(response) > udpSize {
		return truncateDNS(response, answer, udpSize)
	}
	return response, nil
}

func truncateDNS(wire []byte, answer dnsmessage.Message, limit int) ([]byte, error) {
	// Rebuild counts and compression pointers at whole-record boundaries.
	// Truncate reserves space for EDNS and keeps records in section order.
	var msg dns.Msg
	if err := msg.Unpack(wire); err == nil {
		// Compression alone may fit the entire answer. Truncate preserves
		// the upstream TC bit and sets it when records have been omitted.
		msg.Truncate(limit)
		if packed, err := msg.Pack(); err == nil && len(packed) <= limit {
			return packed, nil
		}
	}
	// An oversized OPT or a signed message can prevent normal truncation.
	// The validated single question always fits the minimum UDP size.
	reply := dnsmessage.Message{Header: answer.Header, Questions: answer.Questions}
	reply.Truncated = true
	for _, r := range answer.Additionals {
		if r.Header.Type == dnsmessage.TypeOPT {
			r.Body = &dnsmessage.OPTResource{}
			reply.Additionals = []dnsmessage.Resource{r}
			break
		}
	}
	return reply.Pack()
}

// Each configured transport may consume its dial timeout before the next
// attempt. Allow another interval for the authenticated open, then the DNS
// response timeout. Direct connections keep the original five-second budget.
func (c *Client) dnsExchangeContext(parent context.Context, name string) (context.Context, context.CancelFunc) {
	setup := c.cfg.Outbounds[name].setupTimeout()
	return context.WithTimeout(parent, setup+dnsResponseTimeout)
}

func validDNSResponse(q, a dnsmessage.Message) bool {
	return a.Header.Response && a.Header.ID == q.Header.ID && len(a.Questions) == 1 && a.Questions[0] == q.Questions[0]
}
func dnsFailure(q dnsmessage.Message) []byte {
	q.Header.Response = true
	q.Header.RCode = dnsmessage.RCodeServerFailure
	q.Header.RecursionAvailable = true
	q.Answers = nil
	q.Authorities = nil
	q.Additionals = nil
	raw, _ := q.Pack()
	return raw
}

func (entry domainEntry) prune(now time.Time) {
	for name, expiry := range entry.names {
		if !expiry.After(now) {
			delete(entry.names, name)
		}
	}
}

func (c *Client) rememberDNS(q, a dnsmessage.Message) {
	if a.Header.RCode != dnsmessage.RCodeSuccess || a.Header.Truncated || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET {
		return
	}
	domain := strings.ToLower(strings.TrimSuffix(q.Questions[0].Name.String(), "."))
	// Each owner carries the smallest TTL along its CNAME path. Propagating
	// into a fresh map bounds traversal to eight links even for ordered RRs.
	owners := map[string]uint32{domain: 3600}
	for i := 0; i < 8; i++ {
		changed := false
		next := make(map[string]uint32, len(owners))
		for name, ttl := range owners {
			next[name] = ttl
		}
		for _, r := range a.Answers {
			ownerTTL, known := owners[strings.ToLower(strings.TrimSuffix(r.Header.Name.String(), "."))]
			if cname, ok := r.Body.(*dnsmessage.CNAMEResource); ok && known && r.Header.Class == dnsmessage.ClassINET {
				name := strings.ToLower(strings.TrimSuffix(cname.CNAME.String(), "."))
				ttl := min(ownerTTL, r.Header.TTL)
				if previous, exists := next[name]; !exists || ttl < previous {
					next[name] = ttl
					changed = true
				}
			}
		}
		owners = next
		if !changed {
			break
		}
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.domains == nil {
		c.domains = make(map[netip.Addr]domainEntry)
	}
	if len(c.domains) >= 8192 {
		for ip, entry := range c.domains {
			entry.prune(now)
			if len(entry.names) == 0 && !entry.overflowUntil.After(now) {
				delete(c.domains, ip)
			}
		}
	}
	for _, r := range a.Answers {
		ownerTTL, known := owners[strings.ToLower(strings.TrimSuffix(r.Header.Name.String(), "."))]
		if !known || r.Header.Class != dnsmessage.ClassINET {
			continue
		}
		ttl := min(ownerTTL, r.Header.TTL)
		if ttl == 0 {
			continue
		}
		var ip netip.Addr
		switch body := r.Body.(type) {
		case *dnsmessage.AResource:
			ip = netip.AddrFrom4(body.A)
		case *dnsmessage.AAAAResource:
			ip = netip.AddrFrom16(body.AAAA)
		default:
			continue
		}
		entry, ok := c.domains[ip]
		if !ok {
			if len(c.domains) >= 8192 {
				continue
			}
			entry = domainEntry{names: map[string]time.Time{}}
		}
		if len(entry.names) >= maxNamesPerAddress {
			entry.prune(now)
		}
		expiry := now.Add(time.Duration(ttl) * time.Second)
		if _, known := entry.names[domain]; known || len(entry.names) < maxNamesPerAddress {
			entry.names[domain] = expiry
		} else if expiry.After(entry.overflowUntil) {
			entry.overflowUntil = expiry
		}
		c.domains[ip] = entry
	}
}
func (c *Client) domainFor(ip netip.Addr) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.domains[ip]
	if !ok {
		return ""
	}
	now := time.Now()
	if entry.overflowUntil.After(now) {
		return ""
	}
	name := ""
	for candidate, expiry := range entry.names {
		if !expiry.After(now) {
			delete(entry.names, candidate)
			continue
		}
		if name != "" {
			return ""
		}
		name = candidate
	}
	if len(entry.names) == 0 {
		delete(c.domains, ip)
	}
	return name
}
