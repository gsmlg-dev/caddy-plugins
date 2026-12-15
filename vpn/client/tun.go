package client

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/hooks"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/rules"
)

type flowKey struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	protocol         uint8
}
type reverseKey struct {
	outbound string
	flowKey
}
type flowBinding struct {
	key      flowKey
	reverse  reverseKey
	outbound string
	source   netip.Addr
	last     time.Time
	session  PacketSession
}

func keyFor(p protocol.IPPacket) flowKey {
	return flowKey{p.SrcIP, p.DstIP, p.SrcPort, p.DstPort, p.Protocol}
}

// Only sessions attached to the running TUN can emit local events.
type tunSession struct {
	*packetSession
	events *hooks.Session
}

func endTunnel(s PacketSession, reason string) {
	if ts, ok := s.(*tunSession); ok {
		ts.events.End(reason)
	}
}

func (c *Client) recordTunnelDial(name string, err error) {
	// A timeout after Open might be a pending DHCP decision. Only a
	// transport failure before authentication is eligible for failover.
	var unavailable *BeforeOpenError
	if err == nil || errors.As(err, &unavailable) {
		c.recordHealth(name, err, 0)
	}
}

func (c *Client) dialTunnel(name string) (*tunSession, error) {
	r := c.cfg.Outbounds[name]
	events, err := c.hooks.Reserve(name, r.OnConnect, r.OnDisconnect)
	if err != nil {
		return nil, err
	}
	session, err := dialPacket(c.ctx, r, "ip", "", c.cfg.TUN.MTU, r.MDNS)
	c.recordTunnelDial(name, err)
	if err != nil {
		events.End("local_close")
		return nil, err
	}
	return &tunSession{packetSession: session, events: events}, nil
}

func (c *Client) readyTunnel(name string, s *tunSession) error {
	p := s.packetSession
	if err := p.ctx.Err(); err != nil {
		return err
	}
	if len(p.info.Addresses) == 0 {
		return errors.New("IP server assigned no addresses")
	}
	if s.events != nil && p.info.SessionID == "" {
		return errors.New("missing IP session ID")
	}
	previous := c.applied
	if err := c.replacePrimary(name, s); err != nil {
		return err
	}
	if err := p.startDiscovery(c.cfg.Outbounds[name].MDNS); err != nil {
		return c.rollbackPrimary(previous, err)
	}
	if err := p.ctx.Err(); err != nil {
		return c.rollbackPrimary(previous, err)
	}
	if s.events != nil {
		ip, _ := netip.ParsePrefix(p.info.Addresses[0])
		s.events.Ready(hooks.Info{Role: "client", SessionID: p.info.SessionID, Interface: device.InterfaceName(c.device, c.cfg.TUN.Name), Outbound: name, ClientIP: ip.Addr().String(), RemoteAddr: p.remoteAddr(), Protocol: p.conn.protocol})
	}
	return nil
}

func (c *Client) startTUN() error {
	name, err := c.choose(c.cfg.DefaultOutbound)
	if err != nil {
		return err
	}
	if special(name) {
		return errors.New("TUN primary group must currently select a VPN endpoint")
	}
	s, err := c.dialTunnel(name)
	for attempts := 1; err != nil && attempts < len(c.cfg.Outbounds); attempts++ {
		var unavailable *BeforeOpenError
		group, ok := c.cfg.Groups[c.cfg.DefaultOutbound]
		if !ok || group.Type == "select" || !errors.As(err, &unavailable) {
			break
		}
		next, selectErr := c.choose(c.cfg.DefaultOutbound)
		if selectErr != nil || next == name || special(next) {
			break
		}
		name = next
		s, err = c.dialTunnel(name)
	}
	if err != nil {
		return fmt.Errorf("open primary IP tunnel: %w", err)
	}
	c.sessions[name] = s
	cfg, err := effectiveTUN(*c.cfg.TUN, s.Info(), c.cfg.Outbounds[name].Address)
	if err != nil {
		return err
	}
	c.primary, c.applied = name, cfg
	if c.cfg.DirectDevice != nil {
		c.direct, err = c.BackendFactory(c.ctx, *c.cfg.DirectDevice)
		if err != nil {
			return err
		}
	}
	c.device, err = c.BackendFactory(c.ctx, cfg)
	if err != nil {
		return err
	}
	if err = c.readyTunnel(name, s); err != nil {
		return err
	}
	if c.direct != nil {
		session := &localPacketSession{PacketConn: c.direct, cfg: *c.cfg.DirectDevice}
		c.sessions["direct"] = session
		go c.readTunnel("direct", session)
	}
	go c.readTunnel(name, s)
	go c.routePackets()
	return nil
}
func splitDefaults(routes []string) []string {
	var out []string
	for _, r := range routes {
		switch r {
		case "0.0.0.0/0":
			out = append(out, "0.0.0.0/1", "128.0.0.0/1")
		case "::/0":
			out = append(out, "::/1", "8000::/1")
		default:
			out = append(out, r)
		}
	}
	return out
}

func (c *Client) session(name string) (PacketSession, error) {
	c.tunMu.Lock()
	current := c.sessions[name]
	c.tunMu.Unlock()
	if current != nil {
		return current, nil
	}
	c.connectMu.Lock()
	defer c.connectMu.Unlock()
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	c.tunMu.Lock()
	current = c.sessions[name]
	c.tunMu.Unlock()
	if current != nil {
		return current, nil
	}
	if name == "direct" {
		return nil, errors.New("no active direct_device")
	}
	s, err := c.dialTunnel(name)
	if err != nil {
		return nil, err
	}
	if err = c.readyTunnel(name, s); err != nil {
		endTunnel(s, "local_close")
		_ = s.Close()
		return nil, err
	}
	c.tunMu.Lock()
	c.sessions[name] = s
	c.tunMu.Unlock()
	go c.readTunnel(name, s)
	return s, nil
}
func (c *Client) routePackets() {
	for {
		packet, err := c.device.ReadPacket(c.ctx)
		if err != nil {
			if c.ctx.Err() == nil {
				c.fail(err)
			}
			return
		}
		c.packetsOut.Add(1)
		p, err := protocol.ParseIPPacket(packet)
		if err != nil || p.Fragmented {
			c.dropped.Add(1)
			continue
		}
		key := keyFor(p)
		now := time.Now()
		c.tunMu.Lock()
		binding := c.flows[key]
		if binding != nil && now.Sub(binding.last) > 5*time.Minute {
			delete(c.reverse, binding.reverse)
			delete(c.flows, key)
			binding = nil
		}
		c.tunMu.Unlock()
		if binding == nil {
			m := rules.Metadata{SrcIP: p.SrcIP, DstIP: p.DstIP, SrcPort: p.SrcPort, DstPort: p.DstPort, Network: p.Network, Inbound: "tun", Domain: c.domainFor(p.DstIP)}
			name, err := c.choose(c.engine.Match(m).Outbound)
			if err != nil || strings.EqualFold(name, "reject") {
				c.dropped.Add(1)
				continue
			}
			s, err := c.session(name)
			if err != nil {
				c.dropped.Add(1)
				continue
			}
			source := p.SrcIP
			if name != "direct" {
				source, err = assignedSource(s.Info().Addresses, p.SrcIP)
				// A packet read before a lease change can trigger this reconnect.
				// Never pin its retired local address into the new reverse map.
				if err != nil || (name == c.primary && p.SrcIP.Is4() && source != p.SrcIP && slices.Contains(s.Info().Capabilities, "dhcpv4")) {
					c.dropped.Add(1)
					continue
				}
			}
			binding = &flowBinding{key: key, outbound: name, source: source, last: now, session: s}
			binding.reverse = reverseKey{outbound: name, flowKey: flowKey{src: p.DstIP, dst: source, srcPort: p.DstPort, dstPort: p.SrcPort, protocol: p.Protocol}}
			c.tunMu.Lock()
			if len(c.flows) >= 8192 {
				c.expireFlows(now)
			}
			old := c.reverse[binding.reverse]
			if c.sessions[name] != s || len(c.flows) >= 8192 || (old != nil && old.key != key) {
				c.tunMu.Unlock()
				c.dropped.Add(1)
				continue
			}
			c.flows[key] = binding
			c.reverse[binding.reverse] = binding
			c.tunMu.Unlock()
		}
		c.tunMu.Lock()
		binding.last = now
		c.tunMu.Unlock()
		s, err := c.session(binding.outbound)
		if err != nil {
			c.dropped.Add(1)
			continue
		}
		if binding.session != s {
			c.tunMu.Lock()
			if c.flows[key] == binding {
				delete(c.flows, key)
				delete(c.reverse, binding.reverse)
			}
			c.tunMu.Unlock()
			c.dropped.Add(1)
			continue
		}
		originalPacket := packet
		if p.SrcIP != binding.source {
			packet, err = protocol.UpdateIPAddresses(packet, binding.source, netip.Addr{})
			if err != nil {
				c.dropped.Add(1)
				continue
			}
		}
		c.observeDNSQuery(originalPacket)
		if err = s.WritePacket(c.ctx, packet); err != nil {
			c.dropped.Add(1)
			c.forgetDNSQuery(originalPacket)
		}
	}
}
func (c *Client) readTunnel(name string, s PacketSession) {
	for {
		packet, err := s.ReadPacket(c.ctx)
		if err != nil {
			if c.ctx.Err() == nil && name != "direct" && !slices.Contains(s.Info().Capabilities, "dhcpv4") {
				c.recordHealth(name, err, 0)
			}
			c.tunMu.Lock()
			if c.sessions[name] == s {
				reason := hooks.Reason(err)
				if c.ctx.Err() != nil {
					reason = "local_close"
				}
				endTunnel(s, reason)
				delete(c.sessions, name)
				for key, b := range c.flows {
					if b.session == s {
						delete(c.flows, key)
						delete(c.reverse, b.reverse)
					}
				}
			}
			c.tunMu.Unlock()
			_ = s.Close()
			if c.ctx.Err() == nil && name == c.primary && slices.Contains(s.Info().Capabilities, "dhcpv4") {
				go c.reconnectPrimary(name)
			}
			if name == "direct" && c.ctx.Err() == nil {
				c.fail(err)
			}
			return
		}
		p, err := protocol.ParseIPPacket(packet)
		if err != nil || p.Fragmented {
			c.dropped.Add(1)
			continue
		}
		key := keyFor(p)
		quoted, isError, quoteErr := protocol.ICMPQuotedPacket(packet)
		if quoteErr != nil {
			c.dropped.Add(1)
			continue
		}
		if isError {
			key = flowKey{src: quoted.DstIP, dst: quoted.SrcIP, srcPort: quoted.DstPort, dstPort: quoted.SrcPort, protocol: quoted.Protocol}
		}
		c.tunMu.Lock()
		b := c.reverse[reverseKey{name, key}]
		active := c.sessions[name] == s
		c.tunMu.Unlock()
		if !active || (b != nil && b.session != s) {
			c.dropped.Add(1)
			continue
		}
		if b == nil {
			if !c.allowPeerPing(name, s, p) {
				c.dropped.Add(1)
				continue
			}
		} else if p.DstIP != b.key.src {
			packet, err = protocol.UpdateIPAddresses(packet, netip.Addr{}, b.key.src)
			if err != nil {
				c.dropped.Add(1)
				continue
			}
		}
		if session, ok := s.(*tunSession); ok {
			session.events.Activity()
		}
		c.observeDNSPacket(packet)
		if err = c.device.WritePacket(c.ctx, packet); err != nil {
			if c.ctx.Err() == nil {
				c.fail(err)
			}
			return
		}
		c.packetsIn.Add(1)
	}
}

// A peer may initiate echo requests only to an address both configured on
// this TUN and assigned to this session. Never accept the whole local prefix.
func (c *Client) allowPeerPing(name string, s PacketSession, p protocol.IPPacket) bool {
	peer := c.cfg.Outbounds[name].AllowPingFrom
	if !peer.IsValid() || p.SrcIP != peer || p.Fragmented || len(p.Payload) < 8 || p.Payload[1] != 0 {
		return false
	}
	v4 := p.Version == 4 && p.HeaderLength == 20 && p.Protocol == 1 && p.Payload[0] == 8
	v6 := p.Version == 6 && p.HeaderLength == 40 && p.Protocol == 58 && p.Payload[0] == 128
	if (!v4 && !v6) || c.cfg.TUN == nil {
		return false
	}
	for _, raw := range c.cfg.TUN.Addresses {
		local, err := netip.ParsePrefix(raw)
		if err != nil || local.Addr() != p.DstIP {
			continue
		}
		for _, assigned := range s.Info().Addresses {
			if ip, err := netip.ParsePrefix(assigned); err == nil && ip.IsSingleIP() && ip.Addr() == p.DstIP {
				return true
			}
		}
	}
	return false
}

func assignedSource(addresses []string, original netip.Addr) (netip.Addr, error) {
	var candidate netip.Addr
	for _, raw := range addresses {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return candidate, err
		}
		if p.Addr().BitLen() == original.BitLen() {
			if p.Contains(original) {
				return original, nil
			}
			if !candidate.IsValid() && p.Bits() == p.Addr().BitLen() {
				candidate = p.Addr()
			}
		}
	}
	if !candidate.IsValid() {
		return candidate, errors.New("outbound has no assigned address for IP family")
	}
	return candidate, nil
}
func (c *Client) expireFlows(now time.Time) {
	for key, b := range c.flows {
		ttl := 5 * time.Minute
		if b.key.protocol == 17 {
			ttl = time.Minute
		}
		if now.Sub(b.last) > ttl {
			delete(c.flows, key)
			delete(c.reverse, b.reverse)
		}
	}
}

type localPacketSession struct {
	device.PacketConn
	cfg device.Config
}

func (s *localPacketSession) Info() protocol.Reply {
	return protocol.Reply{Version: 1, Status: "ok", MTU: s.cfg.MTU, Addresses: s.cfg.Addresses}
}
func (s *localPacketSession) Protocol() string { return "direct-device" }

type Status struct {
	PacketsIn  uint64            `json:"packets_in"`
	PacketsOut uint64            `json:"packets_out"`
	Dropped    uint64            `json:"dropped"`
	Transports map[string]string `json:"transports"`
}

func (c *Client) Status() Status {
	status := Status{PacketsIn: c.packetsIn.Load(), PacketsOut: c.packetsOut.Load(), Dropped: c.dropped.Load(), Transports: map[string]string{}}
	c.tunMu.Lock()
	defer c.tunMu.Unlock()
	for name, s := range c.sessions {
		status.Transports[name] = s.Protocol()
	}
	return status
}

// RelayPackets is also useful for a platform-specific VPN extension embedding
// this client. It preserves packet boundaries and cancels both directions.
func RelayPackets(ctx context.Context, a, b device.PacketConn) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	copyPackets := func(dst, src device.PacketConn) {
		for {
			p, err := src.ReadPacket(ctx)
			if err == nil {
				err = dst.WritePacket(ctx, p)
			}
			if err != nil {
				done <- err
				return
			}
		}
	}
	go copyPackets(a, b)
	go copyPackets(b, a)
	err := <-done
	cancel()
	_ = a.Close()
	_ = b.Close()
	<-done
	return err
}
