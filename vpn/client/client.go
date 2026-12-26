package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/hooks"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/rules"
)

type Group struct {
	Type            string   `json:"type"`
	Members         []string `json:"members"`
	Selected        string   `json:"selected,omitempty"`
	URL             string   `json:"url,omitempty"`
	IntervalSeconds int      `json:"interval_seconds,omitempty"`
}

type Config struct {
	Outbounds       map[string]Remote       `json:"outbounds"`
	Groups          map[string]Group        `json:"groups,omitempty"`
	Rules           []rules.Rule            `json:"rules,omitempty"`
	RuleSets        map[string][]rules.Rule `json:"rule_sets,omitempty"`
	DefaultOutbound string                  `json:"default_outbound"`
	TUN             *device.Config          `json:"tun,omitempty"`
	DirectDevice    *device.Config          `json:"direct_device,omitempty"`
	EgressInterface string                  `json:"egress_interface,omitempty"`
	SOCKSListen     string                  `json:"socks_listen,omitempty"`
	HTTPListen      string                  `json:"http_listen,omitempty"`
	DNSListen       string                  `json:"dns_listen,omitempty"`
	DNSUpstream     string                  `json:"dns_upstream,omitempty"`
	DNSOutbound     string                  `json:"dns_outbound,omitempty"`
}

// BackendFactory lets an embedding application supply an OS VPN API or an
// in-memory interface without coupling the packet pipeline to Caddy.
type BackendFactory func(context.Context, device.Config) (device.PacketConn, error)

type health struct {
	checked   bool
	healthy   bool
	latency   time.Duration
	checkedAt time.Time
}
type domainEntry struct {
	names         map[string]time.Time
	overflowUntil time.Time // Untracked names still prevent a unique match.
}
type Client struct {
	primary        string
	applied        device.Config
	hooks          *hooks.Dispatcher
	cfg            Config
	engine         *rules.Engine
	BackendFactory BackendFactory
	lifecycle      sync.Mutex
	mu             sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	started        bool
	closed         bool
	resources      []io.Closer
	undoRoutes     func()
	routeMu        sync.Mutex             // serialize late endpoint pins with primary reconfiguration
	pins           map[string]endpointPin // protected by mu, nil outside TUN mode
	splitPeers     []netip.Addr
	health         map[string]health
	domains        map[netip.Addr]domainEntry
	dnsTracker     dnsTracker
	err            error
	device         device.PacketConn
	direct         device.PacketConn
	tunMu          sync.Mutex
	tunForwarder   *tunForwarder
	sessions       map[string]PacketSession
	flows          map[flowKey]*flowBinding
	reverse        map[reverseKey]*flowBinding
	packetsIn      atomic.Uint64
	packetsOut     atomic.Uint64
	dropped        atomic.Uint64

	// KeepPrimaryAlive requests background reconnection even for a static
	// primary with no outgoing traffic. Set it before Start when embedding.
	KeepPrimaryAlive bool
}

// New validates and compiles the configuration without opening network sockets.
func New(input Config) (*Client, error) {
	// Copy caller-owned maps and slices before producing a reusable runtime.
	data, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err = json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.DefaultOutbound == "" {
		return nil, errors.New("default_outbound is required")
	}
	for name, r := range cfg.Outbounds {
		if cfg.TUN == nil && (r.OnConnect != "" || r.OnDisconnect != "") {
			return nil, fmt.Errorf("outbound %s session hooks require a tun", name)
		}
		if name == "" || special(name) {
			return nil, fmt.Errorf("reserved outbound name %q", name)
		}
		if r.MDNS != nil {
			if cfg.TUN == nil || cfg.TUN.Name == "" {
				return nil, fmt.Errorf("outbound %s mdns requires a named tun", name)
			}
			if err := r.MDNS.Validate(cfg.TUN.Name); err != nil {
				return nil, fmt.Errorf("outbound %s: %w", name, err)
			}
		}
		prepared, _, err := r.prepare()
		if err != nil {
			return nil, fmt.Errorf("outbound %s: %w", name, err)
		}
		// Keep dial defaults for DNS and probe timeout budgeting, but never persist
		// credentials resolved from TokenEnv during validation.
		r.Protocols, r.DialTimeoutMS = prepared.Protocols, prepared.DialTimeoutMS
		cfg.Outbounds[name] = r
	}
	exists := func(name string) bool {
		_, r := cfg.Outbounds[name]
		_, g := cfg.Groups[name]
		return special(name) || r || g
	}
	for name, g := range cfg.Groups {
		if name == "" || special(name) {
			return nil, errors.New("invalid group name")
		}
		if _, ok := cfg.Outbounds[name]; ok {
			return nil, errors.New("group/outbound name collision")
		}
		if len(g.Members) == 0 {
			return nil, fmt.Errorf("group %s is empty", name)
		}
		members := map[string]bool{}
		for _, m := range g.Members {
			if _, ok := cfg.Outbounds[m]; !ok && !strings.EqualFold(m, "direct") {
				return nil, fmt.Errorf("group %s: members must be endpoints or direct", name)
			}
			if members[m] {
				return nil, errors.New("duplicate group member")
			}
			members[m] = true
		}
		switch g.Type {
		case "select":
			if g.Selected == "" {
				g.Selected = g.Members[0]
			}
			if !members[g.Selected] {
				return nil, errors.New("selected must be a group member")
			}
		case "fallback":
		case "url-test":
			u, e := url.Parse(g.URL)
			if e != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
				return nil, errors.New("url-test requires an explicit http(s) URL without credentials")
			}
		default:
			return nil, fmt.Errorf("unknown group type %q", g.Type)
		}
		if g.IntervalSeconds == 0 {
			g.IntervalSeconds = 30
		}
		if g.IntervalSeconds < 5 || g.IntervalSeconds > 3600 {
			return nil, errors.New("group interval_seconds must be 5..3600")
		}
		cfg.Groups[name] = g
	}
	if !exists(cfg.DefaultOutbound) {
		return nil, errors.New("unknown default_outbound")
	}
	for _, r := range cfg.Rules {
		if !exists(r.Outbound) {
			return nil, fmt.Errorf("unknown rule outbound %q", r.Outbound)
		}
	}
	engine, err := rules.Compile(cfg.Rules, cfg.RuleSets, cfg.DefaultOutbound)
	if err != nil {
		return nil, err
	}
	used := make(map[netip.AddrPort]bool)
	for _, addr := range []string{cfg.SOCKSListen, cfg.HTTPListen, cfg.DNSListen} {
		if addr == "" {
			continue
		}
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid local listener %q: %w", addr, err)
		}
		if !ap.Addr().IsLoopback() {
			return nil, errors.New("unauthenticated local listeners must bind a numeric loopback address")
		}
		// All three services bind TCP. Port zero requests an independent
		// ephemeral port and can be used by multiple services.
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if ap.Port() != 0 && used[ap] {
			return nil, fmt.Errorf("duplicate local TCP listener %s", ap)
		}
		used[ap] = true
	}
	if cfg.DNSListen != "" {
		if _, _, err = protocol.ParseTarget(cfg.DNSUpstream); err != nil {
			return nil, fmt.Errorf("dns_upstream: %w", err)
		}
		if cfg.DNSOutbound != "" && !exists(cfg.DNSOutbound) {
			return nil, errors.New("unknown dns_outbound")
		}
	}
	if cfg.TUN != nil {
		if err = cfg.TUN.Validate(); err != nil {
			return nil, err
		}
		if special(cfg.DefaultOutbound) {
			return nil, errors.New("TUN default_outbound must select a VPN endpoint to obtain an address")
		}
		if cfg.DirectDevice == nil {
			for _, r := range cfg.Rules {
				if strings.EqualFold(r.Outbound, "direct") {
					return nil, errors.New("TUN DIRECT rules require direct_device and OS policy routing")
				}
			}
			for _, g := range cfg.Groups {
				for _, m := range g.Members {
					if strings.EqualFold(m, "direct") {
						return nil, errors.New("TUN DIRECT group members require direct_device")
					}
				}
			}
		}
	}
	if cfg.DirectDevice != nil {
		if err = cfg.DirectDevice.Validate(); err != nil {
			return nil, err
		}
	}
	return &Client{hooks: hooks.New(), cfg: cfg, engine: engine, BackendFactory: device.Open, health: map[string]health{}, domains: map[netip.Addr]domainEntry{}, sessions: map[string]PacketSession{}, flows: map[flowKey]*flowBinding{}, reverse: map[reverseKey]*flowBinding{}}, nil
}
func special(s string) bool { return strings.EqualFold(s, "direct") || strings.EqualFold(s, "reject") }

func (c *Client) Start(parent context.Context) error {
	c.lifecycle.Lock()
	c.mu.Lock()
	if c.started || c.closed {
		c.mu.Unlock()
		c.lifecycle.Unlock()
		return errors.New("client already started or closed")
	}
	c.started = true
	c.ctx, c.cancel = context.WithCancel(parent)
	c.mu.Unlock()
	ok := false
	defer func() {
		c.lifecycle.Unlock()
		if !ok {
			_ = c.Close()
		}
	}()
	if c.cfg.TUN != nil {
		pending, err := c.prepareEndpoints()
		if err != nil {
			return err
		}
		if err := c.startTUN(); err != nil {
			return err
		}
		if len(pending) != 0 {
			c.tunForwarder.launch(func() { c.retryEndpoints(pending) })
		}
	}
	for _, local := range []struct {
		addr  string
		serve func(context.Context, net.Listener) error
	}{{c.cfg.SOCKSListen, c.serveSOCKS}, {c.cfg.HTTPListen, c.serveHTTP}} {
		if local.addr == "" {
			continue
		}
		listener, err := net.Listen("tcp", local.addr)
		if err != nil {
			return err
		}
		c.resources = append(c.resources, listener)
		go func(l net.Listener, serve func(context.Context, net.Listener) error) {
			if err := serve(c.ctx, l); err != nil && c.ctx.Err() == nil {
				c.fail(err)
			}
		}(listener, local.serve)
	}
	if c.cfg.DNSListen != "" {
		if err := c.startDNS(); err != nil {
			return err
		}
	}
	for name, g := range c.cfg.Groups {
		if g.Type == "url-test" {
			go c.probeGroup(c.ctx, name, g)
		}
	}
	go func() { <-c.ctx.Done(); _ = c.Close() }()
	ok = true
	return nil
}

func (c *Client) fail(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	cancel := c.cancel
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}
func (c *Client) Wait(ctx context.Context) error {
	c.mu.Lock()
	life := c.ctx
	c.mu.Unlock()
	if life == nil {
		return errors.New("client not started")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-life.Done():
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.err
	}
}
func (c *Client) Close() error {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.cancel != nil {
		c.cancel()
	}
	resources := c.resources
	c.mu.Unlock()
	for _, r := range resources {
		_ = r.Close()
	}
	c.stopTUN()
	if c.hooks != nil {
		c.hooks.Close()
	}
	if c.undoRoutes != nil {
		c.undoRoutes()
	}
	return nil
}

func (c *Client) choose(name string) (string, error) {
	if strings.EqualFold(name, "direct") {
		return "direct", nil
	}
	if strings.EqualFold(name, "reject") {
		return "reject", nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.cfg.Groups[name]
	if !ok {
		if _, ok = c.cfg.Outbounds[name]; !ok {
			return "", errors.New("unknown outbound")
		}
		return name, c.pins[name].err
	}
	if g.Type == "select" {
		if special(g.Selected) {
			return strings.ToLower(g.Selected), nil
		}
		return g.Selected, c.pins[g.Selected].err
	}
	selected := ""
	var unresolved error
	var fastest time.Duration
	healthySelected := false
	for _, m := range g.Members {
		if err := c.pins[m].err; err != nil {
			unresolved = err
			continue
		}
		// Missing endpoint DNS must not silently redirect a VPN flow to DIRECT.
		if unresolved != nil && special(m) {
			continue
		}
		h := c.health[m]
		if h.checked && !h.healthy && time.Since(h.checkedAt) < 30*time.Second {
			continue
		}
		if selected == "" {
			selected = m
			fastest = h.latency
			healthySelected = h.checked && h.healthy
		}
		if g.Type == "url-test" && h.checked && h.healthy && (!healthySelected || fastest == 0 || (h.latency > 0 && h.latency < fastest)) {
			selected = m
			fastest = h.latency
			healthySelected = true
		}
		if g.Type == "fallback" {
			if special(m) {
				return strings.ToLower(m), nil
			}
			return m, nil
		}
	}
	if selected == "" {
		if unresolved != nil {
			return "", unresolved
		}
		return "", errors.New("no healthy group member")
	}
	if special(selected) {
		return strings.ToLower(selected), nil
	}
	return selected, nil
}
func (c *Client) metadata(network, target, inbound string, peer netip.AddrPort) (rules.Metadata, error) {
	host, port, err := protocol.ParseTarget(target)
	if err != nil {
		return rules.Metadata{}, err
	}
	m := rules.Metadata{Network: network, DstPort: port, Inbound: inbound, SrcIP: peer.Addr().Unmap(), SrcPort: peer.Port()}
	if ip, e := netip.ParseAddr(host); e == nil {
		m.DstIP = ip.Unmap()
		m.Domain = c.domainFor(m.DstIP)
	} else {
		m.Domain = host
	}
	return m, nil
}
func (c *Client) DialContext(ctx context.Context, network, target, inbound string) (net.Conn, error) {
	return c.DialContextFrom(ctx, network, target, inbound, netip.AddrPort{})
}

// DialContextFrom routes a TCP connection using the original inbound peer.
// Callers should supply the actual socket peer. An empty peer omits source metadata.
func (c *Client) DialContextFrom(ctx context.Context, network, target, inbound string, peer netip.AddrPort) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("DialContext supports TCP only")
	}
	m, err := c.metadata("tcp", target, inbound, peer)
	if err != nil {
		return nil, err
	}
	name, err := c.choose(c.engine.Match(m).Outbound)
	if err != nil {
		return nil, err
	}
	return c.dialTCPOutbound(ctx, name, target)
}
func (c *Client) dialTCPOutbound(ctx context.Context, name, target string) (net.Conn, error) {
	conn, err := c.openTCPOutbound(ctx, name, target)
	if !special(name) && ctx.Err() == nil {
		c.recordHealth(name, err, 0)
	}
	return conn, err
}

func (c *Client) openTCPOutbound(ctx context.Context, name, target string) (net.Conn, error) {
	if name == "reject" {
		return nil, errors.New("connection rejected by rule")
	}
	if strings.EqualFold(name, "direct") {
		return c.directDialer().DialContext(ctx, "tcp", target)
	}
	remote, err := c.pinnedRemote(name)
	if err != nil {
		return nil, err
	}
	return DialTCP(ctx, remote, target)
}
func (c *Client) DialUDP(ctx context.Context, target, inbound string) (PacketSession, error) {
	return c.DialUDPFrom(ctx, target, inbound, netip.AddrPort{})
}

// DialUDPFrom routes a UDP association using the original inbound peer.
// An empty peer has the same behavior as DialUDP.
func (c *Client) DialUDPFrom(ctx context.Context, target, inbound string, peer netip.AddrPort) (PacketSession, error) {
	m, err := c.metadata("udp", target, inbound, peer)
	if err != nil {
		return nil, err
	}
	name, err := c.choose(c.engine.Match(m).Outbound)
	if err != nil {
		return nil, err
	}
	return c.dialUDPOutbound(ctx, name, target)
}
func (c *Client) dialUDPOutbound(ctx context.Context, name, target string) (PacketSession, error) {
	if name == "reject" {
		return nil, errors.New("datagram rejected by rule")
	}
	if name == "direct" {
		conn, err := c.directDialer().DialContext(ctx, "udp", target)
		if err != nil {
			return nil, err
		}
		return &directUDP{Conn: conn}, nil
	}
	remote, err := c.pinnedRemote(name)
	if err != nil {
		return nil, err
	}
	s, err := DialPacket(ctx, remote, "udp", target, 1280)
	if ctx.Err() == nil {
		c.recordHealth(name, err, 0)
	}
	return s, err
}
func (c *Client) recordHealth(name string, err error, latency time.Duration) {
	// A policy or certificate failure must not promote a fallback such as
	// DIRECT on the next request.
	var remote *protocol.RemoteError
	if errors.As(err, &remote) || isAuthenticationError(err) {
		return
	}
	c.mu.Lock()
	previous := c.health[name]
	if latency == 0 {
		latency = previous.latency
	}
	c.health[name] = health{checked: true, healthy: err == nil, latency: latency, checkedAt: time.Now()}
	c.mu.Unlock()
}

const probeResponseTimeout = 5 * time.Second

func (c *Client) probeGroup(ctx context.Context, _ string, g Group) {
	ticker := time.NewTicker(time.Duration(g.IntervalSeconds) * time.Second)
	defer ticker.Stop()
	for {
		for _, name := range g.Members {
			if ctx.Err() != nil {
				return
			}
			c.probeMember(ctx, name, g.URL)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (c *Client) probeMember(parent context.Context, name, rawURL string) {
	if _, err := c.pinnedRemote(name); err != nil {
		return
	}
	start := time.Now()
	setup := c.cfg.Outbounds[name].setupTimeout()
	ctx, cancel := context.WithTimeout(parent, setup+probeResponseTimeout)
	defer cancel()
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, target string) (net.Conn, error) {
			// net/http detaches its dial context from request cancellation.
			// This transport only serves this probe, including a late dial.
			conn, err := c.openTCPOutbound(ctx, name, target)
			if err != nil {
				return nil, err
			}
			// Unused setup time must not extend the HTTP(S) response budget.
			if err := conn.SetDeadline(time.Now().Add(probeResponseTimeout)); err != nil {
				_ = conn.Close()
				return nil, err
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err == nil {
		var resp *http.Response
		resp, err = transport.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 500 {
				err = fmt.Errorf("probe status %d", resp.StatusCode)
			}
		}
	}
	// Only the final HTTP outcome updates health. A canceled client or a
	// detached dial finishing later must not change the next selection.
	if parent.Err() == nil {
		c.recordHealth(name, err, time.Since(start))
	}
}

func (c *Client) directDialer() *net.Dialer {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: socketControl(c.cfg.EgressInterface)}
	d.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(c.cfg.DNSUpstream); err == nil {
			if _, err = netip.ParseAddr(host); err == nil {
				address = c.cfg.DNSUpstream
			}
		}
		iface := c.cfg.EgressInterface
		if host, _, err := net.SplitHostPort(address); err == nil {
			if ip, err := netip.ParseAddr(host); err == nil && ip.IsLoopback() {
				iface = ""
			}
		}
		return (&net.Dialer{Control: socketControl(iface)}).DialContext(ctx, network, address)
	}}
	return d
}

type directUDP struct{ net.Conn }

func (d *directUDP) ReadPacket(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	_ = d.SetReadDeadline(deadline)
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { _ = d.SetReadDeadline(time.Now()); close(finished) })
	defer func() {
		if !stop() {
			<-finished
		}
	}()
	p := make([]byte, 65535)
	n, err := d.Read(p)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return p[:n], err
}
func (d *directUDP) WritePacket(ctx context.Context, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	_ = d.SetWriteDeadline(deadline)
	_, err := d.Write(p)
	return err
}
func (d *directUDP) Info() protocol.Reply {
	return protocol.Reply{Version: protocol.Version, Status: "ok", MTU: 65535}
}
func (d *directUDP) Protocol() string { return "direct-udp" }
