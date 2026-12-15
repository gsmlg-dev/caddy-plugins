package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/dhcp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func validateDHCP(c *configuration) error {
	for _, i := range c.identities {
		d := i.config.DHCP
		if d == nil {
			continue
		}
		if !i.modes["ip"] || i.config.Device.Name == "" {
			return fmt.Errorf("identity %q DHCP requires ip mode and a named device", i.name)
		}
		if err := d.Validate(); err != nil {
			return fmt.Errorf("identity %q: %w", i.name, err)
		}
		for _, ip := range i.sources {
			if ip.Unmap().Is4() {
				return fmt.Errorf("identity %q cannot combine static IPv4 and DHCP", i.name)
			}
		}
		relay := netip.MustParseAddr(d.RelayAddress)
		found := false
		for _, raw := range i.config.Device.Addresses {
			p := netip.MustParsePrefix(raw)
			if p.Addr() == relay {
				found = true
			}
			if !p.Addr().Is4() {
				continue
			}
			for _, other := range c.identities {
				if i == other || !other.modes["ip"] {
					continue
				}
				if i.config.Device.Name == other.config.Device.Name {
					return errors.New("DHCP identities need distinct devices")
				}
				for _, raw := range other.config.Device.Addresses {
					q := netip.MustParsePrefix(raw)
					if p.Overlaps(q) {
						return errors.New("overlapping DHCP gateway devices require distinct /32 gateway addresses")
					}
				}
			}
		}
		if !found {
			return fmt.Errorf("identity %q relay_address must belong to device.addresses", i.name)
		}
	}
	return nil
}

// A binding outlives a transport during takeover. Access to the cache and
// owner is under Engine.mu. Wire exchanges use only the per-identity lock.
type binding struct {
	ip          netip.Addr
	routes, dns []string
	done        <-chan struct{}
	valid       func() bool
	closeLease  func() error
	removeRoute func() error
	config      dhcp.Config
	owner       *association
	once        sync.Once
}

func requestLease(ctx context.Context, c dhcp.Config, server, id string) (*binding, error) {
	l, err := dhcp.Acquire(ctx, c, server, id)
	if err != nil {
		return nil, err
	}
	return &binding{ip: l.Address, routes: l.Routes, dns: l.DNS, done: l.Done(), valid: l.Valid, closeLease: l.Close}, nil
}

func (b *binding) close() {
	b.once.Do(func() {
		if b.removeRoute != nil {
			if err := b.removeRoute(); err != nil {
				slog.Warn("removing VPN return route", "error", err)
			}
		}
		if err := b.closeLease(); err != nil {
			slog.Warn("releasing VPN lease", "error", err)
		}
	})
}

// Called with the identity lock held. Reserve the address until both the
// kernel route and the external binding have actually been released.
func (e *Engine) dropBinding(name string, b *binding) {
	b.close()
	e.mu.Lock()
	if e.leases[name] == b {
		delete(e.leases, name)
	}
	e.mu.Unlock()
}

func (e *Engine) stopLeases() {
	e.mu.Lock()
	locks := make(map[string]*sync.Mutex, len(e.leases))
	for name := range e.leases {
		locks[name] = e.ipLocks[name]
	}
	e.mu.Unlock()
	for name, lock := range locks {
		lock.Lock()
		e.mu.Lock()
		b := e.leases[name]
		inactive := b != nil && (b.owner == nil || b.owner.closed.Load())
		e.mu.Unlock()
		if inactive {
			e.dropBinding(name, b)
		}
		lock.Unlock()
	}
}

func (e *Engine) leaseFor(ctx context.Context, i *identity, cc *configuration) (*binding, error) {
	e.mu.Lock()
	previous := e.leases[i.name]
	e.mu.Unlock()
	// Configure can publish new static reservations before the old leases
	// have drained. Check cached grants against the current policy too.
	reserved := func(ip netip.Addr) bool {
		for _, other := range cc.identities {
			if slices.Contains(other.sources, ip) {
				return true
			}
		}
		return false
	}
	if previous != nil {
		if previous.valid() && reflect.DeepEqual(previous.config, *i.config.DHCP) {
			if reserved(previous.ip) {
				e.dropBinding(i.name, previous)
				return nil, errors.New("DHCP address already assigned statically")
			}
			return previous, nil
		}
		e.dropBinding(i.name, previous)
	}
	b, err := e.requestLease(ctx, *i.config.DHCP, strings.ToLower(strings.TrimSuffix(cc.config.ServerNames[0], ".")), i.name)
	if err != nil {
		return nil, err
	}
	b.config = *i.config.DHCP
	if reserved(b.ip) {
		b.close()
		return nil, errors.New("DHCP address already assigned statically")
	}
	e.mu.Lock()
	for _, active := range e.leases {
		if active.ip == b.ip {
			e.mu.Unlock()
			b.close()
			return nil, errors.New("DHCP address already in use")
		}
	}
	e.leases[i.name] = b
	e.mu.Unlock()
	remove, err := e.addReturnRoute(ctx, i.config.Device.Name, b.ip, i.config.Device.Configure)
	if err != nil {
		e.dropBinding(i.name, b)
		return nil, err
	}
	b.removeRoute = remove
	return b, nil
}

// Stale cleanup must never remove a replacement's route or release its lease.
// Keep a valid binding briefly for immediate reconnects. No packet ownership
// survives the association that originally held it.
func (e *Engine) watchLease(a *association, lock *sync.Mutex) {
	b := a.lease
	select {
	case <-b.done:
		_ = a.end("lease_expired")
	case <-a.done:
		select {
		case <-time.After(3 * time.Second):
		case <-b.done:
		case <-e.done:
			return
		}
	}
	lock.Lock()
	defer lock.Unlock()
	e.mu.Lock()
	stale := e.leases[a.identity.name] == b && b.owner == a
	e.mu.Unlock()
	if stale {
		e.dropBinding(a.identity.name, b)
	}
}

func (b *binding) assign(i *identity, reply *protocol.Reply, capabilities []string) *identity {
	assigned := *i
	assigned.sources = append([]netip.Addr{b.ip}, i.sources...)
	reply.Addresses = append([]string{netip.PrefixFrom(b.ip, 32).String()}, reply.Addresses...)
	reply.Capabilities = append(reply.Capabilities, "dhcpv4")
	// Older clients apply every advertised DNS server and route as an
	// explicit identity setting, including to the system resolver.
	if !slices.Contains(capabilities, protocol.DHCPOptionsCapability) {
		return &assigned
	}
	if len(reply.Routes) == 0 && len(b.routes) != 0 {
		reply.Routes = b.routes
		reply.Capabilities = append(reply.Capabilities, "dhcp-routes")
	}
	if len(reply.DNS) == 0 && len(b.dns) != 0 {
		reply.DNS = b.dns
		reply.Capabilities = append(reply.Capabilities, "dhcp-dns")
	}
	return &assigned
}

func addReturnRoute(ctx context.Context, name string, ip netip.Addr, configure bool) (func() error, error) {
	route := netip.PrefixFrom(ip, 32).String()
	run := func(ctx context.Context, args ...string) ([]byte, error) {
		out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return out, nil
	}
	cleanup := func() error { return nil }
	if configure {
		out, err := run(ctx, "-j", "-4", "route", "show", "exact", route)
		if err != nil {
			return nil, err
		}
		var existing []struct{ Dev string }
		if err = json.Unmarshal(out, &existing); err != nil {
			return nil, err
		}
		if len(existing) == 0 {
			if _, err = run(ctx, "-4", "route", "add", route, "dev", name); err != nil {
				return nil, err
			}
			cleanup = func() error {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_, err := run(ctx, "-4", "route", "del", route, "dev", name)
				return err
			}
		}
	}
	out, err := run(ctx, "-j", "-4", "route", "get", ip.String())
	var chosen []struct{ Dev, Gateway string }
	if err == nil {
		err = json.Unmarshal(out, &chosen)
	}
	if err == nil && (len(chosen) != 1 || chosen[0].Dev != name || chosen[0].Gateway != "") {
		err = fmt.Errorf("no direct return path to lease %s via %s", ip, name)
	}
	if err != nil {
		return nil, errors.Join(err, cleanup())
	}
	return cleanup, nil
}
