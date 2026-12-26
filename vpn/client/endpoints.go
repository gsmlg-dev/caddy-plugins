package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// A TUN dial is eligible only after its numeric endpoint is protected. Keep
// the hostnames in cfg for retries and never pass an unresolved name to a
// transport after the TUN has taken over local routes or DNS.
type endpointPin struct {
	address string
	ip      netip.Addr
	err     error
}

func (c *Client) pinnedRemote(name string) (Remote, error) {
	r := c.cfg.Outbounds[name]
	c.mu.Lock()
	pin, pinned := c.pins[name]
	c.mu.Unlock()
	if pinned {
		r.Address = pin.address
	}
	return r, pin.err
}

// Limit DNS parallelism independently of the number of configured nodes.
// Numeric endpoints remain usable even if the DNS budget is exhausted.
func (c *Client) resolveEndpoints(ctx context.Context, names []string, resolver *net.Resolver) []endpointPin {
	pins := make([]endpointPin, len(names))
	jobs := make(chan int, len(names))
	for i, name := range names {
		address := c.cfg.Outbounds[name].Address
		if addr, err := netip.ParseAddrPort(address); err == nil {
			pins[i].ip = addr.Addr().Unmap()
			pins[i].address = netip.AddrPortFrom(pins[i].ip, addr.Port()).String()
		} else {
			jobs <- i
		}
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(len(jobs), 8) {
		wg.Go(func() {
			for i := range jobs {
				name := names[i]
				host, port, _ := net.SplitHostPort(c.cfg.Outbounds[name].Address)
				attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
				ips, err := resolver.LookupNetIP(attempt, "ip", host)
				cancel()
				if err == nil && len(ips) == 0 {
					err = errors.New("no addresses")
				}
				if err != nil {
					pins[i].err = fmt.Errorf("resolve VPN endpoint %s: %w", name, err)
					continue
				}
				pins[i].ip = ips[0].Unmap()
				pins[i].address = net.JoinHostPort(pins[i].ip.String(), port)
			}
		})
	}
	wg.Wait()
	return pins
}

func (c *Client) prepareEndpoints() ([]string, error) {
	// Put primary candidates first so a large list of optional nodes cannot
	// exhaust all resolver workers before the selected node has a chance.
	names := []string{c.cfg.DefaultOutbound}
	if g, ok := c.cfg.Groups[c.cfg.DefaultOutbound]; ok {
		if g.Type == "select" {
			names = []string{g.Selected}
		} else {
			names = slices.Clone(g.Members)
		}
	}
	names = slices.DeleteFunc(names, special)
	all := make(map[string]endpointPin, len(c.cfg.Outbounds))
	for _, name := range names {
		all[name] = endpointPin{}
	}
	for name := range c.cfg.Outbounds {
		if _, ok := all[name]; !ok {
			names = append(names, name)
		}
	}
	// Bound total startup cost. Background retries give each remaining
	// hostname an independent deadline so later nodes cannot starve.
	ctx, cancel := context.WithTimeout(c.ctx, 3*time.Second)
	results := c.resolveEndpoints(ctx, names, net.DefaultResolver)
	cancel()
	var pending []string
	var endpoints []netip.Addr
	for i, name := range names {
		pin := results[i]
		all[name] = pin
		if pin.err != nil {
			pending = append(pending, name)
			continue
		}
		endpoints = append(endpoints, pin.ip)
	}
	c.mu.Lock()
	c.pins = all
	c.mu.Unlock()
	if _, err := c.choose(c.cfg.DefaultOutbound); err != nil {
		return nil, err
	}
	if err := c.ctx.Err(); err != nil {
		return nil, err
	}
	if err := c.prepareRoutes(endpoints); err != nil {
		return nil, err
	}
	return pending, nil
}

// Retry on the physical network, independent of DNS routing rules. Never
// use this client's own DNS listener or a resolver inside a split tunnel.
func (c *Client) endpointResolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if upstream, err := netip.ParseAddrPort(c.cfg.DNSUpstream); err == nil {
			address = upstream.String()
		}
		addr, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil, err
		}
		if own, err := netip.ParseAddrPort(c.cfg.DNSListen); err == nil && own == addr {
			return nil, errors.New("VPN DNS listener cannot resolve VPN endpoints")
		}
		iface := c.cfg.EgressInterface
		if addr.Addr().IsLoopback() {
			iface = ""
		}
		if iface == "" {
			c.routeMu.Lock()
			err = c.checkEndpointRoute(addr.Addr().Unmap())
			c.routeMu.Unlock()
			if err != nil {
				return nil, err
			}
		}
		return (&net.Dialer{Control: socketControl(iface)}).DialContext(ctx, network, address)
	}}
}

func (c *Client) checkEndpointRoute(ip netip.Addr) error {
	peer := []netip.Addr{ip}
	if d := c.cfg.DirectDevice; d != nil {
		if err := checkSplitRoutes(*d, peer); err != nil {
			return err
		}
	}
	return checkSplitRoutes(c.applied, peer)
}

// The forwarder owns this worker, so Close cancels and joins it before
// removing any routes. Only the initial DNS failures are retried.
func (c *Client) retryEndpoints(pending []string) {
	ctx := c.tunForwarder.ctx
	resolver := c.endpointResolver()
	for delay := time.Second; len(pending) != 0; delay = min(2*delay, 30*time.Second) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		results := c.resolveEndpoints(ctx, pending, resolver)
		next := pending[:0]
		for i, name := range pending {
			if ctx.Err() != nil {
				return
			}
			pin := results[i]
			if pin.err == nil {
				c.routeMu.Lock()
				attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
				pin.err = c.protectEndpoint(attempt, pin.ip)
				cancel()
				c.routeMu.Unlock()
			}
			if pin.err != nil {
				next = append(next, name)
				continue
			}
			c.mu.Lock()
			c.pins[name] = pin
			c.mu.Unlock()
		}
		pending = next
	}
}
