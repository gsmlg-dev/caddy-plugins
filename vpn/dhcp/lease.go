package dhcp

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

// Lease exposes the immutable configuration accepted during acquisition.
// Done closes before the owner may continue using an invalidated lease.
// Close stops renewal and sends a best-effort DHCPRELEASE. A successful lease
// remains active until Close or invalidation, independently of Acquire's context.
type Lease struct {
	Address    netip.Addr
	Routes     []string
	DNS        []string
	mu         sync.Mutex
	state      binding
	err        error
	cfg        Config
	cid        []byte
	mac        [6]byte
	relay      *relay
	serverPort int
	done       chan struct{}
	stop       chan struct{}
	stopped    chan struct{}
	once       sync.Once
	closeOnce  sync.Once
	closeErr   error
	clock      leaseClock
	renew      func(context.Context, binding, bool) (binding, error)
}
type testPorts struct{ server, relay int }
type leaseClock interface {
	Now() time.Time
	After(time.Duration) <-chan time.Time
}
type systemClock struct{}

func (systemClock) Now() time.Time                         { return time.Now() }
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Acquire obtains a lease through a real local relay address on UDP port 67.
// The external server must route replies to relay_address:67 and have a scope
// selected by giaddr. No DHCP traffic is sent before this function is called.
func Acquire(ctx context.Context, c Config, serverName, identity string) (*Lease, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	local, err := localAddresses()
	if err != nil {
		return nil, err
	}
	if !local[netip.MustParseAddr(c.RelayAddress)] {
		return nil, errors.New("DHCP relay_address must be configured on a local interface")
	}
	return acquire(ctx, c, serverName, identity, testPorts{server: 67, relay: 67})
}
func acquire(ctx context.Context, c Config, serverName, identity string, ports testPorts) (*Lease, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if serverName == "" || identity == "" {
		return nil, errors.New("DHCP stable server and identity names are required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Slices belong to the lease, including while the caller reloads configuration.
	c.AllowedRoutes = slices.Clone(c.AllowedRoutes)
	c.AllowedDNS = slices.Clone(c.AllowedDNS)
	if ports.server == 0 {
		ports.server = 67
	}
	r, err := openRelay(c.RelayAddress, ports.relay)
	if err != nil {
		return nil, err
	}
	successful := false
	defer func() {
		if !successful {
			r.release()
		}
	}()
	cid, mac := clientIdentity(serverName, identity)
	handshake, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	offer, err := r.exchange(handshake, c, cid, mac, 1, 2, netip.Addr{}, netip.Addr{}, ports.server)
	if err != nil {
		return nil, fmt.Errorf("%w: discover: %w", ErrUnavailable, err)
	}
	ack, err := r.exchange(handshake, c, cid, mac, 3, 5, netip.Addr{}, offer.address, ports.server)
	if err != nil {
		return nil, fmt.Errorf("%w: request: %w", ErrUnavailable, err)
	}
	if ack.address != offer.address {
		// An authenticated server ACK allocated a binding even though the
		// changed selection cannot activate this VPN session.
		_ = r.send(makePacket(7, 0, c, cid, mac, ack.address, netip.Addr{}), &net.UDPAddr{IP: net.ParseIP(c.Server), Port: ports.server})
		return nil, fmt.Errorf("%w: ACK changed offered address", ErrUnavailable)
	}
	if !time.Now().Before(ack.acquired.Add(ack.duration)) {
		return nil, fmt.Errorf("%w: request: %w", ErrUnavailable, ErrExpired)
	}
	l := &Lease{Address: ack.address, Routes: slices.Clone(ack.routes), DNS: slices.Clone(ack.dns), state: ack, cfg: c, cid: cid, mac: mac, relay: r, serverPort: ports.server, done: make(chan struct{}), stop: make(chan struct{}), stopped: make(chan struct{}), clock: systemClock{}}
	l.renew = func(ctx context.Context, state binding, _ bool) (binding, error) {
		return r.exchange(ctx, c, cid, mac, 3, 5, state.address, netip.Addr{}, ports.server)
	}
	successful = true
	go l.run()
	return l, nil
}
func (l *Lease) Done() <-chan struct{} { return l.done }
func (l *Lease) Valid() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err == nil && l.clock.Now().Before(l.state.acquired.Add(l.state.duration))
}

// Err reports the terminal reason, or nil before terminal notification.
func (l *Lease) Err() error { l.mu.Lock(); defer l.mu.Unlock(); return l.err }
func (l *Lease) invalidate(err error) {
	l.once.Do(func() {
		l.mu.Lock()
		if l.err == nil {
			l.err = err
		}
		l.mu.Unlock()
		close(l.done)
	})
}
func (l *Lease) Close() error {
	l.closeOnce.Do(func() {
		l.invalidate(errors.New("DHCP lease closed"))
		close(l.stop)
		<-l.stopped
		l.mu.Lock()
		state := l.state
		l.mu.Unlock()
		if l.relay != nil {
			packet := makePacket(7, 0, l.cfg, l.cid, l.mac, state.address, netip.Addr{})
			l.closeErr = l.relay.send(packet, &net.UDPAddr{IP: net.ParseIP(l.cfg.Server), Port: l.serverPort})
			l.relay.release()
		}
	})
	return l.closeErr
}
func (l *Lease) run() {
	defer close(l.stopped)
	l.mu.Lock()
	state := l.state
	l.mu.Unlock()
	next := state.acquired.Add(state.t1)
	backoff := time.Second
	for {
		select {
		case <-l.stop:
			return
		case <-l.clock.After(max(time.Duration(0), next.Sub(l.clock.Now()))):
		}
		now := l.clock.Now()
		expiry := state.acquired.Add(state.duration)
		if !now.Before(expiry) {
			l.invalidate(ErrExpired)
			return
		}
		rebinding := !now.Before(state.acquired.Add(state.t2))
		deadline := expiry
		if !rebinding {
			deadline = state.acquired.Add(state.t2)
		}
		// Requests are bounded by the next state transition. Stop cancels the
		// exchange without inheriting the original connection's lifetime.
		ctx, cancel := context.WithTimeout(context.Background(), min(8*time.Second, deadline.Sub(now)))
		finished := make(chan struct{})
		go func() {
			select {
			case <-l.stop:
				cancel()
			case <-finished:
			}
		}()
		updated, err := l.renew(ctx, state, rebinding)
		close(finished)
		cancel()
		if err == nil {
			now = l.clock.Now()
			var terminal error
			if !now.Before(expiry) || !now.Before(updated.acquired.Add(updated.duration)) {
				terminal = ErrExpired
			} else if state.address != updated.address || !slices.Equal(state.routes, updated.routes) || !slices.Equal(state.dns, updated.dns) {
				terminal = ErrChanged
			}
			// Preserve the latest ACK for RELEASE, but revoke old packet
			// ownership in the same critical section as the state update.
			l.mu.Lock()
			l.state = updated
			if terminal != nil && l.err == nil {
				l.err = terminal
			}
			l.mu.Unlock()
			if terminal != nil {
				l.invalidate(terminal)
				return
			}
		}
		select {
		case <-l.stop:
			return
		default:
		}
		if errors.Is(err, ErrNAK) {
			l.invalidate(ErrNAK)
			return
		}
		if err == nil {
			state = updated
			next = state.acquired.Add(state.t1)
			backoff = time.Second
			continue
		}
		now = l.clock.Now()
		if !now.Before(expiry) {
			l.invalidate(ErrExpired)
			return
		}
		next = now.Add(backoff)
		backoff = min(backoff*2, 30*time.Second)
		if !rebinding && next.After(state.acquired.Add(state.t2)) {
			next = state.acquired.Add(state.t2)
		}
		if next.After(expiry) {
			next = expiry
		}
	}
}
