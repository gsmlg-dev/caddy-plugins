package dhcp

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type clockWaiter struct {
	at time.Time
	ch chan time.Time
}
type manualClock struct {
	mu        sync.Mutex
	now       time.Time
	waiters   []clockWaiter
	scheduled chan time.Duration
}

func newClock() *manualClock {
	return &manualClock{now: time.Unix(1000, 0), scheduled: make(chan time.Duration, 32)}
}
func (c *manualClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *manualClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- c.now
	} else {
		c.waiters = append(c.waiters, clockWaiter{c.now.Add(d), ch})
	}
	c.scheduled <- d
	return ch
}
func (c *manualClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	var remaining []clockWaiter
	for _, waiter := range c.waiters {
		if !waiter.at.After(c.now) {
			waiter.ch <- c.now
		} else {
			remaining = append(remaining, waiter)
		}
	}
	c.waiters = remaining
}
func (c *manualClock) step(t *testing.T, want time.Duration) {
	t.Helper()
	select {
	case got := <-c.scheduled:
		if got != want {
			t.Fatalf("scheduled %s want %s", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("timer not scheduled")
	}
	c.advance(want)
}
func syntheticLease(clock *manualClock, renew func(context.Context, binding, bool) (binding, error)) *Lease {
	state := binding{address: netip.MustParseAddr("10.0.0.17"), duration: 20 * time.Second, t1: 10 * time.Second, t2: 17 * time.Second, acquired: clock.Now()}
	return &Lease{Address: state.address, state: state, done: make(chan struct{}), stop: make(chan struct{}), stopped: make(chan struct{}), clock: clock, renew: renew}
}
func TestLeaseRenewalRebindAndBackoffWithClock(t *testing.T) {
	clock := newClock()
	calls := make(chan bool, 16)
	count := 0
	lease := syntheticLease(clock, func(_ context.Context, state binding, rebind bool) (binding, error) {
		calls <- rebind
		count++
		if count <= 3 {
			return binding{}, errors.New("temporarily unreachable")
		}
		state.acquired = clock.Now()
		return state, nil
	})
	go lease.run()
	defer lease.Close()
	for _, step := range []time.Duration{10 * time.Second, time.Second, 2 * time.Second, 4 * time.Second} {
		clock.step(t, step)
	}
	for _, want := range []bool{false, false, false, true} {
		select {
		case got := <-calls:
			if got != want {
				t.Fatalf("rebind=%v want %v", got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("renewal not attempted")
		}
	}
	// A successful renewal resets T1 without producing session invalidation.
	select {
	case next := <-clock.scheduled:
		if next != 10*time.Second {
			t.Fatalf("new T1 %s", next)
		}
	case <-time.After(time.Second):
		t.Fatal("T1 not reset")
	}
	if !lease.Valid() {
		t.Fatalf("renewed lease invalid: %v", lease.Err())
	}
	select {
	case <-lease.Done():
		t.Fatal("renewal invalidated session")
	default:
	}
}
func TestLeaseNAKChangedConfigurationAndExpiry(t *testing.T) {
	for _, kind := range []string{"nak", "address", "dns", "routes", "expiry"} {
		t.Run(kind, func(t *testing.T) {
			clock := newClock()
			lease := syntheticLease(clock, func(_ context.Context, state binding, _ bool) (binding, error) {
				switch kind {
				case "nak":
					return binding{}, ErrNAK
				case "address":
					state.address = netip.MustParseAddr("10.0.0.18")
				case "dns":
					state.dns = []string{"10.0.0.53"}
				case "routes":
					state.routes = []string{"192.168.0.0/24"}
				case "expiry":
					return binding{}, errors.New("unreachable")
				}
				state.acquired = clock.Now()
				return state, nil
			})
			go lease.run()
			defer lease.Close()
			clock.step(t, 10*time.Second)
			if kind == "expiry" {
				for _, d := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 3 * time.Second} {
					clock.step(t, d)
				}
			}
			select {
			case <-lease.Done():
			case <-time.After(time.Second):
				t.Fatal("lease did not invalidate")
			}
			want := ErrChanged
			if kind == "nak" {
				want = ErrNAK
			}
			if kind == "expiry" {
				want = ErrExpired
			}
			if !errors.Is(lease.Err(), want) || lease.Valid() {
				t.Fatalf("terminal state %v valid=%v", lease.Err(), lease.Valid())
			}
			if kind == "address" {
				lease.mu.Lock()
				releaseAddress := lease.state.address
				lease.mu.Unlock()
				if releaseAddress != netip.MustParseAddr("10.0.0.18") {
					t.Fatalf("RELEASE retained superseded address %v", releaseAddress)
				}
			}
		})
	}
}
func TestCloseCancelsInFlightRenewal(t *testing.T) {
	clock := newClock()
	started := make(chan struct{})
	lease := syntheticLease(clock, func(ctx context.Context, _ binding, _ bool) (binding, error) {
		close(started)
		<-ctx.Done()
		return binding{}, ctx.Err()
	})
	go lease.run()
	clock.step(t, 10*time.Second)
	<-started
	finished := make(chan struct{})
	go func() { _ = lease.Close(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel renewal")
	}
}

func TestLateRenewalCannotReviveExpiredLease(t *testing.T) {
	clock := newClock()
	lease := syntheticLease(clock, func(_ context.Context, state binding, _ bool) (binding, error) {
		clock.advance(10 * time.Second)
		state.acquired = clock.Now()
		return state, nil
	})
	go lease.run()
	defer lease.Close()
	clock.step(t, 10*time.Second)
	select {
	case <-lease.Done():
	case <-time.After(time.Second):
		t.Fatal("late ACK revived expired lease")
	}
	if lease.Valid() || !errors.Is(lease.Err(), ErrExpired) {
		t.Fatalf("late renewal remains authorized: valid=%v err=%v", lease.Valid(), lease.Err())
	}
}
