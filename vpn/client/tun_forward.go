package client

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

const (
	maxTUNForwarders       = 64
	maxTUNQueuedPackets    = 1024
	maxTUNOutboundPackets  = 64
	tunPacketQueueLifetime = 30 * time.Second
)

type queuedTUNPacket struct {
	packet  []byte
	binding *flowBinding
	expires time.Time
}

// One worker owns each outbound's dialing and sending. All work queues and the
// number of workers are bounded independently of the number of TUN packets.
type tunForwarder struct {
	client  *Client
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	workers map[string]*tunOutboundWorker
	pending int
	stopped bool
	wg      sync.WaitGroup
	dial    func(context.Context, Remote, string, string, int) (PacketSession, error)

	primaryLost chan struct{}
}

type tunOutboundWorker struct {
	forwarder *tunForwarder
	name      string
	wake      chan struct{}
	// These fields are protected by forwarder.mu, including during dial.
	queue      [maxTUNOutboundPackets]queuedTUNPacket
	head, size int
	connect    chan chan tunConnectionResult

	// A pending maintenance request must observe a terminal result from
	// packet-driven setup. Only new traffic may initiate a fresh attempt.
	terminalOpen bool
}

type tunConnectionResult struct {
	session PacketSession
	err     error
}

func newTUNForwarder(c *Client) *tunForwarder {
	ctx, cancel := context.WithCancel(c.ctx)
	return &tunForwarder{
		client: c, ctx: ctx, cancel: cancel,
		workers: make(map[string]*tunOutboundWorker), primaryLost: make(chan struct{}, 1),
	}
}

// worker requires mu and admits at most one forwarding/dialing worker per exit.
func (f *tunForwarder) worker(name string) *tunOutboundWorker {
	w := f.workers[name]
	if w == nil && len(f.workers) < maxTUNForwarders {
		w = &tunOutboundWorker{forwarder: f, name: name, wake: make(chan struct{}, 1), connect: make(chan chan tunConnectionResult, 1)}
		f.workers[name] = w
		f.wg.Add(1)
		go w.run()
	}
	return w
}

// ensure uses the packet worker's setup path, including its deduplication,
// budget, hooks and generation checks. The request queue is bounded as well.
func (f *tunForwarder) ensure(name string) (PacketSession, error) {
	result := make(chan tunConnectionResult, 1)
	f.mu.Lock()
	if f.stopped || f.ctx.Err() != nil {
		f.mu.Unlock()
		return nil, context.Canceled
	}
	w := f.worker(name)
	if w == nil {
		f.mu.Unlock()
		return nil, errors.New("TUN outbound worker limit reached")
	}
	select {
	case w.connect <- result:
		f.mu.Unlock()
	default:
		f.mu.Unlock()
		return nil, errors.New("TUN outbound connection request already pending")
	}
	select {
	case reply := <-result:
		return reply.session, reply.err
	case <-f.ctx.Done():
		return nil, f.ctx.Err()
	}
}

func (f *tunForwarder) enqueue(packet []byte, binding *flowBinding) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopped || f.ctx.Err() != nil {
		return false
	}
	now := time.Now()
	if f.pending >= maxTUNQueuedPackets {
		// A blocked exit must not keep expired slots in the global budget.
		for _, other := range f.workers {
			other.expireLocked(now, binding)
		}
		if f.pending >= maxTUNQueuedPackets {
			return false
		}
	}
	w := f.worker(binding.outbound)
	if w == nil {
		return false
	}
	w.expireLocked(now, binding)
	if w.size == len(w.queue) {
		return false
	}
	w.queue[(w.head+w.size)%len(w.queue)] = queuedTUNPacket{
		packet: append([]byte(nil), packet...), binding: binding, expires: now.Add(tunPacketQueueLifetime),
	}
	w.size++
	f.pending++
	binding.queued++
	w.signalLocked()
	return true
}

// The notification is only a hint. The worker always checks the ring under
// the lock so expiry and draining cannot race with a channel receive.
func (w *tunOutboundWorker) signalLocked() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *tunOutboundWorker) popLocked() queuedTUNPacket {
	p := w.queue[w.head]
	w.queue[w.head] = queuedTUNPacket{}
	w.head = (w.head + 1) % len(w.queue)
	w.size--
	w.forwarder.pending--
	p.binding.queued--
	return p
}

func (w *tunOutboundWorker) expireLocked(now time.Time, incoming *flowBinding) {
	// All packets have the same lifetime and are appended in timestamp order.
	for w.size > 0 && !now.Before(w.queue[w.head].expires) {
		packet := w.popLocked()
		w.forwarder.client.dropped.Add(1)
		if packet.binding != incoming {
			w.removeUnusedLocked(packet.binding)
		}
	}
}

func (f *tunForwarder) launch(run func()) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.stopped || f.ctx.Err() != nil {
		return false
	}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		run()
	}()
	return true
}

func (w *tunOutboundWorker) discard(packet queuedTUNPacket, removeBinding bool) {
	c := w.forwarder.client
	c.dropped.Add(1)
	if removeBinding {
		// A newer retransmission can still be within its own queue lifetime.
		w.forwarder.mu.Lock()
		defer w.forwarder.mu.Unlock()
		w.removeUnusedLocked(packet.binding)
	}
}

func (w *tunOutboundWorker) removeUnusedLocked(b *flowBinding) {
	if b.queued != 0 {
		return
	}
	c := w.forwarder.client
	c.tunMu.Lock()
	if c.flows[b.key] == b && b.session == nil {
		c.removeFlow(b)
	}
	c.tunMu.Unlock()
}

func (w *tunOutboundWorker) drain() {
	w.forwarder.mu.Lock()
	defer w.forwarder.mu.Unlock()
	for w.size > 0 {
		packet := w.popLocked()
		w.forwarder.client.dropped.Add(1)
		w.removeUnusedLocked(packet.binding)
	}
}

func (w *tunOutboundWorker) run() {
	f := w.forwarder
	defer f.wg.Done()
	defer w.drain()
	idle := time.NewTimer(time.Minute)
	defer idle.Stop()
	for {
		select {
		case <-f.ctx.Done():
			return
		case <-idle.C:
			// Retiring an idle worker allows configurations with many endpoints
			// to reuse the bounded worker budget without closing active sessions.
			f.mu.Lock()
			if w.size == 0 && len(w.connect) == 0 {
				delete(f.workers, w.name)
				f.mu.Unlock()
				return
			}
			f.mu.Unlock()
			idle.Reset(time.Minute)
		case response := <-w.connect:
			c := f.client
			c.tunMu.Lock()
			s := c.sessions[w.name]
			c.tunMu.Unlock()
			var err error
			if f.ctx.Err() != nil {
				err = f.ctx.Err()
			} else if s == nil && w.terminalOpen {
				err = ErrTerminalOpen
			} else if s == nil {
				s, err = w.dial()
			}
			if err != nil {
				// Packets queued during this proactive attempt share its
				// outcome. An ambiguous Open cannot replay them in a new Open.
				w.drain()
			}
			response <- tunConnectionResult{session: s, err: err}
			idle.Reset(time.Minute)
		case <-w.wake:
			f.mu.Lock()
			if w.size == 0 {
				f.mu.Unlock()
				continue
			}
			packet := w.popLocked()
			if w.size != 0 {
				w.signalLocked()
			}
			f.mu.Unlock()
			if f.ctx.Err() != nil || !time.Now().Before(packet.expires) {
				w.discard(packet, true)
				continue
			}
			// A packet queued for a retired generation cannot initiate a
			// replacement Open or displace pending traffic for a new flow.
			c := f.client
			c.tunMu.Lock()
			s := c.sessions[w.name]
			stale := packet.binding.session != nil && packet.binding.session != s
			if stale {
				c.removeFlow(packet.binding)
			}
			c.tunMu.Unlock()
			if stale {
				w.discard(packet, false)
				continue
			}
			var err error
			if s == nil {
				s, err = w.dial()
			}
			if err != nil {
				w.discard(packet, true)
				// A failed Open is never replayed. Discard the packets that were
				// waiting for that attempt and allow later traffic to reconnect.
				w.drain()
			} else {
				w.forward(packet, s)
			}
			idle.Reset(time.Minute)
		}
	}
}

// Only this worker dials its outbound. No lock spans setup, and a late
// result cannot publish after cancellation or shutdown.
func (w *tunOutboundWorker) dial() (PacketSession, error) {
	f, c := w.forwarder, w.forwarder.client
	if w.name == "direct" {
		return nil, errors.New("no active direct_device")
	}
	remote := c.cfg.Outbounds[w.name]
	dialCtx, cancel := context.WithCancel(f.ctx)
	// Stop the setup timer under the same lock used by its callback. A
	// successful association keeps a cancellable lifetime without a deadline.
	var timerMu sync.Mutex
	finished := false
	timer := time.AfterFunc(tunDialBudget(remote), func() {
		timerMu.Lock()
		if !finished {
			cancel()
		}
		timerMu.Unlock()
	})
	var s PacketSession
	var err error
	if f.dial != nil {
		s, err = f.dial(dialCtx, remote, "ip", "", c.cfg.TUN.MTU)
	} else {
		var session *tunSession
		session, err = c.dialTunnel(dialCtx, w.name)
		if session != nil {
			s = session
		}
	}
	timerMu.Lock()
	finished = true
	if dialCtx.Err() != nil && err == nil {
		err = dialCtx.Err()
	}
	timerMu.Unlock()
	timer.Stop()
	w.terminalOpen = errors.Is(err, ErrTerminalOpen)
	if err != nil {
		cancel()
		if s != nil {
			endTunnel(s, "local_close")
			_ = s.Close()
		}
		// Only a failure known to precede Open permits another member.
		// A lost Reply must not promote DIRECT for a retransmission.
		var unavailable *BeforeOpenError
		if f.ctx.Err() == nil && errors.As(err, &unavailable) {
			c.recordHealth(w.name, err, 0)
		}
		return nil, err
	}
	if session := tunnelSession(s); session != nil {
		if err = c.readyTunnel(w.name, session); err != nil {
			cancel()
			endTunnel(s, "local_close")
			_ = s.Close()
			return nil, err
		}
	}
	s = &tunOwnedSession{PacketSession: s, cancel: cancel}
	c.tunMu.Lock()
	if f.ctx.Err() != nil {
		c.tunMu.Unlock()
		endTunnel(s, "local_close")
		_ = s.Close()
		return nil, f.ctx.Err()
	}
	c.sessions[w.name] = s
	c.tunMu.Unlock()
	if f.ctx.Err() == nil {
		c.recordTunnelDial(w.name, nil)
	}
	f.launch(func() { c.readTunnel(w.name, s) })
	return s, nil
}

func tunDialBudget(remote Remote) time.Duration {
	// IP configuration has its own timeout after handshake and Open.
	return remote.setupTimeout() + time.Duration(remote.DialTimeoutMS)*time.Millisecond
}

type tunOwnedSession struct {
	PacketSession
	cancel context.CancelFunc
	once   sync.Once
}

func (s *tunOwnedSession) Close() error {
	var err error
	s.once.Do(func() {
		s.cancel()
		err = s.PacketSession.Close()
	})
	return err
}

func (w *tunOutboundWorker) forward(packet queuedTUNPacket, s PacketSession) {
	c, f, binding := w.forwarder.client, w.forwarder, packet.binding
	if !time.Now().Before(packet.expires) || f.ctx.Err() != nil {
		w.discard(packet, true)
		return
	}
	source := binding.key.src
	var err error
	if w.name != "direct" {
		source, err = assignedSource(s.Info().Addresses, source)
		// A queued packet can predate a renewed primary lease. Preserve the
		// explicit DHCP source check before creating a new reverse mapping.
		if err != nil || (w.name == c.primary && source.Is4() && source != binding.key.src && slices.Contains(s.Info().Capabilities, "dhcpv4")) {
			w.discard(packet, true)
			return
		}
	}
	c.tunMu.Lock()
	if c.flows[binding.key] != binding || c.sessions[w.name] != s || f.ctx.Err() != nil {
		c.tunMu.Unlock()
		w.discard(packet, true)
		return
	}
	if binding.session == nil {
		reverse := reverseKey{outbound: w.name, flowKey: flowKey{src: binding.key.dst, dst: source, srcPort: binding.key.dstPort, dstPort: binding.key.srcPort, protocol: binding.key.protocol}}
		if old := c.reverse[reverse]; old != nil && old != binding {
			c.removeFlow(binding)
			c.tunMu.Unlock()
			w.discard(packet, false)
			return
		}
		binding.session, binding.source, binding.reverse = s, source, reverse
		c.reverse[reverse] = binding
	}
	binding.last = time.Now()
	c.tunMu.Unlock()
	data := packet.packet
	if binding.key.src != source {
		data, err = protocol.UpdateIPAddresses(data, source, netip.Addr{})
		if err != nil {
			w.discard(packet, false)
			return
		}
	}
	c.observeDNSQuery(packet.packet)
	// H2 Capsule writes may be backpressured. Bound that wait independently
	// for this outbound and close its association if it cannot make progress.
	var timerMu sync.Mutex
	finished := false
	timer := time.AfterFunc(time.Until(packet.expires), func() {
		timerMu.Lock()
		closeSession := !finished
		timerMu.Unlock()
		if closeSession {
			_ = s.Close()
		}
	})
	err = s.WritePacket(f.ctx, data)
	timerMu.Lock()
	finished = true
	timerMu.Unlock()
	timer.Stop()
	if err != nil {
		c.dropped.Add(1)
		c.forgetDNSQuery(packet.packet)
	}
}

// removeFlow requires tunMu and checks ownership of the reverse entry so an
// old generation can never delete a newer flow's return mapping.
func (c *Client) removeFlow(binding *flowBinding) {
	if c.flows[binding.key] == binding {
		delete(c.flows, binding.key)
	}
	if c.reverse[binding.reverse] == binding {
		delete(c.reverse, binding.reverse)
	}
}

func (c *Client) stopTUN() {
	c.tunMu.Lock()
	f := c.tunForwarder
	c.tunMu.Unlock()
	if f != nil {
		f.mu.Lock()
		f.stopped = true
		clear(f.workers)
		f.cancel()
		f.mu.Unlock()
	}
	if c.device != nil {
		_ = c.device.Close()
	}
	c.tunMu.Lock()
	directSession := c.sessions["direct"]
	sessions := make([]PacketSession, 0, len(c.sessions))
	for name, s := range c.sessions {
		sessions = append(sessions, s)
		delete(c.sessions, name)
	}
	clear(c.flows)
	clear(c.reverse)
	c.tunMu.Unlock()
	if c.direct != nil && directSession == nil {
		_ = c.direct.Close()
	}
	for _, s := range sessions {
		endTunnel(s, "local_close")
		_ = s.Close()
	}
	if f != nil {
		f.wg.Wait()
	}
}
