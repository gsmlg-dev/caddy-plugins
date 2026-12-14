// Package mux shares one UDP socket between a VPN QUIC endpoint and Caddy H3.
package mux

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

const cidLength = 16

type packet struct {
	data []byte
	addr net.Addr
}
type probe struct {
	hello   helloBuffer
	packets []packet
	bytes   int
	updated time.Time
}
type initialRoute struct {
	tunnel  bool
	updated time.Time
}

// Mux owns the socket. Closing Default closes the socket; closing Tunnel only
// disables that branch. Generated server CIDs route migrated VPN connections.
type Mux struct {
	parent          net.PacketConn
	Default, Tunnel *Conn
	match           func(string, []string) bool
	prefix          [8]byte
	done            chan struct{}
	once            sync.Once
	probes          map[string]*probe
	routes          map[string]initialRoute
}

func New(parent net.PacketConn, match func(string, []string) bool) (*Mux, error) {
	m := &Mux{parent: parent, match: match, done: make(chan struct{}), probes: make(map[string]*probe), routes: make(map[string]initialRoute)}
	if _, err := rand.Read(m.prefix[:]); err != nil {
		return nil, err
	}
	m.Default = newConn(m, true)
	m.Tunnel = newConn(m, false)
	go m.readLoop()
	return m, nil
}

func (m *Mux) GenerateConnectionID() (quic.ConnectionID, error) {
	b := make([]byte, cidLength)
	copy(b, m.prefix[:])
	_, err := rand.Read(b[len(m.prefix):])
	return quic.ConnectionIDFromBytes(b), err
}
func (m *Mux) ConnectionIDLen() int  { return cidLength }
func (m *Mux) Done() <-chan struct{} { return m.done }
func (m *Mux) Close() error {
	var err error
	m.once.Do(func() { close(m.done); err = m.parent.Close() })
	return err
}

func (m *Mux) ownCID(p []byte) bool {
	if len(p) < 1+len(m.prefix) {
		return false
	}
	if p[0]&0x80 == 0 {
		return bytes.Equal(p[1:1+len(m.prefix)], m.prefix[:])
	}
	dcid, ok := initialDCID(p)
	return ok && len(dcid) >= len(m.prefix) && bytes.Equal(dcid[:len(m.prefix)], m.prefix[:])
}

func (m *Mux) deliver(p packet, tunnel bool) {
	c := m.Default
	if tunnel {
		c = m.Tunnel
	}
	select {
	case c.packets <- p:
	case <-m.done:
	case <-c.done:
	default: /* bounded QUIC queues drop under backpressure */
	}
}

func (m *Mux) readLoop() {
	defer m.Close()
	buf := make([]byte, 65535)
	lastSweep := time.Now()
	for {
		n, addr, err := m.parent.ReadFrom(buf)
		if err != nil {
			return
		}
		p := packet{append([]byte(nil), buf[:n]...), addr}
		now := time.Now()
		if now.Sub(lastSweep) > time.Second {
			for k, v := range m.probes {
				if now.Sub(v.updated) > time.Second {
					for _, pending := range v.packets {
						m.deliver(pending, false)
					}
					delete(m.probes, k)
				}
			}
			for k, v := range m.routes {
				if now.Sub(v.updated) > 30*time.Second {
					delete(m.routes, k)
				}
			}
			lastSweep = now
		}
		if m.ownCID(p.data) {
			m.deliver(p, true)
			continue
		}
		if _, ok := initialVersion(p.data); !ok {
			m.deliver(p, false)
			continue
		}
		dcid, _ := initialDCID(p.data)
		key := addr.String() + "/" + string(dcid)
		if route, ok := m.routes[key]; ok {
			route.updated = now
			m.routes[key] = route
			m.deliver(p, route.tunnel)
			continue
		}
		pending, ok := m.probes[key]
		if !ok {
			if len(m.probes) >= 256 {
				m.deliver(p, false)
				continue
			}
			pending = &probe{}
			m.probes[key] = pending
		}
		pending.packets = append(pending.packets, p)
		pending.bytes += len(p.data)
		pending.updated = now
		err = inspectInitial(p.data, &pending.hello)
		var name string
		var alpns []string
		if err == nil {
			name, alpns, err = pending.hello.hello()
		}
		if errors.Is(err, errIncomplete) && pending.bytes <= 128<<10 {
			continue
		}
		tunnel := err == nil && m.match(strings.ToLower(strings.TrimSuffix(name, ".")), alpns)
		if len(m.routes) >= 4096 {
			for k := range m.routes {
				delete(m.routes, k)
				break
			}
		}
		m.routes[key] = initialRoute{tunnel, now}
		for _, packet := range pending.packets {
			m.deliver(packet, tunnel)
		}
		delete(m.probes, key)
	}
}

// Conn is one virtual packet connection. It deliberately does not expose
// Unwrap, which would let quic-go bypass demultiplexing and steal packets.
type Conn struct {
	mux                         *Mux
	owner                       bool
	packets                     chan packet
	done                        chan struct{}
	once                        sync.Once
	mu                          sync.Mutex
	readDeadline, writeDeadline time.Time
	wake                        chan struct{}
}

func newConn(m *Mux, owner bool) *Conn {
	return &Conn{mux: m, owner: owner, packets: make(chan packet, 1024), done: make(chan struct{}), wake: make(chan struct{}, 1)}
}
func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		deadline := c.readDeadline
		c.mu.Unlock()
		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			if time.Until(deadline) <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(time.Until(deadline))
			timeout = timer.C
		}
		select {
		case p := <-c.packets:
			if timer != nil {
				timer.Stop()
			}
			return copy(b, p.data), p.addr, nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-c.mux.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-c.wake:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}
func (c *Conn) WriteTo(b []byte, a net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	case <-c.mux.done:
		return 0, net.ErrClosed
	default:
	}
	c.mu.Lock()
	d := c.writeDeadline
	c.mu.Unlock()
	if !d.IsZero() && !time.Now().Before(d) {
		return 0, os.ErrDeadlineExceeded
	}
	return c.mux.parent.WriteTo(b, a)
}
func (c *Conn) Close() error {
	c.once.Do(func() { close(c.done) })
	if c.owner {
		return c.mux.Close()
	}
	return nil
}
func (c *Conn) LocalAddr() net.Addr { return c.mux.parent.LocalAddr() }
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return nil
}
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return nil
}
func (c *Conn) SetDeadline(t time.Time) error { _ = c.SetWriteDeadline(t); return c.SetReadDeadline(t) }

var _ net.PacketConn = (*Conn)(nil)
var _ quic.ConnectionIDGenerator = (*Mux)(nil)
