// Package device provides packet-oriented virtual interfaces. It is independent
// of Caddy and never changes the host network during configuration validation.
package device

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync"
)

type Config struct {
	Name      string   `json:"name,omitempty"`
	MTU       int      `json:"mtu,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	Routes    []string `json:"routes,omitempty"`
	DNS       []string `json:"dns,omitempty"`
	Configure bool     `json:"configure,omitempty"`
}

// PacketConn preserves IP packet boundaries. Closing it must unblock readers.
type PacketConn interface {
	ReadPacket(context.Context) ([]byte, error)
	WritePacket(context.Context, []byte) error
	Close() error
}

func (c Config) Validate() error {
	if c.Name != "" && (len(c.Name) > 15 || strings.ContainsAny(c.Name, "/ :\t\r\n\x00")) {
		return errors.New("invalid TUN interface name")
	}
	if c.MTU != 0 && (c.MTU < 576 || c.MTU > 65535) {
		return errors.New("TUN MTU must be 576..65535")
	}
	for _, raw := range append(append([]string{}, c.Addresses...), c.Routes...) {
		p, err := netip.ParsePrefix(raw)
		if err != nil || p.Addr().Zone() != "" {
			return errors.New("TUN addresses and routes must be IP prefixes")
		}
		if p.Addr().Is6() && c.MTU != 0 && c.MTU < 1280 {
			return errors.New("IPv6 requires an MTU of at least 1280")
		}
	}
	for _, raw := range c.DNS {
		ip, err := netip.ParseAddr(raw)
		if err != nil || ip.Zone() != "" {
			return errors.New("TUN DNS servers must be IP addresses")
		}
	}
	return nil
}

// Pipe supplies bounded packet interfaces for integration tests and embedders.
// The byte slices returned to a peer are owned by that peer.
func Pipe(capacity int) (PacketConn, PacketConn) {
	if capacity < 1 {
		capacity = 1
	}
	a, b := make(chan []byte, capacity), make(chan []byte, capacity)
	x, y := make(chan struct{}), make(chan struct{})
	return &memoryConn{in: a, out: b, done: x, peer: y}, &memoryConn{in: b, out: a, done: y, peer: x}
}

type memoryConn struct {
	in, out    chan []byte
	done, peer chan struct{}
	once       sync.Once
}

func (m *memoryConn) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-m.done:
		return nil, io.ErrClosedPipe
	case <-m.peer:
		return nil, io.EOF
	case p := <-m.in:
		return p, nil
	}
}
func (m *memoryConn) WritePacket(ctx context.Context, p []byte) error {
	if len(p) == 0 || len(p) > 65535 {
		return errors.New("invalid IP packet size")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.done:
		return io.ErrClosedPipe
	case <-m.peer:
		return io.ErrClosedPipe
	case m.out <- append([]byte(nil), p...):
		return nil
	}
}
func (m *memoryConn) Close() error { m.once.Do(func() { close(m.done) }); return nil }

// InterfaceName prefers the actual kernel-assigned name when available.
func InterfaceName(conn PacketConn, configured string) string {
	if named, ok := conn.(interface{ Name() string }); ok {
		if name := named.Name(); name != "" {
			return name
		}
	}
	return configured
}

// Reconfigure replaces only configuration owned by the current TUN. Embedders
// that manage their own interface can implement the same transactional method.
func Reconfigure(ctx context.Context, conn PacketConn, old, next Config) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if !next.Configure {
		return nil
	}
	if adapter, ok := conn.(interface {
		Reconfigure(context.Context, Config, Config) error
	}); ok {
		return adapter.Reconfigure(ctx, old, next)
	}
	return errors.New("TUN backend cannot replace a live configuration")
}
