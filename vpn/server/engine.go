package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type BackendFactory func(context.Context, string, device.Config) (device.PacketConn, error)

type Engine struct {
	// Set BackendFactory before serving. The default opens a platform TUN.
	BackendFactory BackendFactory
	Resolver       *net.Resolver
	Dialer         net.Dialer
	config         atomic.Pointer[configuration]
	tls            atomic.Pointer[tls.Config]
	enabled        atomic.Bool
	mu             sync.Mutex
	connections    map[*quic.Conn]*nativeAuthentication
	nativePending  int
	listeners      map[*quic.Listener]*quic.Transport
	flows          map[string]int
	ipActive       map[string]bool
	ipSessions     map[string]*association
	ipLocks        map[string]*sync.Mutex
	closeOnce      sync.Once
	done           chan struct{}
	requests       sync.WaitGroup
	httpRequests   map[uint64]context.CancelFunc
	nextRequest    uint64
}

func New(c Config, tlsConfig *tls.Config) (*Engine, error) {
	cc, err := compile(c)
	if err != nil {
		return nil, err
	}
	if tlsConfig == nil {
		return nil, errors.New("TLS configuration is required")
	}
	e := &Engine{Resolver: net.DefaultResolver, Dialer: net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}, connections: make(map[*quic.Conn]*nativeAuthentication), listeners: make(map[*quic.Listener]*quic.Transport), flows: make(map[string]int), ipActive: make(map[string]bool), done: make(chan struct{})}
	e.BackendFactory = func(ctx context.Context, _ string, c device.Config) (device.PacketConn, error) {
		return device.Open(ctx, c)
	}
	e.httpRequests = make(map[uint64]context.CancelFunc)
	e.ipSessions = make(map[string]*association)
	e.ipLocks = make(map[string]*sync.Mutex)
	e.config.Store(cc)
	e.tls.Store(tlsConfig.Clone())
	e.enabled.Store(true)
	return e, nil
}

func (e *Engine) SetEnabled(enabled bool) { e.enabled.Store(enabled) }
func (e *Engine) Configure(c Config, tc *tls.Config) error {
	cc, err := compile(c)
	if err != nil {
		return err
	}
	if tc == nil {
		return errors.New("TLS configuration required")
	}
	previous := e.config.Load()
	e.config.Store(cc)
	e.tls.Store(tc.Clone())
	if previous != nil && !reflect.DeepEqual(previous.config.Identities, c.Identities) {
		e.Revoke()
	}
	return nil
}
func (e *Engine) Matches(serverName string, alpns []string) bool {
	if !e.enabled.Load() {
		return false
	}
	if !e.config.Load().names[serverName] {
		return false
	}
	for _, a := range alpns {
		if a == protocol.ALPN || a == http3.NextProtoH3 {
			return true
		}
	}
	return false
}

func (e *Engine) serverTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{protocol.ALPN, http3.NextProtoH3}, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !e.config.Load().names[strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))] {
			return nil, errors.New("unconfigured VPN server name")
		}
		cfg := e.tls.Load().Clone()
		if cfg.GetConfigForClient != nil {
			selected, err := cfg.GetConfigForClient(hello)
			if err != nil {
				return nil, err
			}
			if selected != nil {
				cfg = selected.Clone()
			}
		}
		cfg.NextProtos = []string{protocol.ALPN, http3.NextProtoH3}
		cfg.MinVersion = tls.VersionTLS13
		return cfg, nil
	}}
}

// ServeQUIC owns a virtual or dedicated PacketConn until Close. The generator
// must be the shared socket's Mux when it is used behind the SNI demultiplexer.
func (e *Engine) ServeQUIC(pc net.PacketConn, generator quic.ConnectionIDGenerator) error {
	c := e.config.Load().config
	transport := &quic.Transport{Conn: pc, ConnectionIDGenerator: generator, VerifySourceAddress: func(net.Addr) bool { return true }}
	listener, err := transport.Listen(e.serverTLS(), &quic.Config{EnableDatagrams: true, Allow0RTT: false, InitialPacketSize: 1400, MaxIdleTimeout: c.IdleTimeout, HandshakeIdleTimeout: 10 * time.Second, MaxIncomingStreams: 256, KeepAlivePeriod: 20 * time.Second})
	if err != nil {
		_ = transport.Close()
		return err
	}
	e.mu.Lock()
	select {
	case <-e.done:
		e.mu.Unlock()
		_ = listener.Close()
		_ = transport.Close()
		return net.ErrClosed
	default:
	}
	e.listeners[listener] = transport
	e.mu.Unlock()
	defer func() {
		_ = listener.Close()
		_ = transport.Close()
		e.mu.Lock()
		delete(e.listeners, listener)
		e.mu.Unlock()
	}()
	h3 := &http3.Server{Handler: e, EnableDatagrams: true, IdleTimeout: c.IdleTimeout, MaxHeaderBytes: 32 << 10, ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
		return context.WithValue(ctx, datagramServerKey{}, true)
	}}
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return err
		}
		acceptedAt := time.Now()
		native := conn.ConnectionState().TLS.NegotiatedProtocol == protocol.ALPN
		e.mu.Lock()
		select {
		case <-e.done:
			e.mu.Unlock()
			_ = conn.CloseWithError(1, "gateway shutting down")
			return net.ErrClosed
		default:
		}
		maxConnections := e.config.Load().config.MaxConnections
		if !e.enabled.Load() || len(e.connections) >= maxConnections || native && e.nativePending >= max(1, min(maxConnections/2, maxPendingNativeConnections)) {
			e.mu.Unlock()
			_ = conn.CloseWithError(1, "gateway unavailable")
			continue
		}
		var authentication *nativeAuthentication
		if native {
			e.nativePending++
			authentication = newNativeAuthentication(acceptedAt.Add(nativeAuthenticationTimeout), func() {
				_ = conn.CloseWithError(1, "authentication timeout")
			}, func() {
				e.mu.Lock()
				e.nativePending--
				e.mu.Unlock()
			})
		}
		e.connections[conn] = authentication
		e.requests.Add(1)
		e.mu.Unlock()
		go func() {
			defer e.requests.Done()
			defer func() {
				_ = conn.CloseWithError(0, "")
				if authentication != nil {
					authentication.close()
				}
				e.mu.Lock()
				delete(e.connections, conn)
				e.mu.Unlock()
			}()
			switch conn.ConnectionState().TLS.NegotiatedProtocol {
			case protocol.ALPN:
				e.serveNative(conn, authentication)
			case http3.NextProtoH3:
				_ = h3.ServeQUICConn(conn)
			default:
				_ = conn.CloseWithError(1, "unsupported protocol")
			}
		}()
	}
}

func (e *Engine) Close() error {
	e.closeOnce.Do(func() {
		e.enabled.Store(false)
		close(e.done)
		e.mu.Lock()
		connections := make([]*quic.Conn, 0, len(e.connections))
		for c := range e.connections {
			connections = append(connections, c)
		}
		cancels := make([]context.CancelFunc, 0, len(e.httpRequests))
		for _, cancel := range e.httpRequests {
			cancels = append(cancels, cancel)
		}
		listeners := make(map[*quic.Listener]*quic.Transport, len(e.listeners))
		for l, t := range e.listeners {
			listeners[l] = t
		}
		e.mu.Unlock()
		for _, c := range connections {
			_ = c.CloseWithError(0, "gateway shutting down")
		}
		for _, cancel := range cancels {
			cancel()
		}
		for l, t := range listeners {
			_ = l.Close()
			_ = t.Close()
		}
		e.requests.Wait()
	})
	return nil
}

// Revoke closes authenticated sessions after identity or policy changes while
// retaining the listening sockets for clients that authenticate again.
func (e *Engine) Revoke() {
	e.mu.Lock()
	connections := make([]*quic.Conn, 0, len(e.connections))
	for c := range e.connections {
		connections = append(connections, c)
	}
	cancels := make([]context.CancelFunc, 0, len(e.httpRequests))
	for _, cancel := range e.httpRequests {
		cancels = append(cancels, cancel)
	}
	e.mu.Unlock()
	for _, c := range connections {
		_ = c.CloseWithError(3, "VPN policy changed")
	}
	for _, cancel := range cancels {
		cancel()
	}
}
func (e *Engine) requestContext(parent context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	e.mu.Lock()
	select {
	case <-e.done:
		e.mu.Unlock()
		cancel()
		return ctx, cancel
	default:
	}
	e.nextRequest++
	id := e.nextRequest
	e.httpRequests[id] = cancel
	e.requests.Add(1)
	e.mu.Unlock()
	return ctx, func() {
		cancel()
		e.mu.Lock()
		delete(e.httpRequests, id)
		e.mu.Unlock()
		e.requests.Done()
	}
}

type association struct {
	ctx      context.Context
	cancel   context.CancelFunc
	backend  device.PacketConn
	reply    protocol.Reply
	identity *identity
	mode     string
	release  func()
	once     sync.Once
	closed   atomic.Bool
}

func (a *association) Close() error {
	var err error
	a.once.Do(func() {
		a.closed.Store(true)
		a.cancel()
		err = a.backend.Close()
		a.release()
	})
	return err
}
func (a *association) Write(ctx context.Context, p []byte) error {
	if a.closed.Load() {
		return io.ErrClosedPipe
	}
	if a.mode == "ip" {
		if err := a.identity.checkPacket(p, a.reply.MTU); err != nil {
			return err
		}
	}
	return a.backend.WritePacket(ctx, p)
}

func (a *association) Read(ctx context.Context) ([]byte, error) {
	for {
		p, err := a.backend.ReadPacket(ctx)
		if err != nil {
			return nil, err
		}
		if a.mode == "ip" {
			if len(p) > a.reply.MTU {
				continue
			}
			parsed, err := protocol.ParseIPPacket(p)
			if err != nil {
				continue
			}
			owned := false
			for _, ip := range a.identity.sources {
				if ip == parsed.DstIP {
					owned = true
					break
				}
			}
			if !owned {
				continue
			}
		}
		return p, nil
	}
}

func (e *Engine) acquire(i *identity, mode string) (func(), error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.flows[i.name] >= i.config.MaxFlows {
		return nil, errors.New("flow limit")
	}
	if mode == "ip" && e.ipActive[i.name] {
		return nil, errors.New("IP address already in use")
	}
	e.flows[i.name]++
	if mode == "ip" {
		e.ipActive[i.name] = true
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			e.mu.Lock()
			e.flows[i.name]--
			if mode == "ip" {
				delete(e.ipActive, i.name)
			}
			e.mu.Unlock()
		})
	}, nil
}

func (e *Engine) authorize(open protocol.Open) (*identity, error) {
	if !e.enabled.Load() {
		return nil, errors.New("gateway unavailable")
	}
	if err := open.Validate(); err != nil {
		return nil, err
	}
	i, err := e.config.Load().authenticate(open.Token)
	if err != nil {
		return nil, err
	}
	if !i.modes[open.Mode] {
		return nil, errors.New("mode denied")
	}
	return i, nil
}

func (e *Engine) openAssociation(ctx context.Context, i *identity, open protocol.Open, maxMTU int) (*association, error) {
	// A credential identifies one IP device. A freshly authenticated connection
	// can replace its stale transport without waiting for QUIC's idle timeout.
	if open.Mode == "ip" {
		e.mu.Lock()
		lock := e.ipLocks[i.name]
		if lock == nil {
			lock = new(sync.Mutex)
			e.ipLocks[i.name] = lock
		}
		e.mu.Unlock()
		lock.Lock()
		defer lock.Unlock()
		e.mu.Lock()
		previous := e.ipSessions[i.name]
		e.mu.Unlock()
		if previous != nil {
			_ = previous.Close()
		}
	}
	release, err := e.acquire(i, open.Mode)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	ok := false
	defer func() {
		if !ok {
			cancel()
			release()
		}
	}()
	var backend device.PacketConn
	reply := protocol.Reply{Version: protocol.Version, Status: "ok", SessionID: newSessionID(), MTU: e.config.Load().config.MTU, Capabilities: []string{"ipv4", "ipv6", "udp", "tcp", "capsule"}}
	if open.MTU > 0 && open.MTU < reply.MTU {
		reply.MTU = open.MTU
	}
	if maxMTU > 0 && reply.MTU > maxMTU {
		reply.MTU = maxMTU
	}
	if open.Mode == "ip" {
		for _, addr := range i.sources {
			if addr.Is6() && reply.MTU < 1280 {
				return nil, errors.New("IPv6 requires MTU 1280")
			}
		}
		reply.Addresses = append([]string(nil), i.config.Addresses...)
		reply.Routes = append([]string(nil), i.config.Routes...)
		reply.DNS = append([]string(nil), i.config.DNS...)
		cfg := i.config.Device
		cfg.MTU = reply.MTU
		backend, err = e.BackendFactory(ctx, i.name, cfg)
	} else if open.Mode == "udp" {
		var target string
		target, err = i.resolve(ctx, e.Resolver, open.Target)
		if err == nil {
			var conn net.Conn
			conn, err = e.Dialer.DialContext(ctx, "udp", target)
			if err == nil {
				backend = &udpPackets{conn: conn}
			}
		}
	} else {
		return nil, errors.New("not a packet association")
	}
	if err != nil {
		return nil, fmt.Errorf("opening backend: %w", err)
	}
	if backend == nil {
		return nil, errors.New("backend returned no packet interface")
	}
	ok = true
	a := &association{ctx: ctx, cancel: cancel, backend: backend, identity: i, mode: open.Mode, reply: reply, release: release}
	if open.Mode == "ip" {
		a.release = func() {
			e.mu.Lock()
			if e.ipSessions[i.name] == a {
				delete(e.ipSessions, i.name)
			}
			e.mu.Unlock()
			release()
		}
		e.mu.Lock()
		e.ipSessions[i.name] = a
		e.mu.Unlock()
	}
	return a, nil
}

func (e *Engine) dialTCP(ctx context.Context, i *identity, target string) (net.Conn, func(), error) {
	release, err := e.acquire(i, "tcp")
	if err != nil {
		return nil, nil, err
	}
	addr, err := i.resolve(ctx, e.Resolver, target)
	if err != nil {
		release()
		return nil, nil, err
	}
	conn, err := e.Dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		release()
		return nil, nil, err
	}
	return conn, release, nil
}

type udpPackets struct{ conn net.Conn }

func (u *udpPackets) ReadPacket(ctx context.Context) ([]byte, error) {
	buf := make([]byte, 65535)
	stop := context.AfterFunc(ctx, func() { _ = u.conn.Close() })
	defer stop()
	n, err := u.conn.Read(buf)
	return buf[:n], err
}
func (u *udpPackets) WritePacket(ctx context.Context, p []byte) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	_, err := u.conn.Write(p)
	return err
}
func (u *udpPackets) Close() error { return u.conn.Close() }

func newSessionID() string { b := make([]byte, 16); _, _ = rand.Read(b); return hex.EncodeToString(b) }
func failure(code string) protocol.Reply {
	return protocol.Reply{Version: protocol.Version, Status: "error", Code: code, Message: code}
}

func relayTCP(ctx context.Context, stream io.ReadWriteCloser, target net.Conn) error {
	abort := sync.OnceFunc(func() {
		_ = target.Close()
		// Closing a native QUIC or hijacked H3 stream only ends its send
		// direction. Interrupt the other copy even if the peer stays idle.
		if q, ok := stream.(interface{ CancelRead(quic.StreamErrorCode) }); ok {
			q.CancelRead(0)
		}
		_ = stream.Close()
	})
	stop := context.AfterFunc(ctx, abort)
	defer stop()
	defer target.Close()
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(target, stream)
		if err == nil {
			if cw, ok := target.(interface{ CloseWrite() error }); ok {
				err = cw.CloseWrite()
			}
		}
		if err != nil {
			_ = target.Close()
		}
		done <- err
	}()
	_, err := io.Copy(stream, target)
	if err == nil {
		if cw, ok := stream.(interface{ CloseWrite() error }); ok {
			err = cw.CloseWrite()
		} else {
			// QUIC Stream.Close sends FIN only in the write direction.
			err = stream.Close()
		}
	}
	if err != nil {
		abort()
	}
	return errors.Join(err, <-done)
}

var _ http.Handler = (*Engine)(nil)
