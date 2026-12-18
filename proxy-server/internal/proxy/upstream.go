package proxy

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

const (
	maxRaceAddrs        = 8
	h2ReadIdleTimeout   = 30 * time.Second
	h2PingTimeout       = 10 * time.Second
	tlsHandshakeTimeout = 15 * time.Second
)

// upstreamStatusError represents a non-2xx HTTP status returned by the upstream proxy
// for a single request/target. The underlying H2/H3 transport connection itself remains healthy.
type upstreamStatusError struct {
	status string
}

func (e *upstreamStatusError) Error() string {
	return fmt.Sprintf("upstream returned status %s", e.status)
}

func isUpstreamStatusError(err error) bool {
	var target *upstreamStatusError
	return errors.As(err, &target)
}

// Protocol selects the HTTP transport protocol used to talk to the upstream proxy.
type Protocol string

const (
	ProtocolAuto        Protocol = "auto"
	ProtocolHTTP1       Protocol = "h1"
	ProtocolHTTP2       Protocol = "h2"
	ProtocolHTTP3       Protocol = "h3"
	ProtocolPreferHTTP3 Protocol = "h3 h2"
)

// NormalizeProtocol validates and normalizes an upstream protocol name.
func NormalizeProtocol(raw string) (Protocol, error) {
	switch strings.ToLower(strings.Join(strings.Fields(raw), " ")) {
	case "", "auto":
		return ProtocolAuto, nil
	case "h1", "http1", "http/1.1", "http1.1":
		return ProtocolHTTP1, nil
	case "h2", "http2", "http/2":
		return ProtocolHTTP2, nil
	case "h3 h2":
		return ProtocolPreferHTTP3, nil
	case "h3", "http3", "http/3", "quic":
		return ProtocolHTTP3, nil
	default:
		return "", fmt.Errorf("unsupported upstream protocol %q (expected auto, h1, h2, h3, or h3 h2)", raw)
	}
}

// Config holds the parsed upstream proxy configuration.
type Config struct {
	UpstreamURL       *url.URL
	TransportURL      *url.URL
	UpstreamAddr      string
	ProxyAuth         string
	InsecureTLS       bool
	Protocol          Protocol
	TunnelHTTP        bool
	DestinationPolicy *DestinationPolicy
}

// ParseUpstream parses and validates an upstream proxy URL (https://, http://, h2://, or h3://).
func ParseUpstream(rawURL string, insecureTLS bool) (*Config, error) {
	return ParseUpstreamWithProtocol(rawURL, "", insecureTLS)
}

// ParseUpstreamWithProtocol parses an upstream proxy URL with an optional protocol override.
func ParseUpstreamWithProtocol(rawURL, rawProtocol string, insecureTLS bool) (*Config, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("upstream proxy URL is empty")
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse upstream proxy URL: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "h2", "h3":
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q (expected https, http, h2, or h3)", u.Scheme)
	}
	u.Scheme = scheme

	host := u.Hostname()
	if host == "" {
		return nil, errors.New("upstream proxy URL missing hostname")
	}

	proto, err := NormalizeProtocol(rawProtocol)
	if err != nil {
		return nil, err
	}

	if proto == ProtocolPreferHTTP3 && scheme != "https" {
		return nil, errors.New("protocol h3 h2 requires an https:// upstream")
	}
	switch scheme {
	case "http":
		if proto == ProtocolHTTP2 || proto == ProtocolHTTP3 {
			return nil, fmt.Errorf("upstream protocol %s requires an https://, h2://, or h3:// URL", proto)
		}
		proto = ProtocolHTTP1
	case "h2":
		if proto != ProtocolAuto && proto != ProtocolHTTP2 {
			return nil, fmt.Errorf("h2:// upstream URL conflicts with protocol %s", proto)
		}
		proto = ProtocolHTTP2
	case "h3":
		if proto != ProtocolAuto && proto != ProtocolHTTP3 {
			return nil, fmt.Errorf("h3:// upstream URL conflicts with protocol %s", proto)
		}
		proto = ProtocolHTTP3
	}

	port := u.Port()
	if port == "" {
		if scheme == "http" {
			port = "80"
		} else {
			port = "443"
		}
	}

	var proxyAuth string
	if u.User != nil {
		username := u.User.Username()
		password, _ := u.User.Password()
		creds := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		proxyAuth = "Basic " + creds
	}

	transportURL := *u
	if scheme == "h2" || scheme == "h3" {
		transportURL.Scheme = "https"
	}

	return &Config{
		UpstreamURL:  u,
		TransportURL: &transportURL,
		UpstreamAddr: net.JoinHostPort(host, port),
		ProxyAuth:    proxyAuth,
		InsecureTLS:  insecureTLS,
		Protocol:     proto,
	}, nil
}

// RedactedUpstream returns the upstream URL with any password masked for logging.
func (c *Config) RedactedUpstream() string {
	if c == nil || c.UpstreamURL == nil {
		return ""
	}
	return c.UpstreamURL.Redacted()
}

// dialUpstreamTCP dials addr, racing all resolved IPs in parallel when a hostname
// resolves to multiple addresses so dead/blackholed upstream nodes are bypassed immediately.
func dialUpstreamTCP(ctx context.Context, dialer *net.Dialer, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) != nil {
		return dialer.DialContext(ctx, "tcp", addr)
	}

	resolver := dialer.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	ips, err := resolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) <= 1 {
		return dialer.DialContext(ctx, "tcp", addr)
	}

	seen := make(map[string]struct{}, len(ips))
	addrs := make([]string, 0, min(len(ips), maxRaceAddrs))
	for _, ip := range ips {
		ipStr := ip.String()
		if _, ok := seen[ipStr]; ok {
			continue
		}
		seen[ipStr] = struct{}{}
		addrs = append(addrs, net.JoinHostPort(ipStr, port))
		if len(addrs) >= maxRaceAddrs {
			break
		}
	}
	if len(addrs) <= 1 {
		return dialer.DialContext(ctx, "tcp", addr)
	}

	return dialRace(ctx, addrs, func(c context.Context, target string) (net.Conn, error) {
		return dialer.DialContext(c, "tcp", target)
	})
}

type dialRaceResult struct {
	conn net.Conn
	err  error
}

// dialRace dials all addrs in parallel, returning the first successful connection,
// canceling all remaining attempts, and closing any losing connections cleanly.
func dialRace(
	ctx context.Context,
	addrs []string,
	dialFn func(context.Context, string) (net.Conn, error),
) (net.Conn, error) {
	if len(addrs) == 0 {
		return nil, errors.New("no addresses to dial")
	}
	if len(addrs) == 1 {
		return dialFn(ctx, addrs[0])
	}

	raceCtx, cancel := context.WithCancel(ctx)
	resCh := make(chan dialRaceResult, len(addrs))

	var (
		mu             sync.Mutex
		closed         bool
		winner         net.Conn
		returnedWinner bool
	)

	defer func() {
		cancel()
		mu.Lock()
		closed = true
		if !returnedWinner && winner != nil {
			_ = winner.Close()
		}
		mu.Unlock()
	}()

	for _, target := range addrs {
		go func(dst string) {
			conn, err := dialFn(raceCtx, dst)
			if err == nil {
				mu.Lock()
				if closed || winner != nil {
					mu.Unlock()
					_ = conn.Close()
					return
				}
				winner = conn
				mu.Unlock()
				cancel()
				resCh <- dialRaceResult{conn: conn}
				return
			}
			resCh <- dialRaceResult{err: err}
		}(target)
	}

	var firstErr error
	for range len(addrs) {
		select {
		case res := <-resCh:
			if res.err == nil && res.conn != nil {
				mu.Lock()
				returnedWinner = true
				mu.Unlock()
				return res.conn, nil
			}
			if firstErr == nil || (errors.Is(firstErr, context.Canceled) && !errors.Is(res.err, context.Canceled)) {
				firstErr = res.err
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if firstErr == nil {
		firstErr = ctx.Err()
	}
	return nil, firstErr
}

type h2DialCall struct {
	done chan struct{}
	cc   *http2.ClientConn
	err  error
}

type h2Pool struct {
	cfg         *Config
	dialer      *net.Dialer
	tlsConf     *tls.Config
	transport   *http2.Transport
	closeCtx    context.Context
	closeCancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	cc      *http2.ClientConn
	dialing *h2DialCall
}

func newH2Pool(cfg *Config, dialer *net.Dialer) *h2Pool {
	closeCtx, closeCancel := context.WithCancel(context.Background())
	return &h2Pool{
		cfg:         cfg,
		dialer:      dialer,
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
		tlsConf: &tls.Config{
			ServerName:         cfg.UpstreamURL.Hostname(),
			InsecureSkipVerify: cfg.InsecureTLS, //nolint:gosec // user-controlled option for self-signed upstream certs
			NextProtos:         []string{"h2"},
		},
		transport: &http2.Transport{
			AllowHTTP:       true,
			ReadIdleTimeout: h2ReadIdleTimeout,
			PingTimeout:     h2PingTimeout,
		},
	}
}

func (p *h2Pool) getConn(ctx context.Context) (*http2.ClientConn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("proxy relay closed")
	}
	if p.cc != nil && p.cc.CanTakeNewRequest() {
		cc := p.cc
		p.mu.Unlock()
		return cc, nil
	}
	if call := p.dialing; call != nil {
		p.mu.Unlock()
		select {
		case <-call.done:
			return call.cc, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	call := &h2DialCall{done: make(chan struct{})}
	p.dialing = call
	p.mu.Unlock()

	go func() {
		dialCtx, cancel := context.WithTimeout(p.closeCtx, defaultDialTimeout)
		defer cancel()

		cc, err := p.dialNewConn(dialCtx)

		p.mu.Lock()
		if err == nil {
			if p.closed {
				p.dialing = nil
				call.err = errors.New("proxy relay closed")
				close(call.done)
				p.mu.Unlock()
				_ = cc.Close()
				return
			}
			if p.cc != nil && p.cc.CanTakeNewRequest() {
				// Another healthy connection was installed concurrently; reuse it and close the extra one.
				existing := p.cc
				call.cc = existing
				p.dialing = nil
				close(call.done)
				p.mu.Unlock()
				_ = cc.Close()
				return
			}
			prev := p.cc
			p.cc = cc
			call.cc = cc
			p.dialing = nil
			close(call.done)
			p.mu.Unlock()
			if prev != nil && prev != cc {
				go func() { _ = prev.Shutdown(p.closeCtx) }()
			}
			return
		}

		call.err = err
		p.dialing = nil
		close(call.done)
		p.mu.Unlock()
	}()

	select {
	case <-call.done:
		return call.cc, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *h2Pool) dialNewConn(ctx context.Context) (*http2.ClientConn, error) {
	rawConn, err := dialUpstreamTCP(ctx, p.dialer, p.cfg.UpstreamAddr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", p.cfg.UpstreamAddr, err)
	}

	tlsCtx, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
	defer cancel()
	tlsConn := tls.Client(rawConn, p.tlsConf.Clone())
	if err := tlsConn.HandshakeContext(tlsCtx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("TLS handshake with %s: %w", p.cfg.UpstreamAddr, err)
	}
	if proto := tlsConn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("upstream %s negotiated %q instead of h2", p.cfg.UpstreamAddr, proto)
	}

	cc, err := p.transport.NewClientConn(tlsConn)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("init HTTP/2 client conn: %w", err)
	}
	return cc, nil
}

func (p *h2Pool) setConnFromTLS(tlsConn *tls.Conn) (*http2.ClientConn, error) {
	cc, err := p.transport.NewClientConn(tlsConn)
	if err != nil {
		return nil, fmt.Errorf("init HTTP/2 client conn: %w", err)
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = cc.Close()
		return nil, errors.New("proxy relay closed")
	}
	if p.cc != nil && p.cc.CanTakeNewRequest() {
		existing := p.cc
		p.mu.Unlock()
		_ = cc.Close()
		return existing, nil
	}
	prev := p.cc
	p.cc = cc
	p.mu.Unlock()
	if prev != nil && prev != cc {
		go func() { _ = prev.Shutdown(p.closeCtx) }()
	}
	return cc, nil
}

func (p *h2Pool) cachedConn() *http2.ClientConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cc != nil && p.cc.CanTakeNewRequest() {
		return p.cc
	}
	return nil
}

// detach removes cc from the pool so new requests open a fresh connection,
// while letting any active tunnels on cc finish gracefully via Shutdown instead
// of force-closing them.
func (p *h2Pool) detach(cc *http2.ClientConn) {
	if cc == nil {
		return
	}
	p.mu.Lock()
	detached := false
	if p.cc == cc {
		p.cc = nil
		detached = true
	}
	p.mu.Unlock()
	if detached {
		go func() { _ = cc.Shutdown(p.closeCtx) }()
	}
}

func (p *h2Pool) close() {
	p.mu.Lock()
	p.closed = true
	cc := p.cc
	p.cc = nil
	p.mu.Unlock()
	p.closeCancel()
	if cc != nil {
		_ = cc.Close()
	}
}

type h3DialCall struct {
	done chan struct{}
	cc   *http3.ClientConn
	err  error
}

type h3Pool struct {
	cfg         *Config
	tlsConf     *tls.Config
	quicConf    *quic.Config
	transport   *http3.Transport
	closeCtx    context.Context
	closeCancel context.CancelFunc
	dialTimeout time.Duration
	retryDelay  time.Duration

	mu          sync.Mutex
	closed      bool
	cc          *http3.ClientConn
	draining    map[*http3.ClientConn]struct{}
	dialing     *h3DialCall
	retryAfter  time.Time
	lastDialErr error
}

func newH3Pool(cfg *Config) *h3Pool {
	closeCtx, closeCancel := context.WithCancel(context.Background())
	tlsConf := &tls.Config{
		ServerName:         cfg.UpstreamURL.Hostname(),
		InsecureSkipVerify: cfg.InsecureTLS, //nolint:gosec // user-controlled option for self-signed upstream certs
		NextProtos:         []string{http3.NextProtoH3},
	}
	quicConf := &quic.Config{
		KeepAlivePeriod: 15 * time.Second,
		MaxIdleTimeout:  60 * time.Second,
	}
	dialTimeout, retryDelay := defaultDialTimeout, time.Duration(0)
	if cfg.Protocol == ProtocolPreferHTTP3 {
		dialTimeout = 2 * time.Second
		retryDelay = 30 * time.Second
	}
	return &h3Pool{
		dialTimeout: dialTimeout,
		retryDelay:  retryDelay,
		cfg:         cfg,
		tlsConf:     tlsConf,
		quicConf:    quicConf,
		closeCtx:    closeCtx,
		closeCancel: closeCancel,
		transport: &http3.Transport{
			TLSClientConfig: tlsConf,
			QUICConfig:      quicConf,
		},
	}
}

func (p *h3Pool) getConn(ctx context.Context) (*http3.ClientConn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, errors.New("proxy relay closed")
	}
	if p.cc != nil && p.cc.Context().Err() == nil {
		cc := p.cc
		p.mu.Unlock()
		return cc, nil
	}
	if time.Now().Before(p.retryAfter) {
		err := p.lastDialErr
		p.mu.Unlock()
		return nil, err
	}
	if call := p.dialing; call != nil {
		p.mu.Unlock()
		select {
		case <-call.done:
			return call.cc, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	call := &h3DialCall{done: make(chan struct{})}
	p.dialing = call
	p.mu.Unlock()

	go func() {
		dialCtx, cancel := context.WithTimeout(p.closeCtx, p.dialTimeout)
		defer cancel()

		qconn, err := quic.DialAddr(dialCtx, p.cfg.UpstreamAddr, p.tlsConf.Clone(), p.quicConf)
		var cc *http3.ClientConn
		if err == nil {
			cc = p.transport.NewClientConn(qconn)
			if p.cfg.Protocol == ProtocolPreferHTTP3 {
				// Select H3 only when the peer is ready to process HTTP/3
				// streams. No origin request is sent during this handshake.
				select {
				case <-cc.ReceivedSettings():
				case <-cc.Context().Done():
					err = context.Cause(cc.Context())
				case <-dialCtx.Done():
					err = dialCtx.Err()
				}
				if err != nil {
					_ = cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
				}
			}
		} else {
			err = fmt.Errorf("QUIC dial %s: %w", p.cfg.UpstreamAddr, err)
		}

		p.mu.Lock()
		if err == nil {
			if p.closed {
				p.dialing = nil
				call.err = errors.New("proxy relay closed")
				close(call.done)
				p.mu.Unlock()
				_ = cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
				return
			}
			p.cc = cc
			p.lastDialErr = nil
			p.retryAfter = time.Time{}
			call.cc = cc
		} else {
			if p.retryDelay > 0 {
				p.lastDialErr = err
				p.retryAfter = time.Now().Add(p.retryDelay)
			}
			call.err = err
		}
		p.dialing = nil
		close(call.done)
		p.mu.Unlock()
	}()

	select {
	case <-call.done:
		return call.cc, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (p *h3Pool) detach(cc *http3.ClientConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cc == nil || p.cc != cc {
		return
	}
	p.cc = nil
	if cc.Context().Err() != nil {
		return
	}
	// A peer that sent GOAWAY keeps this connection alive until its last
	// stream completes. Retain ownership for shutdown while new requests
	// acquire a new connection.
	if p.draining == nil {
		p.draining = make(map[*http3.ClientConn]struct{})
	}
	p.draining[cc] = struct{}{}
	context.AfterFunc(cc.Context(), func() {
		p.mu.Lock()
		delete(p.draining, cc)
		p.mu.Unlock()
	})
}

func (p *h3Pool) close() {
	p.mu.Lock()
	p.closed = true
	cc, draining := p.cc, p.draining
	p.cc, p.draining = nil, nil
	p.mu.Unlock()
	p.closeCancel()
	if cc != nil {
		_ = cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	}
	for conn := range draining {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	}
	_ = p.transport.Close()
}

type h2Tunnel struct {
	chunks io.Reader
	r      io.ReadCloser
	w      *io.PipeWriter
	cancel context.CancelFunc
	once   sync.Once
}

func (t *h2Tunnel) Read(b []byte) (int, error) {
	if t.chunks != nil {
		return t.chunks.Read(b)
	}
	return t.r.Read(b)
}
func (t *h2Tunnel) Write(b []byte) (int, error) { return t.w.Write(b) }
func (t *h2Tunnel) CloseWrite() error           { return t.w.Close() }

func (t *h2Tunnel) Close() error {
	t.once.Do(func() {
		_ = t.w.Close()
		_ = t.r.Close()
		t.cancel()
	})
	return nil
}

type h3Tunnel struct {
	*http3.RequestStream
	cc   *http3.ClientConn
	resp *http.Response
	once sync.Once
}

func (t *h3Tunnel) LocalAddr() net.Addr  { return t.cc.LocalAddr() }
func (t *h3Tunnel) RemoteAddr() net.Addr { return t.cc.RemoteAddr() }
func (t *h3Tunnel) CloseWrite() error    { return t.RequestStream.Close() }

func (t *h3Tunnel) Close() error {
	t.once.Do(func() {
		// net.Conn.Close must unblock concurrent readers and writers.
		_ = t.SetWriteDeadline(time.Now())
		t.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		_ = t.RequestStream.Close()
		_ = t.resp.Body.Close()
	})
	return nil
}
