package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/internal/proxywire"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"golang.org/x/net/http2"
)

const defaultDialTimeout = 30 * time.Second

// Option configures optional Relay behavior.
type Option func(*Relay)

// WithMatcher enables PAC-based split routing: matched hosts go through the
// upstream proxy, and unmatched hosts are connected directly from the local proxy.
func WithMatcher(m Matcher) Option {
	return func(r *Relay) {
		r.matcher = m
	}
}

// WithLogger configures the zap logger used by Relay for proxy access and error logs.
func WithLogger(logger *zap.Logger) Option {
	return func(r *Relay) {
		if logger != nil {
			r.logger = logger
		}
	}
}

type autoDialCall struct {
	done chan struct{}
	cc   *http2.ClientConn
	err  error
}

// Relay is an unauthenticated local HTTP/HTTPS proxy that routes traffic to an
// authenticated upstream HTTPS/HTTP/H2/H3 proxy (for all requests or only PAC-matched hosts).
type Relay struct {
	cfg               *Config
	matcher           Matcher
	logger            *zap.Logger
	upstreamTransport *http.Transport
	tunnelTransport   *http.Transport
	directTransport   *http.Transport
	dialer            *net.Dialer
	h2                *h2Pool
	h3                *h3Pool
	closeCtx          context.Context
	closeCancel       context.CancelFunc

	autoMu      sync.Mutex
	autoH1Until time.Time
	autoDialing *autoDialCall
}

// NewRelay constructs a proxy Relay from a validated Config.
func NewRelay(cfg *Config, opts ...Option) (*Relay, error) {
	if cfg == nil || cfg.UpstreamURL == nil {
		return nil, errors.New("proxy config is required")
	}

	if cfg.TunnelHTTP && cfg.Protocol != ProtocolHTTP3 {
		return nil, errors.New("tunnel_http requires an h3 upstream")
	}

	dialer := &net.Dialer{
		Timeout:   defaultDialTimeout,
		KeepAlive: 30 * time.Second,
	}

	proxyURL := cfg.TransportURL
	if proxyURL == nil {
		proxyURL = cfg.UpstreamURL
	}

	upstreamDialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "tcp" || network == "tcp4" || network == "tcp6" {
			return dialUpstreamTCP(ctx, dialer, addr)
		}
		return dialer.DialContext(ctx, network, addr)
	}

	upstreamTransport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DialContext:           upstreamDialContext,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.InsecureTLS, //nolint:gosec // user-controlled option for self-signed upstream certs
			NextProtos:         []string{"http/1.1"},
		},
	}

	directDialer := dialer
	if policy := cfg.DestinationPolicy; policy != nil && len(policy.denied) != 0 {
		directDialer = &net.Dialer{Timeout: dialer.Timeout, KeepAlive: dialer.KeepAlive, Control: policy.control}
	}
	directTransport := &http.Transport{
		Proxy:                 nil,
		DialContext:           directDialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	closeCtx, closeCancel := context.WithCancel(context.Background())

	r := &Relay{
		cfg:               cfg,
		logger:            zap.NewNop(),
		upstreamTransport: upstreamTransport,
		directTransport:   directTransport,
		dialer:            dialer,
		h2:                newH2Pool(cfg, dialer),
		h3:                newH3Pool(cfg),
		closeCtx:          closeCtx,
		closeCancel:       closeCancel,
	}
	if cfg.TunnelHTTP {
		r.tunnelTransport = directTransport.Clone()
		r.tunnelTransport.DisableCompression = true
		r.tunnelTransport.DialContext = func(ctx context.Context, _, target string) (net.Conn, error) {
			tunnel, err := r.openH3UpstreamTunnel(ctx, target)
			if err != nil {
				return nil, err
			}
			return tunnel, nil
		}
	}

	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r, nil
}

// Close closes idle upstream and direct connections.
func (r *Relay) Close() {
	r.closeCancel()
	r.upstreamTransport.CloseIdleConnections()
	r.directTransport.CloseIdleConnections()
	if r.tunnelTransport != nil {
		r.tunnelTransport.CloseIdleConnections()
	}
	r.h2.close()
	r.h3.close()
}

// ServeHTTP handles incoming proxy requests (both CONNECT tunnels and plain HTTP requests).
func (r *Relay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if policy := r.cfg.DestinationPolicy; policy != nil && !policy.allows(req) {
		http.Error(w, errDestinationDenied.Error(), http.StatusForbidden)
		return
	}
	if req.Method == http.MethodConnect {
		r.handleConnect(w, req)
		return
	}
	r.handleHTTP(w, req)
}

func (r *Relay) resolveRoute(host string) (bool, string, error) {
	if r.matcher == nil {
		return true, RuleAll, nil
	}
	if dm, ok := r.matcher.(DetailedMatcher); ok {
		return dm.MatchRoute(host)
	}
	ok, err := r.matcher.ShouldProxy(host)
	if err != nil {
		return false, "", err
	}
	if ok {
		return true, "matched", nil
	}
	return false, RuleDefault, nil
}

type countingReadCloser struct {
	io.ReadCloser
	n atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

func (r *Relay) handleHTTP(w http.ResponseWriter, req *http.Request) {
	start := time.Now()
	target := req.URL.Redacted()

	if req.URL.Scheme != "http" || req.URL.Host == "" {
		const message = "proxy requires an absolute HTTP URL or CONNECT for HTTPS"
		http.Error(w, message, http.StatusBadRequest)
		r.logger.Warn("proxy request",
			zap.String("method", req.Method),
			zap.String("target", target),
			zap.Int("status", http.StatusBadRequest),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.String("error", message),
		)
		return
	}

	targetHost := req.URL.Hostname()
	if targetHost == "" {
		targetHost = req.Host
	}

	useUpstream, rule, err := r.resolveRoute(targetHost)
	if err != nil {
		http.Error(w, fmt.Sprintf("proxy routing error: %v", err), http.StatusBadGateway)
		r.logger.Error("proxy request",
			zap.String("method", req.Method),
			zap.String("target", target),
			zap.Int("status", http.StatusBadGateway),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.Error(err),
		)
		return
	}

	route := "direct"
	proto := "direct"
	if useUpstream {
		route = "upstream"
		proto = string(r.cfg.Protocol)
	}

	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	var bodyCounter *countingReadCloser
	if outReq.Body != nil && outReq.Body != http.NoBody {
		bodyCounter = &countingReadCloser{ReadCloser: outReq.Body}
		outReq.Body = bodyCounter
	}

	var resp *http.Response
	if useUpstream {
		var usedProto Protocol
		resp, usedProto, err = r.roundTripUpstream(outReq)
		if usedProto != "" {
			proto = string(usedProto)
		}
	} else {
		resp, err = r.directTransport.RoundTrip(outReq)
	}

	var tx int64
	if bodyCounter != nil {
		tx = bodyCounter.n.Load()
	}

	if err != nil {
		if errors.Is(err, errDestinationDenied) {
			http.Error(w, errDestinationDenied.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, fmt.Sprintf("%s proxy error: %v", route, err), http.StatusBadGateway)
		r.logger.Error("proxy request",
			zap.String("method", req.Method),
			zap.String("target", target),
			zap.String("route", route),
			zap.String("proto", proto),
			zap.String("rule", rule),
			zap.Int("status", http.StatusBadGateway),
			zap.Int64("tx", tx),
			zap.Int64("rx", 0),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.Error(err),
		)
		return
	}
	defer resp.Body.Close()

	copyHeader(w.Header(), resp.Header)
	stripHopByHopHeaders(w.Header())
	announcedTrailers := make(map[string]bool, len(resp.Trailer))
	for key := range resp.Trailer {
		announcedTrailers[key] = true
		w.Header().Add("Trailer", key)
	}
	if len(announcedTrailers) > 0 {
		w.Header().Del("Content-Length")
	}
	w.WriteHeader(resp.StatusCode)

	// Unknown-length responses and SSE must reach the application while the
	// origin is still writing. Flush errors also terminate the partial stream.
	var dst io.Writer = w
	if resp.ContentLength < 0 || strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		dst = proxywire.FlushWriter{Writer: w, Controller: http.NewResponseController(w)}
	}
	rx, copyErr := io.Copy(dst, resp.Body)
	if copyErr != nil {
		r.logger.Warn("proxy request",
			zap.String("method", req.Method),
			zap.String("target", target),
			zap.String("route", route),
			zap.String("proto", proto),
			zap.String("rule", rule),
			zap.Int("status", resp.StatusCode),
			zap.Int64("tx", tx),
			zap.Int64("rx", rx),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.Error(copyErr),
		)
		// Returning normally would send a successful end-of-stream marker,
		// hiding a truncated unknown-length origin response from the client.
		panic(http.ErrAbortHandler)
	}
	if len(resp.Trailer) > 0 {
		// Commit the body before installing trailer values so net/http cannot
		// turn a small response into a Content-Length-delimited response.
		if err := http.NewResponseController(w).Flush(); err != nil {
			panic(http.ErrAbortHandler)
		}
		for key, values := range resp.Trailer {
			if !announcedTrailers[key] {
				key = http.TrailerPrefix + key
			}
			w.Header()[key] = values
		}
	}

	r.logger.Info("proxy request",
		zap.String("method", req.Method),
		zap.String("target", target),
		zap.String("route", route),
		zap.String("proto", proto),
		zap.String("rule", rule),
		zap.Int("status", resp.StatusCode),
		zap.Int64("tx", tx),
		zap.Int64("rx", rx),
		zap.Duration("dur", time.Since(start)),
		zap.String("client", req.RemoteAddr),
	)
}

func shouldEvictSharedConn(reqCtx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if reqCtx != nil && reqCtx.Err() != nil {
		return false
	}
	if isUpstreamStatusError(err) {
		return false
	}
	return true
}

// autoConn gives the caller exclusive use of an HTTP/1 connection or a shared
// HTTP/2 connection. Plain HTTP requests can use the regular HTTP/1 transport
// (both connections nil) while it keeps idle connections for reuse.
func (r *Relay) autoConn(ctx context.Context, tunnel bool) (*tls.Conn, *http2.ClientConn, error) {
	if r.cfg.UpstreamURL.Scheme == "http" {
		return nil, nil, nil
	}

	r.autoMu.Lock()
	if cc := r.h2.cachedConn(); cc != nil {
		r.autoMu.Unlock()
		return nil, cc, nil
	}
	knownH1 := !r.autoH1Until.IsZero()
	if time.Now().Before(r.autoH1Until) {
		r.autoMu.Unlock()
		if !tunnel {
			return nil, nil, nil
		}
		return r.dialAutoConn(ctx)
	}

	var firstTunnel chan *tls.Conn
	call := r.autoDialing
	if call == nil {
		call = &autoDialCall{done: make(chan struct{})}
		r.autoDialing = call
		if tunnel {
			firstTunnel = make(chan *tls.Conn)
		} else if knownH1 {
			// Refresh in the background while HTTP requests reuse their H1 pool.
			r.autoH1Until = time.Now().Add(r.upstreamTransport.IdleConnTimeout)
		}
		go r.probeAutoConn(ctx, call, firstTunnel)
	}
	r.autoMu.Unlock()
	if !tunnel && knownH1 {
		return nil, nil, nil
	}

	select {
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	case conn := <-firstTunnel:
		return conn, nil, nil
	case <-call.done:
		if tunnel && call.err == nil && call.cc == nil {
			// H1 is exclusive. Negotiate this caller's socket independently.
			return r.dialAutoConn(ctx)
		}
		return nil, call.cc, call.err
	}
}

func (r *Relay) probeAutoConn(ctx context.Context, call *autoDialCall, firstTunnel chan<- *tls.Conn) {
	h1, cc, err := r.dialAutoConn(r.closeCtx)
	if h1 != nil {
		if firstTunnel != nil {
			select {
			case firstTunnel <- h1:
				h1 = nil // The initiating tunnel owns this socket.
			case <-ctx.Done():
			case <-r.closeCtx.Done():
			}
		}
		if h1 != nil {
			_ = h1.Close()
		}
	}
	r.autoMu.Lock()
	call.cc, call.err = cc, err
	r.autoDialing = nil
	close(call.done)
	r.autoMu.Unlock()
}

func (r *Relay) dialAutoConn(ctx context.Context) (*tls.Conn, *http2.ClientConn, error) {
	ctx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()
	stop := context.AfterFunc(r.closeCtx, cancel)
	defer stop()
	if err := r.closeCtx.Err(); err != nil {
		return nil, nil, err
	}

	conn, err := r.dialUpstreamTLS(ctx, "h2", "http/1.1")
	if err != nil {
		return nil, nil, err
	}
	if conn.ConnectionState().NegotiatedProtocol == "h2" {
		cc, err := r.h2.setConnFromTLS(conn)
		if err != nil {
			_ = conn.Close()
			return nil, nil, err
		}
		r.autoMu.Lock()
		r.autoH1Until = time.Time{}
		r.autoMu.Unlock()
		return nil, cc, nil
	}
	r.autoMu.Lock()
	r.autoH1Until = time.Now().Add(r.upstreamTransport.IdleConnTimeout)
	r.autoMu.Unlock()
	return conn, nil, nil
}

// preferredConn selects a ready connection before sending any headers or body.
// An error after selection belongs to that request and cannot trigger fallback.
func (r *Relay) preferredConn(ctx context.Context) (*http3.ClientConn, *http2.ClientConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	h3, h3Err := r.h3.getConn(ctx)
	if h3Err == nil {
		return h3, nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err := r.closeCtx.Err(); err != nil {
		return nil, nil, err
	}
	h2, err := r.h2.getConn(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("h3 and h2 handshakes failed: %w", errors.Join(h3Err, err))
	}
	return nil, h2, nil
}

// A failed request may already have executed at the origin. Retire failed
// connections for the next request without replaying this request or its body.
func (r *Relay) roundTripUpstream(outReq *http.Request) (*http.Response, Protocol, error) {
	switch r.cfg.Protocol {
	case ProtocolPreferHTTP3:
		h3, h2, err := r.preferredConn(outReq.Context())
		if err != nil {
			return nil, ProtocolPreferHTTP3, err
		}
		r.setProxyHeaders(outReq)
		if h3 != nil {
			resp, err := h3.RoundTrip(outReq)
			if shouldEvictH3(outReq.Context(), err) {
				r.h3.detach(h3)
			}
			return resp, ProtocolHTTP3, err
		}
		resp, err := h2.RoundTrip(outReq)
		return resp, ProtocolHTTP2, err
	case ProtocolHTTP1:
		resp, err := r.upstreamTransport.RoundTrip(outReq)
		return resp, ProtocolHTTP1, err
	case ProtocolHTTP2:
		resp, err := r.roundTripH2(outReq)
		return resp, ProtocolHTTP2, err
	case ProtocolHTTP3:
		if r.tunnelTransport != nil {
			resp, err := r.tunnelTransport.RoundTrip(outReq)
			return resp, ProtocolHTTP3, err
		}
		resp, err := r.roundTripH3(outReq)
		return resp, ProtocolHTTP3, err
	case ProtocolAuto:
		_, cc, err := r.autoConn(outReq.Context(), false)
		if err != nil {
			return nil, ProtocolAuto, err
		}
		if cc == nil {
			resp, err := r.upstreamTransport.RoundTrip(outReq)
			return resp, ProtocolHTTP1, err
		}
		r.setProxyHeaders(outReq)
		resp, err := cc.RoundTrip(outReq)
		if err != nil && shouldEvictSharedConn(outReq.Context(), err) {
			r.h2.detach(cc)
		}
		return resp, ProtocolHTTP2, err
	default:
		resp, err := r.upstreamTransport.RoundTrip(outReq)
		return resp, ProtocolHTTP1, err
	}
}

func (r *Relay) setProxyHeaders(req *http.Request) {
	// Native H2/H3 requests lose :scheme at the receiving HTTP handler.
	// Only assert the scheme we validated, never a caller-supplied value.
	if req.Method != http.MethodConnect {
		req.Header.Set(proxywire.TargetScheme, req.URL.Scheme)
	}
	if r.cfg.ProxyAuth != "" {
		req.Header.Set("Proxy-Authorization", r.cfg.ProxyAuth)
	}
}

func (r *Relay) roundTripH2(outReq *http.Request) (*http.Response, error) {
	cc, err := r.h2.getConn(outReq.Context())
	if err != nil {
		return nil, err
	}
	r.setProxyHeaders(outReq)
	resp, err := cc.RoundTrip(outReq)
	if err != nil && shouldEvictSharedConn(outReq.Context(), err) {
		r.h2.detach(cc)
	}
	return resp, err
}

func shouldEvictH3(ctx context.Context, err error) bool {
	if !shouldEvictSharedConn(ctx, err) {
		return false
	}
	// An individual QUIC stream may be reset while other requests and
	// future streams on the same connection can continue normally.
	var reset *quic.StreamError
	return !errors.As(err, &reset)
}

func (r *Relay) roundTripH3(outReq *http.Request) (*http.Response, error) {
	cc, err := r.h3.getConn(outReq.Context())
	if err != nil {
		return nil, err
	}
	r.setProxyHeaders(outReq)
	resp, err := cc.RoundTrip(outReq)
	if shouldEvictH3(outReq.Context(), err) {
		r.h3.detach(cc)
	}
	return resp, err
}

func (r *Relay) handleConnect(w http.ResponseWriter, req *http.Request) {
	start := time.Now()
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	if target == "" {
		http.Error(w, "CONNECT target host is required", http.StatusBadRequest)
		r.logger.Warn("proxy request",
			zap.String("method", http.MethodConnect),
			zap.String("target", ""),
			zap.Int("status", http.StatusBadRequest),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.String("error", "CONNECT target host is required"),
		)
		return
	}

	useUpstream, rule, err := r.resolveRoute(target)
	if err != nil {
		http.Error(w, fmt.Sprintf("proxy routing error: %v", err), http.StatusBadGateway)
		r.logger.Error("proxy request",
			zap.String("method", http.MethodConnect),
			zap.String("target", target),
			zap.Int("status", http.StatusBadGateway),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.Error(err),
		)
		return
	}

	route := "direct"
	proto := "direct"
	if useUpstream {
		route = "upstream"
		proto = string(r.cfg.Protocol)
	}

	var remotePeer io.ReadWriteCloser
	var remoteReader io.Reader
	if useUpstream {
		var usedProto Protocol
		remotePeer, remoteReader, usedProto, err = r.openUpstreamTunnel(req, target)
		if usedProto != "" {
			proto = string(usedProto)
		}
	} else {
		var conn net.Conn
		conn, err = r.openDirectTunnel(req, target)
		remotePeer = conn
		remoteReader = conn
	}
	if err != nil {
		if errors.Is(err, errDestinationDenied) {
			http.Error(w, errDestinationDenied.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, fmt.Sprintf("%s proxy tunnel failed: %v", route, err), http.StatusBadGateway)
		r.logger.Error("proxy request",
			zap.String("method", http.MethodConnect),
			zap.String("target", target),
			zap.String("route", route),
			zap.String("proto", proto),
			zap.String("rule", rule),
			zap.Int("status", http.StatusBadGateway),
			zap.Int64("tx", 0),
			zap.Int64("rx", 0),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.Error(err),
		)
		return
	}

	// Caddy middleware may wrap the underlying HTTP/1.1 ResponseWriter.
	clientConn, clientRW, err := proxywire.Hijack(w)
	if err != nil {
		_ = remotePeer.Close()
		http.Error(w, fmt.Sprintf("hijack failed: %v", err), http.StatusInternalServerError)
		r.logger.Error("proxy request",
			zap.String("method", http.MethodConnect),
			zap.String("target", target),
			zap.String("route", route),
			zap.String("proto", proto),
			zap.String("rule", rule),
			zap.Int("status", http.StatusInternalServerError),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.Error(err),
		)
		return
	}

	// Clear any deadlines inherited from http.Server before starting the long-lived tunnel.
	_ = clientConn.SetDeadline(time.Time{})

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = remotePeer.Close()
		r.logger.Warn("proxy request",
			zap.String("method", http.MethodConnect),
			zap.String("target", target),
			zap.String("route", route),
			zap.String("proto", proto),
			zap.String("rule", rule),
			zap.Int("status", http.StatusOK),
			zap.Duration("dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
			zap.Error(err),
		)
		return
	}

	if r.logger.Core().Enabled(zapcore.DebugLevel) {
		r.logger.Debug("connect open",
			zap.String("target", target),
			zap.String("route", route),
			zap.String("proto", proto),
			zap.String("rule", rule),
			zap.Duration("dial_dur", time.Since(start)),
			zap.String("client", req.RemoteAddr),
		)
	}

	var clientReader io.Reader = clientConn
	if clientRW != nil && clientRW.Reader.Buffered() > 0 {
		clientReader = io.MultiReader(clientRW.Reader, clientConn)
	}

	tx, rx := relayBidirectional(clientConn, clientReader, remotePeer, remoteReader)
	r.logger.Info("proxy request",
		zap.String("method", http.MethodConnect),
		zap.String("target", target),
		zap.String("route", route),
		zap.String("proto", proto),
		zap.String("rule", rule),
		zap.Int("status", http.StatusOK),
		zap.Int64("tx", tx),
		zap.Int64("rx", rx),
		zap.Duration("dur", time.Since(start)),
		zap.String("client", req.RemoteAddr),
	)
}

func (r *Relay) openDirectTunnel(req *http.Request, target string) (net.Conn, error) {
	conn, err := r.directTransport.DialContext(req.Context(), "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", target, err)
	}
	return conn, nil
}

func (r *Relay) dialUpstreamTLS(ctx context.Context, protocols ...string) (*tls.Conn, error) {
	rawConn, err := dialUpstreamTCP(ctx, r.dialer, r.cfg.UpstreamAddr)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", r.cfg.UpstreamAddr, err)
	}
	tlsCtx, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
	defer cancel()
	conn := tls.Client(rawConn, &tls.Config{
		ServerName:         r.cfg.UpstreamURL.Hostname(),
		InsecureSkipVerify: r.cfg.InsecureTLS, //nolint:gosec // user-controlled option for self-signed upstream certs
		NextProtos:         protocols,
	})
	if err := conn.HandshakeContext(tlsCtx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("TLS handshake with %s: %w", r.cfg.UpstreamAddr, err)
	}
	return conn, nil
}

func (r *Relay) openUpstreamTunnel(req *http.Request, target string) (io.ReadWriteCloser, io.Reader, Protocol, error) {
	switch r.cfg.Protocol {
	case ProtocolPreferHTTP3:
		h3, h2, err := r.preferredConn(req.Context())
		if err != nil {
			return nil, nil, ProtocolPreferHTTP3, err
		}
		if h3 != nil {
			t, err := r.openH3TunnelOnConn(req.Context(), h3, target)
			if shouldEvictH3(req.Context(), err) {
				r.h3.detach(h3)
			}
			return t, t, ProtocolHTTP3, err
		}
		t, err := r.openH2TunnelOnConn(req, h2, target)
		return t, t, ProtocolHTTP2, err
	case ProtocolHTTP1:
		rwc, rd, err := r.openHTTP1UpstreamTunnel(req, target)
		return rwc, rd, ProtocolHTTP1, err
	case ProtocolHTTP2:
		t, err := r.openH2UpstreamTunnel(req, target)
		return t, t, ProtocolHTTP2, err
	case ProtocolHTTP3:
		t, err := r.openH3UpstreamTunnel(req.Context(), target)
		return t, t, ProtocolHTTP3, err
	case ProtocolAuto:
		for attempt := 0; ; attempt++ {
			h1, cc, err := r.autoConn(req.Context(), true)
			if err != nil {
				return nil, nil, ProtocolAuto, err
			}
			if h1 != nil {
				rwc, rd, err := r.sendHTTP1Connect(h1, target)
				return rwc, rd, ProtocolHTTP1, err
			}
			if cc == nil {
				break // Plaintext HTTP upstream.
			}

			t, err := r.openH2TunnelOnConn(req, cc, target)
			if !shouldEvictSharedConn(req.Context(), err) {
				return t, t, ProtocolHTTP2, err
			}
			r.h2.detach(cc)
			if attempt > 0 || cc.CanTakeNewRequest() {
				return t, t, ProtocolHTTP2, err
			}
		}
		fallthrough
	default:
		rwc, rd, err := r.openHTTP1UpstreamTunnel(req, target)
		return rwc, rd, ProtocolHTTP1, err
	}
}

func (r *Relay) openHTTP1UpstreamTunnel(req *http.Request, target string) (io.ReadWriteCloser, io.Reader, error) {
	if r.cfg.TransportURL.Scheme == "https" {
		conn, err := r.dialUpstreamTLS(req.Context(), "http/1.1")
		if err != nil {
			return nil, nil, err
		}
		return r.sendHTTP1Connect(conn, target)
	}
	conn, err := dialUpstreamTCP(req.Context(), r.dialer, r.cfg.UpstreamAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("dial %s: %w", r.cfg.UpstreamAddr, err)
	}
	return r.sendHTTP1Connect(conn, target)
}

func (r *Relay) sendHTTP1Connect(upstreamConn net.Conn, target string) (io.ReadWriteCloser, io.Reader, error) {
	_ = upstreamConn.SetDeadline(time.Now().Add(defaultDialTimeout))

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: target},
		Host:   target,
		Header: make(http.Header),
	}
	r.setProxyHeaders(connectReq)

	if err := connectReq.Write(upstreamConn); err != nil {
		_ = upstreamConn.Close()
		return nil, nil, fmt.Errorf("write CONNECT: %w", err)
	}

	br := bufio.NewReader(upstreamConn)
	resp, err := http.ReadResponse(br, connectReq)
	if err != nil {
		_ = upstreamConn.Close()
		return nil, nil, fmt.Errorf("read CONNECT response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = upstreamConn.Close()
		return nil, nil, &upstreamStatusError{status: resp.Status}
	}
	// Per RFC 9110 Section 9.3.6, a 2xx CONNECT response transitions immediately
	// to a raw tunnel with no HTTP body; do NOT call resp.Body.Close(), which blocks
	// if an upstream (such as Caddy) includes Transfer-Encoding: chunked.

	_ = upstreamConn.SetDeadline(time.Time{})

	var reader io.Reader = upstreamConn
	if br.Buffered() > 0 {
		reader = io.MultiReader(br, upstreamConn)
	}
	return upstreamConn, reader, nil
}

func (r *Relay) openH2UpstreamTunnel(req *http.Request, target string) (*h2Tunnel, error) {
	cc, err := r.h2.getConn(req.Context())
	if err != nil {
		return nil, err
	}
	t, err := r.openH2TunnelOnConn(req, cc, target)
	if err != nil && shouldEvictSharedConn(req.Context(), err) {
		r.h2.detach(cc)
		if !cc.CanTakeNewRequest() {
			if cc2, err2 := r.h2.getConn(req.Context()); err2 == nil {
				return r.openH2TunnelOnConn(req, cc2, target)
			}
		}
	}
	return t, err
}

func (r *Relay) openH2TunnelOnConn(req *http.Request, cc interface {
	RoundTrip(*http.Request) (*http.Response, error)
}, target string) (*h2Tunnel, error) {
	pr, pw := io.Pipe()
	tunnelCtx, cancel := context.WithCancel(context.Background())

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Host:   target,
		Header: make(http.Header),
		Body:   pr,
	}
	connectReq.Header.Set(proxywire.TunnelFraming, proxywire.Chunked)
	r.setProxyHeaders(connectReq)

	timer := time.AfterFunc(defaultDialTimeout, cancel)
	stopWatcher := context.AfterFunc(req.Context(), cancel)
	resp, err := cc.RoundTrip(connectReq.WithContext(tunnelCtx))
	stopWatcher()
	timer.Stop()

	if err != nil {
		_ = pw.Close()
		_ = pr.Close()
		cancel()
		return nil, fmt.Errorf("HTTP/2 CONNECT: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = pw.Close()
		_ = resp.Body.Close()
		cancel()
		return nil, &upstreamStatusError{status: resp.Status}
	}

	tunnel := &h2Tunnel{r: resp.Body, w: pw, cancel: cancel}
	if proxywire.UsesChunks(resp.Header) {
		tunnel.chunks = httputil.NewChunkedReader(resp.Body)
	}
	return tunnel, nil
}

func (r *Relay) openH3UpstreamTunnel(ctx context.Context, target string) (*h3Tunnel, error) {
	cc, err := r.h3.getConn(ctx)
	if err != nil {
		return nil, err
	}
	t, err := r.openH3TunnelOnConn(ctx, cc, target)
	if shouldEvictH3(ctx, err) {
		r.h3.detach(cc)
		if cc.Context().Err() != nil {
			if cc2, err2 := r.h3.getConn(ctx); err2 == nil {
				return r.openH3TunnelOnConn(ctx, cc2, target)
			}
		}
	}
	return t, err
}

func (r *Relay) openH3TunnelOnConn(ctx context.Context, cc *http3.ClientConn, target string) (*h3Tunnel, error) {
	dialCtx, cancel := context.WithTimeout(ctx, defaultDialTimeout)
	defer cancel()
	str, err := cc.OpenRequestStream(dialCtx)
	if err != nil {
		return nil, fmt.Errorf("HTTP/3 open stream: %w", err)
	}

	abort := func() {
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
		str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestCanceled))
	}
	// OpenRequestStream only uses the context while acquiring a stream.
	// Interrupt the handshake on cancellation, then release it to the caller.
	stop := context.AfterFunc(dialCtx, abort)
	defer stop()
	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Host:   target,
		Header: make(http.Header),
	}
	r.setProxyHeaders(connectReq)
	if err := str.SendRequestHeader(connectReq); err != nil {
		abort()
		return nil, fmt.Errorf("HTTP/3 write CONNECT: %w", err)
	}

	resp, err := str.ReadResponse()
	if err != nil {
		abort()
		return nil, fmt.Errorf("HTTP/3 read CONNECT response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		abort()
		_ = resp.Body.Close()
		return nil, &upstreamStatusError{status: resp.Status}
	}
	if !stop() {
		_ = resp.Body.Close()
		return nil, dialCtx.Err()
	}
	return &h3Tunnel{RequestStream: str, cc: cc, resp: resp}, nil
}

type writeCloser interface {
	CloseWrite() error
}

func relayBidirectional(clientPeer io.ReadWriteCloser, clientReader io.Reader, remotePeer io.ReadWriteCloser, remoteReader io.Reader) (tx, rx int64) {
	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst io.ReadWriteCloser, src io.Reader, peer io.ReadWriteCloser, counter *int64) {
		defer wg.Done()
		n, err := io.Copy(dst, src)
		*counter = n
		if wc, ok := dst.(writeCloser); err == nil && ok && wc.CloseWrite() == nil {
			return
		}
		if conn, ok := dst.(net.Conn); ok && err != nil {
			proxywire.Reset(conn)
		} else {
			_ = dst.Close()
		}
		_ = peer.Close()
	}

	go copySide(remotePeer, clientReader, clientPeer, &tx)
	go copySide(clientPeer, remoteReader, remotePeer, &rx)

	wg.Wait()
	if t, ok := remotePeer.(*h2Tunnel); ok && t.chunks != nil {
		// A zero chunk ends only the download. Wait for the real END_STREAM
		// before cancelling the H2 request, or queued upload bytes may be lost.
		timer := time.AfterFunc(defaultDialTimeout, t.cancel)
		_, _ = io.Copy(io.Discard, t.r)
		timer.Stop()
	}
	_ = clientPeer.Close()
	_ = remotePeer.Close()
	return tx, rx
}

var hopByHopHeaders = []string{
	proxywire.TargetScheme,
	proxywire.TunnelFraming,
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

func stripHopByHopHeaders(h http.Header) {
	if conn := h.Get("Connection"); conn != "" {
		for field := range strings.SplitSeq(conn, ",") {
			if name := strings.TrimSpace(field); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

func copyHeader(dst, src http.Header) {
	for k, vv := range src {
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}
