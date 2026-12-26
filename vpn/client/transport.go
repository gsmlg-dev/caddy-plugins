// Package client implements the standalone and Caddy-embedded VPN client.
package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/hooks"
	"github.com/gsmlg-dev/caddy-plugins/vpn/mdns"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

// Remote is one authenticated VPN endpoint. Address controls dialing;
// ServerName controls both certificate verification and virtual-host routing.
type Remote struct {
	MDNS                  *mdns.Config `json:"mdns,omitempty"`
	OnConnect             string       `json:"on_connect,omitempty"`
	OnDisconnect          string       `json:"on_disconnect,omitempty"`
	Address               string       `json:"address"`
	ServerName            string       `json:"server_name"`
	Token                 string       `json:"token,omitempty"`
	TokenEnv              string       `json:"token_env,omitempty"`
	CAFile                string       `json:"ca_file,omitempty"`
	ClientCertificateFile string       `json:"client_certificate_file,omitempty"`
	ClientKeyFile         string       `json:"client_key_file,omitempty"`
	AllowPingFrom         netip.Addr   `json:"allow_ping_from,omitzero"`
	Protocols             []string     `json:"protocols,omitempty"`
	DialTimeoutMS         int          `json:"dial_timeout_ms,omitempty"`
}

func (r Remote) prepare() (Remote, *tls.Config, error) {
	if err := hooks.Validate(r.OnConnect, r.OnDisconnect); err != nil {
		return r, nil, err
	}
	if _, _, err := net.SplitHostPort(r.Address); err != nil {
		return r, nil, fmt.Errorf("address must be host:port: %w", err)
	}
	if r.ServerName == "" {
		return r, nil, errors.New("server_name is required")
	}
	if ip := r.AllowPingFrom; ip.IsValid() && (!ip.IsGlobalUnicast() || ip.Is4In6() || ip.Zone() != "") {
		return r, nil, errors.New("allow_ping_from must be an unzoned unicast peer address")
	}
	if r.Token != "" && r.TokenEnv != "" {
		return r, nil, errors.New("token and token_env are mutually exclusive")
	}
	if (r.ClientCertificateFile == "") != (r.ClientKeyFile == "") {
		return r, nil, errors.New("client_certificate_file and client_key_file must be set together")
	}
	certificateMode := r.ClientCertificateFile != ""
	if certificateMode && protocol.CanonicalDNSName(r.ServerName) == "" {
		return r, nil, errors.New("mTLS requires an exact DNS server_name for SNI")
	}
	if certificateMode && (r.Token != "" || r.TokenEnv != "") {
		return r, nil, errors.New("client certificates and token/token_env are mutually exclusive")
	}
	if r.TokenEnv != "" {
		r.Token = os.Getenv(r.TokenEnv)
	}
	if !certificateMode && (len(r.Token) < 16 || len(r.Token) > 8192) {
		return r, nil, errors.New("VPN token must contain 16..8192 bytes")
	}
	if len(r.Protocols) == 0 {
		r.Protocols = []string{"quic", "h3", "h2"}
	}
	seen := map[string]bool{}
	for _, p := range r.Protocols {
		if (p != "quic" && p != "h3" && p != "h2") || seen[p] {
			return r, nil, errors.New("protocols must be a unique ordered list of quic, h3, h2")
		}
		seen[p] = true
	}
	if r.DialTimeoutMS == 0 {
		r.DialTimeoutMS = 3000
	}
	if r.DialTimeoutMS < 100 || r.DialTimeoutMS > 120000 {
		return r, nil, errors.New("dial_timeout_ms must be 100..120000")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: r.ServerName}
	if certificateMode {
		cert, err := tls.LoadX509KeyPair(r.ClientCertificateFile, r.ClientKeyFile)
		if err != nil {
			return r, nil, fmt.Errorf("VPN client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if r.CAFile != "" {
		pem, err := os.ReadFile(r.CAFile)
		if err != nil {
			return r, nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return r, nil, errors.New("ca_file contains no certificate")
		}
		cfg.RootCAs = pool
	}
	return r, cfg, nil
}

// A prepared remote may try every configured transport before sending one
// authenticated Open. Open is never retried on the next transport.
func (r Remote) setupTimeout() time.Duration {
	attempt := time.Duration(r.DialTimeoutMS) * time.Millisecond
	return time.Duration(len(r.Protocols))*attempt + attempt
}

// PacketSession retains message boundaries. Protocol reports h2-capsule for the
// reliable fallback so callers never confuse it with an unreliable DATAGRAM.
type PacketSession interface {
	device.PacketConn
	Info() protocol.Reply
	Protocol() string
}

type connection struct {
	protocol             string
	q                    *quic.Conn
	native               *quic.Stream
	h3                   *http3.RequestStream
	h3Transport          *http3.Transport
	h2                   h2Client
	tcp                  net.Conn
	certificateRequested atomic.Bool
}

var errClientAuth = errors.New("VPN client certificate authentication not confirmed")

// In TLS 1.3 the client can finish its handshake before the server verifies
// its certificate. A write may fail before net/http reads the TLS alert.
// The first application bytes (H2 SETTINGS) confirm server acceptance.
type h2TLSConn struct {
	*tls.Conn
	received atomic.Bool
}

func (c *h2TLSConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.received.Store(true)
	}
	return n, err
}

func (c *connection) failure(err error) error {
	tcp, _ := c.tcp.(*h2TLSConn)
	if c.protocol == "h2" && c.certificateRequested.Load() && (tcp == nil || !tcp.received.Load()) {
		return fmt.Errorf("%w: %w", errClientAuth, err)
	}
	return err
}

// Each HTTP/2 connection carries exactly one association. The upload remains
// open while the caller reads the response, including after a TCP target FIN.
type h2Client interface {
	io.Closer
	open(*http.Request) (*http.Response, io.WriteCloser, error)
}

type standardH2 struct{ *http2.ClientConn }

func newStandardH2(conn net.Conn) (h2Client, error) {
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		return nil, err
	}
	return standardH2{cc}, nil
}

func (c standardH2) open(req *http.Request) (*http.Response, io.WriteCloser, error) {
	if req.Proto != "" {
		req.Header.Set(":protocol", req.Proto)
	}
	req.Proto = "HTTP/2.0"
	rd, wr := io.Pipe()
	req.Body = rd
	resp, err := c.RoundTrip(req)
	return resp, wr, err
}

// BeforeOpenError means transport establishment failed before an authenticated
// flow request was sent. It is the only error eligible for group retry.
type BeforeOpenError struct{ Err error }

func (e *BeforeOpenError) Error() string { return e.Err.Error() }
func (e *BeforeOpenError) Unwrap() error { return e.Err }

// remoteConfigurationError distinguishes local credential or trust material
// failures from an unavailable endpoint, including files replaced after New.
type remoteConfigurationError struct{ err error }

func (e *remoteConfigurationError) Error() string { return e.err.Error() }
func (e *remoteConfigurationError) Unwrap() error { return e.err }

func (c *connection) close() error {
	if c.q != nil {
		return c.q.CloseWithError(0, "client closed")
	}
	if c.h2 != nil {
		return c.h2.Close()
	}
	if c.tcp != nil {
		return c.tcp.Close()
	}
	return nil
}

// connect selects a transport before any authenticated Open or CONNECT is sent.
// Once a flow request is sent it is never replayed on another transport.
func connect(ctx context.Context, r Remote, tc *tls.Config, mode string) (*connection, error) {
	var failures []error
	for _, p := range r.Protocols {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		dialCtx, cancel := context.WithTimeout(ctx, time.Duration(r.DialTimeoutMS)*time.Millisecond)
		c := &connection{protocol: p}
		cfg := tc.Clone()
		cfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			c.certificateRequested.Store(true)
			if len(cfg.Certificates) == 0 {
				return &tls.Certificate{}, nil // Token client on an optional mTLS site.
			}
			cert := &cfg.Certificates[0]
			if err := cri.SupportsCertificate(cert); err != nil {
				return nil, fmt.Errorf("%w: %w", errClientAuth, err)
			}
			return cert, nil
		}
		var err error
		if p == "h2" {
			cfg.NextProtos = []string{"h2"}
			var raw net.Conn
			raw, err = (&tls.Dialer{Config: cfg}).DialContext(dialCtx, "tcp", r.Address)
			if err == nil {
				c.tcp = raw
				if c.certificateRequested.Load() {
					c.tcp = &h2TLSConn{Conn: raw.(*tls.Conn)}
				}
				if raw.(*tls.Conn).ConnectionState().NegotiatedProtocol != "h2" {
					err = errors.New("peer did not negotiate h2")
				} else if len(cfg.Certificates) > 0 && !c.certificateRequested.Load() {
					err = errClientAuth
				} else if mode == "tcp" {
					c.h2, err = newStandardH2(c.tcp)
				} else {
					c.h2, err = newPacketH2(dialCtx, c.tcp)
				}
			}
		} else {
			alpn := protocol.ALPN
			if p == "h3" {
				alpn = "h3"
			}
			cfg.NextProtos = []string{alpn}
			c.q, err = quic.DialAddr(dialCtx, r.Address, cfg, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400, KeepAlivePeriod: 20 * time.Second, HandshakeIdleTimeout: time.Duration(r.DialTimeoutMS) * time.Millisecond, MaxIdleTimeout: time.Minute})
			if err == nil && len(cfg.Certificates) > 0 && !c.certificateRequested.Load() {
				err = errClientAuth
			}
			if err == nil && !c.q.ConnectionState().SupportsDatagrams.Remote {
				err = errors.New("peer has no QUIC DATAGRAM support")
			}
			// Stream allocation sends no Open or request headers. Keep it inside
			// the transport budget, where a temporary failure can still fall back.
			if err == nil && p == "quic" {
				c.native, err = c.q.OpenStreamSync(dialCtx)
			}
			if err == nil && p == "h3" {
				c.h3Transport = &http3.Transport{EnableDatagrams: true}
				h3 := c.h3Transport.NewClientConn(c.q)
				select {
				case <-h3.ReceivedSettings():
					if !h3.Settings().EnableDatagrams || !h3.Settings().EnableExtendedConnect {
						err = errors.New("peer lacks HTTP/3 DATAGRAM or Extended CONNECT")
					}
				case <-dialCtx.Done():
					err = dialCtx.Err()
				case <-h3.Context().Done():
					err = context.Cause(h3.Context())
				}
				if err == nil {
					c.h3, err = h3.OpenRequestStream(dialCtx)
				}
			}
			// HTTP/3 may wrap the underlying QUIC close in a protocol error.
			if err != nil && c.q != nil {
				if cause := context.Cause(c.q.Context()); isAuthenticationError(cause) {
					err = cause
				}
			}
		}
		cancel()
		if err == nil {
			return c, nil
		}
		_ = c.close()
		err = c.failure(err)
		if isAuthenticationError(err) {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		failures = append(failures, fmt.Errorf("%s: %w", p, err))
	}
	return nil, &BeforeOpenError{Err: errors.Join(failures...)}
}

func isCertificateError(err error) bool {
	var verify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &verify) || errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid)
}

// TLS client-authentication failures can arrive from the peer, after local
// server verification succeeded. Treat those alerts and explicit VPN admission
// refusals as terminal even when they precede Open. Unsupported ALPN still
// permits trying another configured transport.
func isAuthenticationError(err error) bool {
	var configuration *remoteConfigurationError
	if errors.Is(err, errClientAuth) || errors.As(err, &configuration) {
		return true
	}
	if isCertificateError(err) {
		return true
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return alert != 120 // no_application_protocol
	}
	var transport *quic.TransportError
	if errors.As(err, &transport) && transport.ErrorCode.IsCryptoError() {
		return transport.ErrorCode != 0x100+120
	}
	var application *quic.ApplicationError
	if errors.As(err, &application) && application.Remote && (application.ErrorCode == protocol.NativeAuthenticationFailed || application.ErrorCode == 3) {
		return true
	}
	// crypto/tls reports remote TCP alerts through an unexported alert type
	// inside net.OpError. The exported AlertError is used only for QUIC.
	var operation *net.OpError
	return errors.As(err, &operation) && operation.Op == "remote error" && operation.Err != nil &&
		strings.HasPrefix(operation.Err.Error(), "tls: ") && operation.Err.Error() != "tls: no application protocol"
}

// Native control I/O has no context parameter. Interrupt both directions on
// cancellation and retire the callback before handing off a live stream.
func openNative(parent context.Context, stream *quic.Stream, r Remote, o protocol.Open) (protocol.Reply, error) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(r.DialTimeoutMS)*time.Millisecond)
	defer cancel()
	var reply protocol.Reply
	if err := ctx.Err(); err != nil {
		return reply, err
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
		close(done)
	})
	err := protocol.WriteControl(stream, o)
	if err == nil {
		err = protocol.ReadControl(stream, &reply)
	}
	if !stop() {
		<-done
	}
	if ctx.Err() != nil {
		return reply, ctx.Err()
	}
	if err == nil {
		err = protocol.ValidateReply(o, reply)
	}
	return reply, err
}

// DialPacket opens an IP or UDP association. A separate connection per
// association isolates cancellation and receive queues; pooling is optional.
func DialPacket(ctx context.Context, remote Remote, mode, target string, mtu int) (PacketSession, error) {
	session, err := dialPacket(ctx, remote, mode, target, mtu, nil)
	if err != nil {
		return nil, err
	}
	return session, nil
}

func dialPacket(ctx context.Context, remote Remote, mode, target string, mtu int, offer *mdns.Config) (*packetSession, error) {
	if mode != "ip" && mode != "udp" {
		return nil, errors.New("packet mode must be ip or udp")
	}
	if mtu == 0 {
		mtu = 1280
	}
	o := protocol.Open{Version: protocol.Version, Mode: mode, Target: target, MTU: mtu}
	if mode == "ip" {
		o.Capabilities = append(o.Capabilities, protocol.DHCPOptionsCapability)
	}
	if offer != nil {
		o.Capabilities = append(o.Capabilities, offer.Offer())
	}
	if err := o.Validate(); err != nil {
		return nil, err
	}
	r, tc, err := remote.prepare()
	if err != nil {
		return nil, &remoteConfigurationError{err: err}
	}
	o.Token = r.Token
	c, err := connect(ctx, r, tc, mode)
	if err != nil {
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	s := &packetSession{ctx: life, cancel: cancel, conn: c, mode: mode, packets: make(chan []byte, 256), info: protocol.Reply{}}
	ok := false
	defer func() {
		if !ok {
			_ = s.Close()
		}
	}()
	if c.protocol == "quic" {
		reply, err := openNative(life, c.native, r, o)
		if err != nil {
			return nil, err
		}
		s.stream = c.native
		s.info = reply
	} else {
		stream, reply, err := openHTTP(life, c, r, o)
		if err != nil {
			return nil, err
		}
		s.stream = stream
		s.info = reply
		if mode == "ip" {
			timer := time.AfterFunc(time.Duration(r.DialTimeoutMS)*time.Millisecond, func() { s.fail(context.DeadlineExceeded); _ = s.Close() })
			err = s.readInitialConfiguration()
			timer.Stop()
			if err != nil {
				return nil, err
			}
		}
	}
	s.selection, err = mdns.Selected(offer, s.info.Capabilities)
	if err != nil {
		return nil, err
	}
	if c.protocol == "quic" {
		if s.selection == "" {
			go func() { _, err := io.Copy(io.Discard, s.stream); s.fail(err) }()
		} else {
			go s.readCapsules()
		}
		go s.readDatagrams(c.q.ReceiveDatagram)
	} else {
		go s.readCapsules()
		if c.protocol == "h3" {
			go s.readDatagrams(s.stream.(*httpStream).h3.ReceiveDatagram)
		}
	}
	go func() { <-life.Done(); _ = s.Close() }()
	ok = true
	return s, nil
}

type packetSession struct {
	selection string
	reflector atomic.Pointer[mdns.Session]
	ctx       context.Context
	cancel    context.CancelFunc
	conn      *connection
	stream    io.ReadWriteCloser
	info      protocol.Reply
	mode      string
	packets   chan []byte
	writeMu   sync.Mutex
	errMu     sync.Mutex
	err       error
	once      sync.Once
}

func (s *packetSession) startDiscovery(cfg *mdns.Config) error {
	if s.selection == "" {
		return nil
	}
	session, err := mdns.Open(cfg, s.selection)
	if err != nil {
		return fmt.Errorf("opening mDNS reflector: %w", err)
	}
	s.reflector.Store(session)
	if err = s.ctx.Err(); err != nil {
		_ = session.Close()
		return err
	}
	go func() {
		for {
			select {
			case <-s.ctx.Done():
				return
			case frame, ok := <-session.Outgoing():
				if !ok {
					return
				}
				err := s.writeCapsule(s.ctx, protocol.CapsuleMDNS, frame)
				if err != nil {
					s.fail(err)
					return
				}
			}
		}
	}()
	return nil
}

func (s *packetSession) remoteAddr() string {
	if s.conn.q != nil {
		return s.conn.q.RemoteAddr().String()
	}
	return s.conn.tcp.RemoteAddr().String()
}
func (s *packetSession) Info() protocol.Reply { return s.info }
func (s *packetSession) Protocol() string {
	if s.conn.protocol == "h2" {
		return "h2-capsule"
	}
	return s.conn.protocol + "-datagram"
}
func (s *packetSession) fail(err error) {
	if err == nil {
		err = io.EOF
	}
	s.errMu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.errMu.Unlock()
	s.cancel()
}
func (s *packetSession) ReadPacket(ctx context.Context) ([]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		s.errMu.Lock()
		defer s.errMu.Unlock()
		if s.err != nil {
			return nil, s.err
		}
		return nil, net.ErrClosed
	case p := <-s.packets:
		return p, nil
	}
}
func (s *packetSession) WritePacket(ctx context.Context, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return net.ErrClosed
	}
	if s.mode == "ip" {
		if len(p) > s.info.MTU {
			return errors.New("packet exceeds negotiated MTU")
		}
		if _, err := protocol.ParseIPPacket(p); err != nil {
			return err
		}
	}
	data, err := protocol.EncodeDatagram(s.info.ContextID, p)
	if err != nil {
		return err
	}
	if s.conn.protocol == "h2" {
		return s.writeCapsule(ctx, protocol.CapsuleDatagram, data)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	switch s.conn.protocol {
	case "quic":
		err = s.conn.q.SendDatagram(data)
	case "h3":
		err = s.stream.(*httpStream).h3.SendDatagram(data)
	}
	if err != nil {
		s.fail(err)
	}
	return err
}
func (s *packetSession) writeCapsule(ctx context.Context, kind uint64, payload []byte) error {
	if h2, ok := s.conn.h2.(*packetH2); ok {
		return h2.writeCapsule(ctx, kind, payload)
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return protocol.WriteCapsule(s.stream, kind, payload)
}

func (s *packetSession) Close() error {
	s.once.Do(func() {
		s.cancel()
		_ = s.conn.close()
		if session := s.reflector.Load(); session != nil {
			_ = session.Close()
		}
		if s.stream != nil {
			_ = s.stream.Close()
		}
	})
	return nil
}
func (s *packetSession) deliver(data []byte) {
	id, p, err := protocol.DecodeDatagram(data)
	if err != nil || id != s.info.ContextID {
		return
	}
	if s.mode == "ip" {
		if len(p) > s.info.MTU {
			return
		}
		if _, err = protocol.ParseIPPacket(p); err != nil {
			return
		}
	}
	select {
	case s.packets <- append([]byte(nil), p...):
	default:
	}
}
func (s *packetSession) readDatagrams(read func(context.Context) ([]byte, error)) {
	for {
		p, err := read(s.ctx)
		if err != nil {
			s.fail(err)
			return
		}
		s.deliver(p)
	}
}
func (s *packetSession) readCapsules() {
	for {
		cap, err := protocol.ReadCapsule(s.stream)
		if err != nil {
			s.fail(err)
			return
		}
		switch cap.Type {
		case protocol.CapsuleMDNS:
			if session := s.reflector.Load(); session != nil {
				session.Receive(cap.Data)
			}
		case protocol.CapsuleDatagram:
			if s.conn.protocol == "h2" {
				s.deliver(cap.Data)
			}
		case protocol.CapsuleAddressAssign, protocol.CapsuleRouteAdvertisement:
			if err := s.validateConfiguration(cap); err != nil {
				s.fail(err)
				return
			}
		}
	}
}

// The initial RFC 9484 capsules are authoritative. Validate their assignment
// against the metadata header before allowing the OS to configure the tunnel.
func (s *packetSession) readInitialConfiguration() error {
	gotAddress, gotRoutes := false, false
	for n := 0; n < 32 && (!gotAddress || !gotRoutes); n++ {
		cap, err := protocol.ReadCapsule(s.stream)
		if err != nil {
			return err
		}
		switch cap.Type {
		case protocol.CapsuleAddressAssign:
			if err := s.validateConfiguration(cap); err != nil {
				return err
			}
			gotAddress = true
		case protocol.CapsuleRouteAdvertisement:
			if err := s.validateConfiguration(cap); err != nil {
				return err
			}
			gotRoutes = true
		}
	}
	if !gotAddress || !gotRoutes {
		return errors.New("missing initial IP configuration capsules")
	}
	var requests []protocol.Address
	for _, raw := range s.info.Addresses {
		prefix, _ := netip.ParsePrefix(raw)
		zero := netip.IPv4Unspecified()
		if prefix.Addr().Is6() {
			zero = netip.IPv6Unspecified()
		}
		requests = append(requests, protocol.Address{RequestID: uint64(len(requests) + 1), Prefix: netip.PrefixFrom(zero, zero.BitLen())})
	}
	encoded, err := protocol.EncodeAddresses(requests)
	if err != nil {
		return err
	}
	return protocol.WriteCapsule(s.stream, protocol.CapsuleAddressRequest, encoded)
}

func (s *packetSession) validateConfiguration(cap protocol.Capsule) error {
	if cap.Type == protocol.CapsuleAddressAssign {
		addresses, err := protocol.DecodeAddresses(cap.Data)
		if err != nil {
			return err
		}
		want := map[netip.Prefix]bool{}
		for _, raw := range s.info.Addresses {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				return err
			}
			want[prefix] = true
		}
		got := map[netip.Prefix]bool{}
		for _, a := range addresses {
			if !a.Prefix.Addr().IsUnspecified() {
				got[a.Prefix] = true
			}
		}
		if len(want) != len(got) {
			return errors.New("address capsule changed; reconnect required")
		}
		for prefix := range want {
			if !got[prefix] {
				return errors.New("address capsule differs from authenticated configuration")
			}
		}
		return nil
	}
	actual, err := protocol.DecodeRoutes(cap.Data)
	if err != nil {
		return err
	}
	var prefixes []netip.Prefix
	for _, raw := range s.info.Routes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		prefixes = append(prefixes, p)
	}
	expected, err := protocol.RoutesFromPrefixes(prefixes)
	if err != nil {
		return err
	}
	if !slices.Equal(actual, expected) {
		return errors.New("route capsule changed; reconnect required")
	}
	return nil
}

type httpStream struct {
	reader io.ReadCloser
	writer io.WriteCloser
	h3     *http3.RequestStream
	cancel context.CancelFunc
}

func (s *httpStream) Read(p []byte) (int, error)  { return s.reader.Read(p) }
func (s *httpStream) Write(p []byte) (int, error) { return s.writer.Write(p) }
func (s *httpStream) CloseWrite() error {
	if err := s.writer.Close(); err != nil {
		return err
	}
	if response, ok := s.reader.(*tcpResponse); ok {
		return response.sentFIN()
	}
	return nil
}
func (s *httpStream) Close() error {
	s.cancel()
	_ = s.writer.Close()
	if s.h3 != nil {
		s.h3.CancelRead(0)
		s.h3.CancelWrite(0)
	}
	return s.reader.Close()
}

func requestFor(ctx context.Context, r Remote, o protocol.Open) (*http.Request, error) {
	path := protocol.IPPath
	var err error
	if o.Mode != "ip" {
		path, err = protocol.BuildTargetPath(o.Mode, o.Target)
		if err != nil {
			return nil, err
		}
	}
	proto := "connect-ip"
	method := "CONNECT"
	if o.Mode != "ip" {
		proto = "connect-udp"
		if o.Mode == "tcp" {
			proto = ""
			method = "POST"
		}
	}
	u, err := url.Parse("https://" + r.ServerName + path)
	if err != nil {
		return nil, err
	}
	req := &http.Request{Method: method, URL: u, Host: r.ServerName, Header: make(http.Header), Proto: proto, ContentLength: -1}
	req = req.WithContext(ctx)
	if r.ClientCertificateFile == "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	req.Header.Set("X-VPN-Version", "1")
	if o.Mode == "ip" {
		for _, c := range o.Capabilities {
			if c == protocol.DHCPOptionsCapability {
				req.Header.Set(protocol.DHCPOptionsHeader, "1")
			} else if strings.HasPrefix(c, mdns.CapabilityPrefix) {
				req.Header.Set("X-VPN-MDNS", c)
			}
		}
	}
	req.Header.Set("X-VPN-MTU", strconv.Itoa(o.MTU))
	if o.Mode != "tcp" {
		req.Header.Set("Capsule-Protocol", "?1")
	} else {
		req.Header.Set("Content-Type", protocol.TCPContentType)
		req.Header.Set(protocol.TCPFramingHeader, protocol.TCPFramingLength16)
	}
	return req, nil
}
func openHTTP(ctx context.Context, c *connection, r Remote, o protocol.Open) (*httpStream, protocol.Reply, error) {
	life, cancel := context.WithCancel(ctx)
	context.AfterFunc(life, func() { _ = c.close() })
	req, err := requestFor(life, r, o)
	if err != nil {
		cancel()
		return nil, protocol.Reply{}, err
	}
	s := &httpStream{cancel: cancel}
	ok := false
	defer func() {
		if !ok {
			cancel()
			if s.writer != nil {
				_ = s.writer.Close()
			}
			if s.reader != nil {
				_ = s.reader.Close()
			}
		}
	}()
	// The timer cancels only a stalled handshake and is stopped before return.
	timer := time.AfterFunc(time.Duration(r.DialTimeoutMS)*time.Millisecond, cancel)
	defer timer.Stop()
	var resp *http.Response
	if c.protocol == "h3" {
		s.h3 = c.h3
		s.writer = s.h3
		// SendRequestHeader writes only the headers. A nil Body makes
		// quic-go advertise Content-Length: 0 for our streaming POST.
		req.Body = http.NoBody
		if err = s.h3.SendRequestHeader(req); err == nil {
			resp, err = s.h3.ReadResponse()
		}
	} else {
		resp, s.writer, err = c.h2.open(req)
	}
	if err != nil {
		return nil, protocol.Reply{}, c.failure(err)
	}
	s.reader = resp.Body
	if resp.StatusCode != http.StatusOK && resp.Header.Get("X-VPN-Error") == "lease_unavailable" {
		return nil, protocol.Reply{}, &protocol.RemoteError{Code: "lease_unavailable", Message: "DHCPv4 lease unavailable"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, protocol.Reply{}, &protocol.RemoteError{Code: "http_" + strconv.Itoa(resp.StatusCode), Message: resp.Status}
	}
	if o.Mode != "tcp" && c.protocol == "h3" && resp.Header.Get("X-VPN-Datagrams") != "on" {
		return nil, protocol.Reply{}, errors.New("HTTP/3 peer did not select DATAGRAM; refusing an implicit reliable fallback")
	}
	reply, err := protocol.DecodeConfig(resp.Header.Get(protocol.ConfigHeader))
	if err != nil {
		return nil, reply, err
	}
	if err = protocol.ValidateHTTPReply(o, reply); err != nil {
		return nil, reply, err
	}
	if o.Mode == "tcp" {
		switch resp.Header.Get(protocol.TCPFramingHeader) {
		case protocol.TCPFramingLength16:
			s.reader = &tcpResponse{ReadCloser: resp.Body, cancel: cancel}
		case "": // Older gateways send raw TCP bytes.
		default:
			return nil, reply, errors.New("unsupported TCP response framing")
		}
	}
	ok = true
	return s, reply, nil
}

// DialTCP opens a reliable TCP proxy stream. It does not represent an L3 VPN.
func DialTCP(ctx context.Context, remote Remote, target string) (net.Conn, error) {
	o := protocol.Open{Version: protocol.Version, Mode: "tcp", Target: target}
	if err := o.Validate(); err != nil {
		return nil, err
	}
	r, tc, err := remote.prepare()
	if err != nil {
		return nil, &remoteConfigurationError{err: err}
	}
	o.Token = r.Token
	c, err := connect(ctx, r, tc, o.Mode)
	if err != nil {
		return nil, err
	}
	var stream io.ReadWriteCloser
	if c.protocol == "quic" {
		_, err = openNative(ctx, c.native, r, o)
		if err == nil {
			stream = c.native
		}
	} else {
		var hs *httpStream
		hs, _, err = openHTTP(ctx, c, r, o)
		if err == nil {
			stream = hs
		}
	}
	if err != nil {
		_ = c.close()
		if stream != nil {
			_ = stream.Close()
		}
		return nil, err
	}
	life, cancel := context.WithCancel(ctx)
	result := &streamConn{stream: stream, conn: c, cancel: cancel}
	go func() { <-life.Done(); _ = result.Close() }()
	return result, nil
}

type streamConn struct {
	stream io.ReadWriteCloser
	conn   *connection
	cancel context.CancelFunc
	once   sync.Once
}

func (c *streamConn) Read(p []byte) (int, error)  { return c.stream.Read(p) }
func (c *streamConn) Write(p []byte) (int, error) { return c.stream.Write(p) }
func (c *streamConn) Close() error {
	c.once.Do(func() { c.cancel(); _ = c.conn.close(); _ = c.stream.Close() })
	return nil
}
func (c *streamConn) CloseWrite() error {
	if s, ok := c.stream.(interface{ CloseWrite() error }); ok {
		return s.CloseWrite()
	}
	return c.stream.Close()
}
func (c *streamConn) LocalAddr() net.Addr {
	if c.conn.q != nil {
		return c.conn.q.LocalAddr()
	}
	return c.conn.tcp.LocalAddr()
}
func (c *streamConn) RemoteAddr() net.Addr {
	if c.conn.q != nil {
		return c.conn.q.RemoteAddr()
	}
	return c.conn.tcp.RemoteAddr()
}
func (c *streamConn) SetDeadline(t time.Time) error {
	if s, ok := c.stream.(*httpStream); ok && s.h3 != nil {
		return s.h3.SetDeadline(t)
	}
	if s, ok := c.stream.(interface{ SetDeadline(time.Time) error }); ok {
		return s.SetDeadline(t)
	}
	return c.conn.tcp.SetDeadline(t)
}
func (c *streamConn) SetReadDeadline(t time.Time) error {
	if s, ok := c.stream.(*httpStream); ok && s.h3 != nil {
		return s.h3.SetReadDeadline(t)
	}
	if s, ok := c.stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		return s.SetReadDeadline(t)
	}
	return c.conn.tcp.SetReadDeadline(t)
}
func (c *streamConn) SetWriteDeadline(t time.Time) error {
	if s, ok := c.stream.(*httpStream); ok && s.h3 != nil {
		return s.h3.SetWriteDeadline(t)
	}
	if s, ok := c.stream.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return s.SetWriteDeadline(t)
	}
	return c.conn.tcp.SetWriteDeadline(t)
}
