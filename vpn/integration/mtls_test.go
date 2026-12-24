package integration_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type mtlsEndpoint struct {
	Address    string
	Engine     *server.Engine
	Config     server.Config
	opened     atomic.Int32
	mu         sync.Mutex
	handshakes map[string]int
}

func newMTLSEndpoint(t *testing.T, p *mtlsPKI, change func(*server.Config)) *mtlsEndpoint {
	t.Helper()
	ep := &mtlsEndpoint{handshakes: make(map[string]int)}
	ep.Config = server.Config{
		ServerNames: []string{"vpn.test", "alias.vpn.test"}, AuthMode: "mtls", ClientCAFile: p.CAFile,
		Identities: map[string]server.Identity{
			"alice": {ClientDNSName: "alice.nodes.test", Modes: []string{"ip", "tcp", "udp"}, Addresses: []string{"10.77.0.2/32"}, Routes: []string{"10.10.1.0/24"}, AllowedCIDRs: []string{"10.10.1.0/24", "127.0.0.1/32"}, AllowedPorts: []uint16{12345}},
			"bob":   {ClientDNSName: "bob.nodes.test", Modes: []string{"ip", "tcp", "udp"}, Addresses: []string{"10.77.0.3/32"}, Routes: []string{"10.10.2.0/24"}, AllowedCIDRs: []string{"10.10.2.0/24", "127.0.0.1/32"}, AllowedPorts: []uint16{23456}},
		},
	}
	if change != nil {
		change(&ep.Config)
	}
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{p.Server.TLS}, MinVersion: tls.VersionTLS13,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			ep.mu.Lock()
			for _, alpn := range hello.SupportedProtos {
				ep.handshakes[alpn]++
			}
			ep.mu.Unlock()
			return nil, nil
		},
	}
	var err error
	ep.Engine, err = server.New(ep.Config, serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	ep.Engine.BackendFactory = func(ctx context.Context, identity string, config device.Config) (device.PacketConn, error) {
		ep.opened.Add(1)
		return echoIPBackend(ctx, identity, config)
	}
	h2 := httptest.NewUnstartedServer(ep.Engine)
	h2.EnableHTTP2 = true
	h2.Config.ConnContext = server.HTTPConnContext
	h2.TLS = serverTLS.Clone()
	h2.TLS.ClientAuth, h2.TLS.ClientCAs = tls.VerifyClientCertIfGiven, p.CAPool
	h2.StartTLS()
	ep.Address = h2.Listener.Addr().String()
	pc, err := net.ListenPacket("udp", ep.Address)
	if err != nil {
		_ = ep.Engine.Close()
		h2.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = ep.Engine.ServeQUIC(pc, nil) }()
	t.Cleanup(func() {
		_ = ep.Engine.Close()
		_ = pc.Close()
		h2.Close()
		<-done
	})
	return ep
}

func (e *mtlsEndpoint) handshakeCounts() map[string]int {
	e.mu.Lock()
	defer e.mu.Unlock()
	result := make(map[string]int, len(e.handshakes))
	for k, v := range e.handshakes {
		result[k] = v
	}
	return result
}

func mtlsRemote(address string, p *mtlsPKI, cert mtlsCertificate, transports ...string) client.Remote {
	return client.Remote{
		Address: address, ServerName: "vpn.test", CAFile: p.Server.CertFile,
		ClientCertificateFile: cert.CertFile, ClientKeyFile: cert.KeyFile,
		Protocols: transports, DialTimeoutMS: 2000,
	}
}

func mtlsIPPacket(t *testing.T, source, target string, port uint16, marker byte) []byte {
	t.Helper()
	packet, err := protocol.UpdateIPAddresses(ipv4Packet(64), netip.MustParseAddr(source), netip.MustParseAddr(target))
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(packet[22:24], port)
	packet[63] = marker
	return packet
}

func mtlsCheckIP(t *testing.T, ctx context.Context, session client.PacketSession, source, target string, port uint16, marker byte) {
	t.Helper()
	if err := session.WritePacket(ctx, mtlsIPPacket(t, source, target, port, marker)); err != nil {
		t.Fatal(err)
	}
	packet, err := session.ReadPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := protocol.ParseIPPacket(packet)
	if err != nil || ip.SrcIP.String() != target || ip.DstIP.String() != source || packet[len(packet)-1] != marker {
		t.Fatalf("node received wrong packet: ip=%+v marker=%d error=%v", ip, packet[len(packet)-1], err)
	}
}

// Keep both nodes active while checking their grants and request failures.
func dialMTLSNodePair(t *testing.T, ctx context.Context, address string, p *mtlsPKI, profile, mode string, targets [2]string) [2]client.PacketSession {
	t.Helper()
	var sessions [2]client.PacketSession
	var errs [2]error
	var wg sync.WaitGroup
	for n, cert := range []mtlsCertificate{p.Alice, p.Bob} {
		wg.Go(func() {
			sessions[n], errs[n] = client.DialPacket(ctx, mtlsRemote(address, p, cert, profile), mode, targets[n], 1280)
		})
	}
	wg.Wait()
	for _, session := range sessions {
		if session != nil {
			t.Cleanup(func() { _ = session.Close() })
		}
	}
	for n, err := range errs {
		if err != nil {
			t.Fatalf("node %d %s %s: %v", n, profile, mode, err)
		}
	}
	if sessions[0].Info().SessionID == sessions[1].Info().SessionID {
		t.Fatal("nodes shared a session identity")
	}
	return sessions
}

func TestMTLSConcurrentNodesKeepIndependentAddressesAndACLs(t *testing.T) {
	pki := newMTLSPKI(t)
	for _, transport := range []string{"h2", "h3", "quic"} {
		t.Run(transport, func(t *testing.T) {
			ep := newMTLSEndpoint(t, pki, nil)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			nodes := []struct {
				source, target, other string
				port                  uint16
			}{
				{"10.77.0.2", "10.10.1.1", "10.10.2.1", 12345},
				{"10.77.0.3", "10.10.2.1", "10.10.1.1", 23456},
			}
			sessions := dialMTLSNodePair(t, ctx, ep.Address, pki, transport, "ip", [2]string{})
			for n, session := range sessions {
				info := session.Info()
				if len(info.Addresses) != 1 || info.Addresses[0] != nodes[n].source+"/32" || len(info.Routes) != 1 || info.Routes[0] != netip.MustParsePrefix(nodes[n].target+"/24").Masked().String() {
					t.Fatalf("node %d received another identity's grant: %+v", n, info)
				}
			}
			for n, node := range nodes {
				s := sessions[n]
				mtlsCheckIP(t, ctx, s, node.source, node.target, node.port, byte(n+1))
				// A forbidden packet must disappear while the same association
				// remains usable. The next authorized echo detects any leak.
				for _, packet := range [][]byte{
					mtlsIPPacket(t, nodes[1-n].source, node.target, node.port, 50),
					mtlsIPPacket(t, node.source, node.other, node.port, 51),
					mtlsIPPacket(t, node.source, node.target, nodes[1-n].port, 52),
				} {
					if err := s.WritePacket(ctx, packet); err != nil {
						t.Fatal(err)
					}
					dropCtx, stop := context.WithTimeout(ctx, 50*time.Millisecond)
					leaked, err := s.ReadPacket(dropCtx)
					stop()
					if !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("forbidden packet was forwarded or ended the session: %x %v", leaked, err)
					}
				}
				mtlsCheckIP(t, ctx, s, node.source, node.target, node.port, byte(n+10))
			}
			// A trusted but unmapped certificate must neither establish nor
			// replace Alice's working session.
			before := ep.opened.Load()
			bad := mtlsRemote(ep.Address, pki, pki.Unknown, transport)
			if s, err := client.DialPacket(ctx, bad, "ip", "", 1280); err == nil {
				s.Close()
				t.Fatal("unmapped client established a session")
			}
			if ep.opened.Load() != before {
				t.Fatal("failed admission opened an IP backend")
			}
			for n, node := range nodes {
				mtlsCheckIP(t, ctx, sessions[n], node.source, node.target, node.port, byte(n+20))
			}
		})
	}
}

func TestMTLSModeAndFlowLimitsPerIdentity(t *testing.T) {
	p := newMTLSPKI(t)
	for _, profile := range []string{"h2", "h3", "quic"} {
		t.Run(profile, func(t *testing.T) {
			ep := newMTLSEndpoint(t, p, func(cfg *server.Config) {
				for name, id := range cfg.Identities {
					id.Modes, id.AllowedPorts, id.MaxFlows = []string{"udp"}, nil, 1
					cfg.Identities[name] = id
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			remote := mtlsRemote(ep.Address, p, p.Alice, profile)
			denied := func(err error) {
				t.Helper()
				var refusal *protocol.RemoteError
				if !errors.As(err, &refusal) || (profile != "quic" && refusal.Code != "http_403") {
					t.Fatalf("expected an authenticated policy denial, got %v", err)
				}
			}
			_, err := client.DialTCP(ctx, remote, tcpEcho(t))
			denied(err)
			target := udpEcho(t)
			sessions := dialMTLSNodePair(t, ctx, ep.Address, p, profile, "udp", [2]string{target, target})
			_, err = client.DialPacket(ctx, remote, "udp", target, 1280)
			denied(err)
			checkMTLSUDP(t, ctx, sessions[0], "first flow")
			checkMTLSUDP(t, ctx, sessions[1], "independent quota")
		})
	}
}

type vpnHTTPResult struct {
	status int
	header http.Header
	body   string
}

// A small framing client lets the same handshake assertions cover actual
// Extended CONNECT on Go versions whose generic HTTP API rejects :protocol.
func vpnH2Request(ctx context.Context, address string, cfg *tls.Config, method, path, authority, proto string, headers http.Header) (vpnHTTPResult, error) {
	var result vpnHTTPResult
	cfg = cfg.Clone()
	cfg.NextProtos = []string{"h2"}
	conn, err := (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", address)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		return result, err
	}
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	framer.MaxHeaderListSize = 32 << 10
	if err := framer.WriteSettings(http2.Setting{ID: http2.SettingEnablePush, Val: 0}); err != nil {
		return result, err
	}
	initial, err := framer.ReadFrame()
	if err != nil {
		return result, err
	}
	settings, ok := initial.(*http2.SettingsFrame)
	if !ok {
		return result, fmt.Errorf("first H2 frame is %T", initial)
	}
	if proto != "" {
		if enabled, _ := settings.Value(http2.SettingEnableConnectProtocol); enabled != 1 {
			return result, errors.New("H2 peer has not enabled Extended CONNECT")
		}
	}
	if err := framer.WriteSettingsAck(); err != nil {
		return result, err
	}
	fields := []hpack.HeaderField{
		{Name: ":method", Value: method}, {Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: authority}, {Name: ":path", Value: path},
	}
	if proto != "" {
		fields = append(fields, hpack.HeaderField{Name: ":protocol", Value: proto})
	}
	for name, values := range headers {
		for _, value := range values {
			fields = append(fields, hpack.HeaderField{Name: strings.ToLower(name), Value: value})
		}
	}
	var block bytes.Buffer
	encoder := hpack.NewEncoder(&block)
	for _, field := range fields {
		if err := encoder.WriteField(field); err != nil {
			return result, err
		}
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: true}); err != nil {
		return result, err
	}
	result.header = make(http.Header)
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return result, err
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				if err := framer.WriteSettingsAck(); err != nil {
					return result, err
				}
			}
		case *http2.MetaHeadersFrame:
			result.status, _ = strconv.Atoi(f.PseudoValue("status"))
			for _, field := range f.RegularFields() {
				result.header.Add(field.Name, field.Value)
			}
			if f.StreamEnded() {
				return result, nil
			}
		case *http2.DataFrame:
			result.body += string(f.Data())
			if len(result.body) > 32<<10 {
				return result, errors.New("response exceeds test bound")
			}
			if f.StreamEnded() {
				return result, nil
			}
		case *http2.RSTStreamFrame:
			return result, fmt.Errorf("H2 stream reset: %v", f.ErrCode)
		case *http2.GoAwayFrame:
			return result, fmt.Errorf("H2 connection closed: %v", f.ErrCode)
		}
	}
}

func vpnHTTPRequest(ctx context.Context, transport, address string, cfg *tls.Config, method, path, authority, proto string, headers http.Header) (vpnHTTPResult, error) {
	if transport == "h2" {
		return vpnH2Request(ctx, address, cfg, method, path, authority, proto, headers)
	}
	tr := &http3.Transport{TLSClientConfig: cfg}
	defer tr.Close()
	req, err := http.NewRequestWithContext(ctx, method, "https://"+address+path, http.NoBody)
	if err != nil {
		return vpnHTTPResult{}, err
	}
	req.Host, req.Proto = authority, proto
	req.Header = headers.Clone()
	response, err := tr.RoundTrip(req)
	if err != nil {
		return vpnHTTPResult{}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 32<<10))
	return vpnHTTPResult{response.StatusCode, response.Header, string(body)}, err
}

func requirePlainHTTP400(t *testing.T, result vpnHTTPResult, err error) {
	t.Helper()
	if err != nil || result.status != http.StatusBadRequest || result.body != "Bad Request\n" || result.header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("admission response status=%d body=%q headers=%v error=%v", result.status, result.body, result.header, err)
	}
	for name := range result.header {
		if strings.HasPrefix(strings.ToLower(name), "x-vpn-") || strings.EqualFold(name, "WWW-Authenticate") {
			t.Fatalf("admission failure disclosed a VPN header: %s", name)
		}
	}
}

func TestMTLSHTTPAdmissionBeforeDiscoveryAndEveryFlow(t *testing.T) {
	pki := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, pki, nil)
	tcpPath, _ := protocol.TCPPath("127.0.0.1:9")
	udpPath, _ := protocol.UDPPath("127.0.0.1:9")
	requests := []struct{ method, path, proto string }{
		{http.MethodGet, "/.well-known/vpn", ""},
		{http.MethodPost, tcpPath, ""},
		{http.MethodConnect, protocol.IPPath, "connect-ip"},
		{http.MethodConnect, udpPath, "connect-udp"},
	}
	for _, transport := range []string{"h2", "h3"} {
		for _, node := range []struct {
			name string
			cert *mtlsCertificate
		}{
			{"missing", nil}, {"unknown", &pki.Unknown}, {"ambiguous", &pki.Ambiguous},
			{"common-name-only", &pki.CommonNameOnly}, {"no-explicit-usage", &pki.NoUsage},
			{"any-usage", &pki.AnyUsage}, {"ca-leaf", &pki.CA},
		} {
			t.Run(transport+"/"+node.name, func(t *testing.T) {
				for _, request := range requests {
					ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
					headers := http.Header{
						"Capsule-Protocol": {"?1"}, "Content-Type": {protocol.TCPContentType},
					}
					result, err := vpnHTTPRequest(ctx, transport, ep.Address, pki.clientTLS(node.cert), request.method, request.path, "vpn.test", request.proto, headers)
					cancel()
					requirePlainHTTP400(t, result, err)
				}
			})
		}
	}
	if ep.opened.Load() != 0 {
		t.Fatal("failed HTTP admission opened a backend")
	}
}

func TestMTLSInvalidCertificatesFailAtTLS(t *testing.T) {
	pki := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, pki, nil)
	incomplete := pki.Bob
	incomplete.TLS.Certificate = incomplete.TLS.Certificate[:1]
	for _, transport := range []string{"h2", "h3", "quic"} {
		for _, node := range []struct {
			name string
			cert *mtlsCertificate
		}{{"wrong-ca", &pki.Foreign}, {"expired", &pki.Expired}, {"wrong-usage", &pki.WrongUsage}, {"missing-intermediate", &incomplete}} {
			t.Run(transport+"/"+node.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				if transport == "quic" {
					err := mtlsNativeAdmission(ctx, ep.Address, pki.clientTLS(node.cert), "")
					var crypto *quic.TransportError
					if !errors.As(err, &crypto) || crypto.ErrorCode < 0x100 || crypto.ErrorCode > 0x1ff {
						t.Fatalf("expected remote QUIC TLS error, got %T %v", err, err)
					}
				} else {
					result, err := vpnHTTPRequest(ctx, transport, ep.Address, pki.clientTLS(node.cert), http.MethodGet, "/.well-known/vpn", "vpn.test", "", make(http.Header))
					if err == nil || result.status != 0 || errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("invalid certificate reached HTTP or timed out: %+v %v", result, err)
					}
				}
			})
		}
	}
	if ep.opened.Load() != 0 {
		t.Fatal("TLS-rejected certificate opened a backend")
	}
}

func mtlsNativeAdmission(ctx context.Context, address string, cfg *tls.Config, token string) error {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{protocol.ALPN}
	conn, err := quic.DialAddr(ctx, address, cfg, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400})
	if err != nil {
		return err
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	if err := protocol.WriteControl(stream, protocol.Open{Version: protocol.Version, Mode: "ip", Token: token, MTU: 1280}); err != nil {
		return err
	}
	var reply protocol.Reply
	if err := protocol.ReadControl(stream, &reply); err != nil {
		return err
	}
	return fmt.Errorf("unexpected native response: %+v", reply)
}

func TestMTLSNativeAdmissionRequiresMappedClientCertificate(t *testing.T) {
	pki := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, pki, nil)
	for _, node := range []struct {
		name string
		cert *mtlsCertificate
	}{
		{"missing", nil}, {"unknown", &pki.Unknown}, {"ambiguous", &pki.Ambiguous},
		{"common-name-only", &pki.CommonNameOnly}, {"no-explicit-usage", &pki.NoUsage},
		{"any-usage", &pki.AnyUsage}, {"ca-leaf", &pki.CA},
	} {
		t.Run(node.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			err := mtlsNativeAdmission(ctx, ep.Address, pki.clientTLS(node.cert), "")
			var application *quic.ApplicationError
			if !errors.As(err, &application) || application.ErrorCode != protocol.NativeAuthenticationFailed {
				t.Fatalf("native admission did not close the connection: %T %v", err, err)
			}
		})
	}
	if ep.opened.Load() != 0 {
		t.Fatal("native admission failure opened a backend")
	}
}

func TestMTLSSNIAndAuthorityMustAgree(t *testing.T) {
	pki := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, pki, nil)
	for _, transport := range []string{"h2", "h3"} {
		for _, authority := range []string{"alias.vpn.test", "site.test"} {
			t.Run(transport+"/"+authority, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				result, err := vpnHTTPRequest(ctx, transport, ep.Address, pki.clientTLS(&pki.Alice), http.MethodGet, "/.well-known/vpn", authority, "", make(http.Header))
				requirePlainHTTP400(t, result, err)
			})
		}
	}
	for _, transport := range []string{"h2", "h3", "quic"} {
		t.Run(transport+"/wrong-sni", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			cfg := pki.clientTLS(&pki.Alice)
			cfg.ServerName = "site.test"
			if transport == "quic" {
				err := mtlsNativeAdmission(ctx, ep.Address, cfg, "")
				var crypto *quic.TransportError
				if !errors.As(err, &crypto) || crypto.ErrorCode < 0x100 || crypto.ErrorCode > 0x1ff {
					t.Fatalf("wrong QUIC SNI did not fail TLS: %v", err)
				}
				return
			}
			result, err := vpnHTTPRequest(ctx, transport, ep.Address, cfg, http.MethodGet, "/.well-known/vpn", "vpn.test", "", make(http.Header))
			if transport == "h2" {
				requirePlainHTTP400(t, result, err)
			} else if err == nil || result.status != 0 {
				t.Fatalf("wrong H3 SNI did not fail TLS: %+v %v", result, err)
			}
		})
	}
}

func TestMTLSBlockedUDPFallsBackToAuthenticatedH2(t *testing.T) {
	p := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, p, nil)
	// Expose the same policy on a TCP-only listener. Hold its UDP port
	// without responding so both QUIC attempts time out before TLS.
	h2 := httptest.NewUnstartedServer(ep.Engine)
	h2.EnableHTTP2 = true
	h2.Config.ConnContext = server.HTTPConnContext
	h2.TLS = &tls.Config{
		Certificates: []tls.Certificate{p.Server.TLS}, MinVersion: tls.VersionTLS13,
		ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: p.CAPool,
	}
	h2.StartTLS()
	defer h2.Close()
	address := h2.Listener.Addr().String()
	blocked, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()

	remote := mtlsRemote(address, p, p.Alice, "h3", "quic", "h2")
	remote.DialTimeoutMS = 400
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s, err := client.DialPacket(ctx, remote, "ip", "", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Protocol() != "h2-capsule" || len(s.Info().Addresses) != 1 || s.Info().Addresses[0] != "10.77.0.2/32" {
		t.Fatalf("fallback lost the node's H2 grant: %s, %v", s.Protocol(), s.Info().Addresses)
	}
	mtlsCheckIP(t, ctx, s, "10.77.0.2", "10.10.1.1", 12345, 1)
}

func TestMTLSFailuresDoNotFallBackOrPromoteDirect(t *testing.T) {
	pki := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, pki, nil)
	for _, first := range []string{"quic", "h3", "h2"} {
		for _, node := range []struct {
			name string
			cert mtlsCertificate
		}{{"unmapped", pki.Unknown}, {"tls-rejected", pki.Foreign}} {
			t.Run(first+"/"+node.name, func(t *testing.T) {
				order := []string{first}
				for _, candidate := range []string{"quic", "h3", "h2"} {
					if candidate != first {
						order = append(order, candidate)
					}
				}
				remote := mtlsRemote(ep.Address, pki, node.cert, order...)
				core, err := client.New(client.Config{
					Outbounds:       map[string]client.Remote{"edge": remote},
					Groups:          map[string]client.Group{"auto": {Type: "fallback", Members: []string{"edge", "direct"}}},
					DefaultOutbound: "auto",
				})
				if err != nil {
					t.Fatal(err)
				}
				defer core.Close()
				target := tcpEcho(t)
				for attempt := 0; attempt < 2; attempt++ {
					before := ep.handshakeCounts()
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					conn, err := core.DialContext(ctx, "tcp", target, "socks")
					cancel()
					if conn != nil {
						conn.Close()
						t.Fatal("authentication failure promoted direct access")
					}
					var retryable *client.BeforeOpenError
					if err == nil || errors.As(err, &retryable) {
						t.Fatalf("authentication was treated as retryable: %T %v", err, err)
					}
					after := ep.handshakeCounts()
					for _, candidate := range []string{"quic", "h3", "h2"} {
						alpn := candidate
						if alpn == "quic" {
							alpn = protocol.ALPN
						}
						want := 0
						if candidate == first {
							want = 1
						}
						if got := after[alpn] - before[alpn]; got != want {
							t.Fatalf("attempt %d tried %s %d times, want %d", attempt+1, candidate, got, want)
						}
					}
				}
			})
		}
	}
}

func TestMTLSRejectsTokenAndForgedIdentityHeaders(t *testing.T) {
	pki := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, pki, nil)
	for _, transport := range []string{"h2", "h3", "quic"} {
		for _, node := range []struct {
			name  string
			cert  *mtlsCertificate
			token bool
		}{
			{"token-only", nil, true}, {"mixed-certificate-token", &pki.Alice, true},
			{"unknown-certificate-token", &pki.Unknown, true}, {"forged-headers-only", nil, false},
		} {
			t.Run(transport+"/"+node.name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				token := ""
				if node.token {
					token = testToken
				}
				if transport == "quic" {
					err := mtlsNativeAdmission(ctx, ep.Address, pki.clientTLS(node.cert), token)
					var application *quic.ApplicationError
					if !errors.As(err, &application) || application.ErrorCode != protocol.NativeAuthenticationFailed {
						t.Fatalf("native Token bypassed certificate admission: %v", err)
					}
					return
				}
				headers := http.Header{"X-VPN-Identity": {"bob"}, "X-Forwarded-Client-Cert": {"bob.nodes.test"}}
				if token != "" {
					headers.Set("Authorization", "Bearer "+token)
				}
				result, err := vpnHTTPRequest(ctx, transport, ep.Address, pki.clientTLS(node.cert), http.MethodGet, "/.well-known/vpn", "vpn.test", "", headers)
				requirePlainHTTP400(t, result, err)
			})
		}
	}
	if ep.opened.Load() != 0 {
		t.Fatal("mixed credentials opened an IP backend")
	}
}

func TestMTLSMissingSNICannotReachVPN(t *testing.T) {
	pki := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, pki, nil)
	for _, transport := range []string{"h2", "h3", "quic"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			cfg := pki.clientTLS(&pki.Alice)
			// Go omits IP literals from SNI and still verifies the IP SAN.
			cfg.ServerName = "127.0.0.1"
			if transport == "quic" {
				err := mtlsNativeAdmission(ctx, ep.Address, cfg, "")
				var crypto *quic.TransportError
				if !errors.As(err, &crypto) || crypto.ErrorCode < 0x100 || crypto.ErrorCode > 0x1ff {
					t.Fatalf("missing QUIC SNI did not fail TLS: %v", err)
				}
				return
			}
			result, err := vpnHTTPRequest(ctx, transport, ep.Address, cfg, http.MethodGet, "/.well-known/vpn", "vpn.test", "", make(http.Header))
			if transport == "h2" {
				requirePlainHTTP400(t, result, err)
			} else if err == nil || result.status != 0 {
				t.Fatalf("missing H3 SNI did not fail TLS: %+v %v", result, err)
			}
		})
	}
}

func TestMTLSTCPAndUDPPreserveNodeDestinationACLs(t *testing.T) {
	pki := newMTLSPKI(t)
	seenPorts := make(map[string]bool)
	distinctTarget := func(echo func(*testing.T) string) string {
		for range 10 {
			target := echo(t)
			_, port, _ := net.SplitHostPort(target)
			if !seenPorts[port] {
				seenPorts[port] = true
				return target
			}
		}
		t.Fatal("could not allocate distinct TCP and UDP target ports")
		return ""
	}
	targets := []struct{ tcp, udp string }{{distinctTarget(tcpEcho), distinctTarget(udpEcho)}, {distinctTarget(tcpEcho), distinctTarget(udpEcho)}}
	ep := newMTLSEndpoint(t, pki, func(cfg *server.Config) {
		for n, name := range []string{"alice", "bob"} {
			identity := cfg.Identities[name]
			identity.AllowedPorts = nil
			for _, target := range []string{targets[n].tcp, targets[n].udp} {
				_, rawPort, err := net.SplitHostPort(target)
				if err != nil {
					t.Fatal(err)
				}
				port, _ := strconv.ParseUint(rawPort, 10, 16)
				identity.AllowedPorts = append(identity.AllowedPorts, uint16(port))
			}
			cfg.Identities[name] = identity
		}
	})
	for _, transport := range []string{"h2", "h3", "quic"} {
		for n, certificate := range []mtlsCertificate{pki.Alice, pki.Bob} {
			t.Run(fmt.Sprintf("%s/node-%d", transport, n), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				remote := mtlsRemote(ep.Address, pki, certificate, transport)
				stream, err := client.DialTCP(ctx, remote, targets[n].tcp)
				if err != nil {
					t.Fatal(err)
				}
				_ = stream.SetDeadline(time.Now().Add(2 * time.Second))
				message := []byte("node certificate TCP")
				if _, err = stream.Write(message); err != nil {
					stream.Close()
					t.Fatal(err)
				}
				got := make([]byte, len(message))
				_, err = io.ReadFull(stream, got)
				stream.Close()
				if err != nil || !bytes.Equal(got, message) {
					t.Fatalf("certificate TCP forwarding failed: %q %v", got, err)
				}
				packet, err := client.DialPacket(ctx, remote, "udp", targets[n].udp, 1280)
				if err != nil {
					t.Fatal(err)
				}
				if err := packet.WritePacket(ctx, message); err != nil {
					packet.Close()
					t.Fatal(err)
				}
				got, err = packet.ReadPacket(ctx)
				packet.Close()
				if err != nil || !bytes.Equal(got, message) {
					t.Fatalf("certificate UDP forwarding failed: %q %v", got, err)
				}
				if transport != "quic" {
					// A valid node cannot switch to the other node's grant by
					// claiming its name in an HTTP header.
					path, _ := protocol.TCPPath(targets[1-n].tcp)
					other := []string{"bob", "alice"}[n]
					headers := http.Header{"Content-Type": {protocol.TCPContentType}, "X-VPN-Identity": {other}, "X-Forwarded-Client-Cert": {other + ".nodes.test"}}
					result, err := vpnHTTPRequest(ctx, transport, ep.Address, pki.clientTLS(&certificate), http.MethodPost, path, "vpn.test", "", headers)
					if err != nil || result.status != http.StatusForbidden {
						t.Fatalf("forged header changed a verified node's grant: %+v %v", result, err)
					}
				}
				for _, mode := range []string{"tcp", "udp"} {
					var err error
					if mode == "tcp" {
						var denied net.Conn
						denied, err = client.DialTCP(ctx, remote, targets[1-n].tcp)
						if denied != nil {
							denied.Close()
						}
					} else {
						var denied client.PacketSession
						denied, err = client.DialPacket(ctx, remote, "udp", targets[1-n].udp, 1280)
						if denied != nil {
							denied.Close()
						}
					}
					var remoteError *protocol.RemoteError
					if !errors.As(err, &remoteError) {
						t.Fatalf("cross-node %s target was accepted or gave no policy denial: %v", mode, err)
					}
					if transport != "quic" && remoteError.Code != "http_403" {
						t.Fatalf("destination ACL denial changed to an admission error: %v", err)
					}
				}
			})
		}
	}
}

// H2 belongs to Caddy. A TLS-verified leaf from its older or broader pool
// must still pass the server's current policy on each stream.
func TestMTLSHTTPConnectionCannotChangeIdentityAcrossReload(t *testing.T) {
	p := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, p, nil)
	tr := &http.Transport{TLSClientConfig: p.clientTLS(&p.Alice), ForceAttemptHTTP2: true}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	discover := func(status, count int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", "https://"+ep.Address+"/.well-known/vpn", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "vpn.test"
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != status || ep.handshakeCounts()["h2"] != count {
			t.Fatalf("H2 got status %d, handshakes %v, want %d on connection %d: %v", resp.StatusCode, ep.handshakeCounts(), status, count, err)
		}
		if status == 400 {
			requirePlainHTTP400(t, vpnHTTPResult{status, resp.Header, string(body)}, err)
		}
	}
	reload := func() {
		t.Helper()
		if err := ep.Engine.Configure(ep.Config, &tls.Config{Certificates: []tls.Certificate{p.Server.TLS}}); err != nil {
			t.Fatal(err)
		}
	}
	discover(200, 1)
	alice, bob := ep.Config.Identities["alice"], ep.Config.Identities["bob"]
	alice.ClientDNSName, bob.ClientDNSName = bob.ClientDNSName, alice.ClientDNSName
	ep.Config.Identities["alice"], ep.Config.Identities["bob"] = alice, bob
	reload()
	discover(400, 1)
	tr.CloseIdleConnections()
	discover(200, 2)

	// Replace only the CA file's contents. Keep a live native association
	// as well as the idle H2 connection across this revocation.
	active, err := client.DialPacket(ctx, mtlsRemote(ep.Address, p, p.Alice, "quic"), "ip", "", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	_, _, otherCA := mtlsCA(t, "replacement")
	if err := os.WriteFile(p.CAFile, otherCA, 0600); err != nil {
		t.Fatal(err)
	}
	reload()
	if _, err := active.ReadPacket(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("CA rotation failed to revoke the existing native association: %v", err)
	}
	discover(400, 2)
	tr.CloseIdleConnections()
	discover(400, 3)
}

func TestMTLSUnverifiedPeerIsNeverAdmitted(t *testing.T) {
	p := newMTLSPKI(t)
	ep := newMTLSEndpoint(t, p, nil)
	h2 := httptest.NewUnstartedServer(ep.Engine)
	h2.EnableHTTP2 = true
	h2.TLS = &tls.Config{
		Certificates: []tls.Certificate{p.Server.TLS}, ClientAuth: tls.RequestClientCert,
		MinVersion: tls.VersionTLS13,
	}
	h2.StartTLS()
	defer h2.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	res, err := vpnHTTPRequest(ctx, "h2", h2.Listener.Addr().String(), p.clientTLS(&p.Alice), "GET", "/.well-known/vpn", "vpn.test", "", http.Header{})
	requirePlainHTTP400(t, res, err)
}
