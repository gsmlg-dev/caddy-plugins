package client

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type clientTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newClientTestCA(t *testing.T) clientTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "VPN client test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(parsed)
	return clientTestCA{cert: parsed, key: key, pool: pool}
}

func (ca clientTestCA) issue(t *testing.T, change func(*x509.Certificate)) (string, string, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{"node.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if change != nil {
		change(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "client.pem"), filepath.Join(dir, "client.key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.cert.Raw})...)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	for path, data := range map[string][]byte{certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, pair
}

func TestRemoteClientCertificateConfiguration(t *testing.T) {
	ca := newClientTestCA(t)
	cert, key, pair := ca.issue(t, nil)
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	remote := testRemote(t, fixture)
	remote.Token, remote.ClientCertificateFile, remote.ClientKeyFile = "", cert, key
	prepared, cfg, err := remote.prepare()
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Token != "" || len(cfg.Certificates) != 1 || len(cfg.Certificates[0].Certificate) != 2 ||
		!bytes.Equal(cfg.Certificates[0].Certificate[0], pair.Certificate[0]) || cfg.InsecureSkipVerify ||
		cfg.ServerName != remote.ServerName || cfg.MinVersion != tls.VersionTLS13 {
		t.Fatal("client certificate changed server verification or lost its chain")
	}
	if _, err := fixture.Certificate().Verify(x509.VerifyOptions{Roots: cfg.RootCAs, DNSName: remote.ServerName}); err != nil {
		t.Fatalf("ca_file stopped trusting the server: %v", err)
	}
	if _, err := ca.cert.Verify(x509.VerifyOptions{Roots: cfg.RootCAs}); err == nil {
		t.Fatal("client certificate chain became a server trust root")
	}
	for _, tc := range []struct {
		name   string
		change func(*Remote)
		want   string
	}{
		{"ip_sni", func(r *Remote) { r.ServerName = "127.0.0.1" }, "DNS server_name"},
		{"wildcard_sni", func(r *Remote) { r.ServerName = "*.example.com" }, "DNS server_name"},
		{"certificate_only", func(r *Remote) { r.ClientKeyFile = "" }, "must be set together"},
		{"key_only", func(r *Remote) { r.ClientCertificateFile = "" }, "must be set together"},
		{"token", func(r *Remote) { r.Token = "test-only-client-token" }, "mutually exclusive"},
		{"token_env", func(r *Remote) { r.TokenEnv = "VPN_CLIENT_UNSET_TOKEN" }, "mutually exclusive"},
		{"missing_certificate", func(r *Remote) { r.ClientCertificateFile += ".missing" }, "VPN client certificate"},
		{"missing_key", func(r *Remote) { r.ClientKeyFile += ".missing" }, "VPN client certificate"},
		{"missing_ca", func(r *Remote) { r.CAFile += ".missing" }, "no such file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := remote
			tc.change(&r)
			if _, _, err := r.prepare(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected configuration error containing %q, got %v", tc.want, err)
			}
		})
	}
	_, otherKey, _ := ca.issue(t, nil)
	remote.ClientKeyFile = otherKey
	if _, _, err := remote.prepare(); err == nil || !strings.Contains(err.Error(), "private key does not match public key") {
		t.Fatalf("mismatched certificate and key accepted: %v", err)
	}
}

func TestCertificateRequestsOmitBearer(t *testing.T) {
	for _, mode := range []string{"ip", "udp", "tcp"} {
		remote := Remote{ServerName: "vpn.test", ClientCertificateFile: "client.pem", Token: "unused-test-only-token"}
		request, err := requestFor(t.Context(), remote, protocol.Open{Mode: mode, Target: "echo.test:53", Version: 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, exists := request.Header["Authorization"]; exists {
			t.Fatalf("%s certificate request sent Authorization", mode)
		}
	}
}

func TestAuthenticationErrorClassification(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		terminal bool
	}{
		{"certificate", x509.CertificateInvalidError{}, true},
		{"local_configuration", &remoteConfigurationError{err: os.ErrNotExist}, true},
		{"quic_client_certificate", tls.AlertError(116), true},
		{"quic_unsupported_alpn", tls.AlertError(120), false},
		{"remote_crypto_certificate", &quic.TransportError{Remote: true, ErrorCode: 0x100 + 42}, true},
		{"remote_crypto_alpn", &quic.TransportError{Remote: true, ErrorCode: 0x100 + 120}, false},
		{"native_admission", &quic.ApplicationError{Remote: true, ErrorCode: protocol.NativeAuthenticationFailed}, true},
		{"native_revocation", &quic.ApplicationError{Remote: true, ErrorCode: 3}, true},
		{"native_local_close", &quic.ApplicationError{ErrorCode: protocol.NativeAuthenticationFailed}, false},
		{"tcp_remote_certificate", &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}, true},
		{"tcp_remote_alpn", &net.OpError{Op: "remote error", Err: errors.New("tls: no application protocol")}, false},
		{"timeout", context.DeadlineExceeded, false},
		{"closed", net.ErrClosed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isAuthenticationError(fmt.Errorf("wrapped: %w", tc.err)); got != tc.terminal {
				t.Fatalf("terminal = %t, want %t", got, tc.terminal)
			}
		})
	}
}

// ClientAuth is enforced by real TLS on TCP and UDP. The handler verifies the
// per-remote certificate and the absence of application-layer credentials.
func TestClientCertificatesAcrossTransports(t *testing.T) {
	ca := newClientTestCA(t)
	cert, key, pair := ca.issue(t, nil)
	for _, transport := range []string{"h2", "h3", "quic"} {
		t.Run(transport, func(t *testing.T) {
			seen := make(chan error, 1)
			checkPeer := func(state *tls.ConnectionState) error {
				if state == nil || len(state.VerifiedChains) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, pair.Certificate[0]) {
					return errors.New("missing verified client certificate")
				}
				return nil
			}
			encoded, err := protocol.EncodeConfig(protocol.Reply{Version: 1, Status: "ok"})
			if err != nil {
				t.Fatal(err)
			}
			fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				err := checkPeer(r.TLS)
				if _, exists := r.Header["Authorization"]; exists {
					err = errors.New("certificate client sent Authorization")
				}
				seen <- err
				w.Header().Set(protocol.ConfigHeader, encoded)
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			fixture.EnableHTTP2 = true
			fixture.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
			fixture.StartTLS()
			defer fixture.Close()
			remote := testRemote(t, fixture)
			remote.Token, remote.ClientCertificateFile, remote.ClientKeyFile = "", cert, key
			remote.Protocols = []string{transport}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if transport != "h2" {
				pc, err := net.ListenPacket("udp", fixture.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer pc.Close()
				if transport == "h3" {
					h3 := &http3.Server{TLSConfig: fixture.TLS.Clone(), Handler: fixture.Config.Handler, EnableDatagrams: true}
					go func() { _ = h3.Serve(pc) }()
					defer h3.Close()
				} else {
					tc := fixture.TLS.Clone()
					tc.NextProtos = []string{protocol.ALPN}
					qt := &quic.Transport{Conn: pc}
					defer qt.Close()
					listener, err := qt.Listen(tc, &quic.Config{EnableDatagrams: true})
					if err != nil {
						t.Fatal(err)
					}
					defer listener.Close()
					go func() {
						conn, err := listener.Accept(ctx)
						if err != nil {
							seen <- err
							return
						}
						defer conn.CloseWithError(0, "")
						state := conn.ConnectionState().TLS
						if err := checkPeer(&state); err != nil {
							seen <- err
							return
						}
						stream, err := conn.AcceptStream(ctx)
						if err != nil {
							seen <- err
							return
						}
						var open protocol.Open
						if err := protocol.ReadControl(stream, &open); err != nil {
							seen <- err
							return
						}
						if open.Token != "" {
							seen <- errors.New("certificate client sent Open.Token")
							return
						}
						seen <- protocol.WriteControl(stream, protocol.Reply{Version: 1, Status: "ok"})
						<-conn.Context().Done()
					}()
				}
			}
			stream, err := DialTCP(ctx, remote, "echo.test:80")
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.Close()
			if err := <-seen; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClientCertificateRejectionDoesNotPromoteDirect(t *testing.T) {
	ca := newClientTestCA(t)
	for _, failure := range []string{"missing", "expired", "wrong_usage", "wrong_ca"} {
		for _, transport := range []string{"h2", "h3", "quic"} {
			t.Run(failure+"/"+transport, func(t *testing.T) {
				var requests atomic.Int32
				fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					requests.Add(1)
					w.WriteHeader(http.StatusForbidden)
				}))
				fixture.Config.ErrorLog = log.New(io.Discard, "", 0)
				fixture.EnableHTTP2 = true
				fixture.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
				fixture.StartTLS()
				defer fixture.Close()
				remote := testRemote(t, fixture)
				remote.Protocols = []string{transport}
				if failure != "missing" {
					issuer := ca
					if failure == "wrong_ca" {
						issuer = newClientTestCA(t)
					}
					remote.ClientCertificateFile, remote.ClientKeyFile, _ = issuer.issue(t, func(c *x509.Certificate) {
						if failure == "expired" {
							c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
						}
						if failure == "wrong_usage" {
							c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
						}
					})
					remote.Token = ""
				}
				if transport != "h2" {
					pc, err := net.ListenPacket("udp", fixture.Listener.Addr().String())
					if err != nil {
						t.Fatal(err)
					}
					defer pc.Close()
					if transport == "h3" {
						h3 := &http3.Server{TLSConfig: fixture.TLS.Clone(), Handler: fixture.Config.Handler, EnableDatagrams: true}
						go func() { _ = h3.Serve(pc) }()
						defer h3.Close()
					} else {
						tc := fixture.TLS.Clone()
						tc.NextProtos = []string{protocol.ALPN}
						qt := &quic.Transport{Conn: pc}
						defer qt.Close()
						listener, err := qt.Listen(tc, &quic.Config{EnableDatagrams: true})
						if err != nil {
							t.Fatal(err)
						}
						defer listener.Close()
						// An invalid certificate never reaches Accept. A valid one
						// would be an authentication regression, reported below.
						go func() {
							if conn, err := listener.Accept(t.Context()); err == nil {
								requests.Add(1)
								_ = conn.CloseWithError(protocol.NativeAuthenticationFailed, "")
							}
						}()
					}
				}
				c, err := New(Config{Outbounds: map[string]Remote{"edge": remote}, Groups: map[string]Group{
					"auto": {Type: "fallback", Members: []string{"edge", "direct"}},
				}, DefaultOutbound: "auto"})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				for attempt := 0; attempt < 2; attempt++ {
					stream, err := c.DialContext(ctx, "tcp", "127.0.0.1:1", "socks")
					if stream != nil {
						_ = stream.Close()
						t.Fatal("client certificate rejection opened a stream")
					}
					var retryable *BeforeOpenError
					if err == nil || !isAuthenticationError(err) || errors.As(err, &retryable) {
						t.Fatalf("certificate rejection must be terminal, got %v", err)
					}
					if selected, err := c.choose("auto"); err != nil || selected != "edge" {
						t.Fatalf("certificate rejection promoted DIRECT: %q, %v", selected, err)
					}
				}
				if requests.Load() != 0 {
					t.Fatal("TLS accepted the invalid or missing client certificate")
				}
			})
		}
	}
}

func TestChangedCredentialFilesDoNotPromoteDirect(t *testing.T) {
	for _, removed := range []string{"client_certificate", "client_key", "server_ca"} {
		t.Run(removed, func(t *testing.T) {
			ca := newClientTestCA(t)
			cert, key, _ := ca.issue(t, nil)
			fixture := httptest.NewTLSServer(nil)
			defer fixture.Close()
			remote := testRemote(t, fixture)
			remote.Token, remote.ClientCertificateFile, remote.ClientKeyFile = "", cert, key
			c, err := New(Config{Outbounds: map[string]Remote{"edge": remote}, Groups: map[string]Group{
				"auto": {Type: "fallback", Members: []string{"edge", "direct"}},
			}, DefaultOutbound: "auto"})
			if err != nil {
				t.Fatal(err)
			}
			path := map[string]string{"client_certificate": cert, "client_key": key, "server_ca": remote.CAFile}[removed]
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			for _, mode := range []string{"tcp", "udp"} {
				var err error
				if mode == "tcp" {
					_, err = c.DialContext(t.Context(), "tcp", "127.0.0.1:1", "socks")
				} else {
					_, err = c.DialUDP(t.Context(), "127.0.0.1:1", "socks")
				}
				if !isAuthenticationError(err) {
					t.Fatalf("credential file error is retryable: %v", err)
				}
				if selected, err := c.choose("auto"); err != nil || selected != "edge" {
					t.Fatalf("credential file error promoted DIRECT: %q, %v", selected, err)
				}
			}
		})
	}
}

func TestCertificateClientRequiresPeerCertificateRequest(t *testing.T) {
	ca := newClientTestCA(t)
	cert, key, _ := ca.issue(t, nil)
	fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("sent an Open to a gateway that never requested a client certificate")
		w.WriteHeader(http.StatusBadRequest)
	}))
	fixture.EnableHTTP2 = true
	fixture.StartTLS()
	defer fixture.Close()
	remote := testRemote(t, fixture)
	remote.Token, remote.ClientCertificateFile, remote.ClientKeyFile = "", cert, key
	listener, err := quic.ListenAddr(remote.Address, &tls.Config{
		Certificates: fixture.TLS.Certificates, NextProtos: []string{protocol.ALPN, "h3"},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, profile := range []string{"h2", "h3", "quic"} {
		t.Run(profile, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			remote.Protocols = []string{profile}
			conn, err := DialTCP(ctx, remote, "echo.test:80")
			var retryable *BeforeOpenError
			if conn != nil || !errors.Is(err, errClientAuth) || errors.As(err, &retryable) {
				t.Fatalf("expected terminal missing CertificateRequest, got %v", err)
			}
		})
	}
}

func TestH2CloseDuringClientAuthenticationIsTerminal(t *testing.T) {
	ca := newClientTestCA(t)
	cert, key, _ := ca.issue(t, nil)
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	remote := testRemote(t, fixture)
	remote.Token, remote.ClientCertificateFile, remote.ClientKeyFile = "", cert, key
	remote.Protocols = []string{"h2", "quic"}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: fixture.TLS.Certificates,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool, NextProtos: []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	remote.Address = listener.Addr().String()
	for _, mode := range []string{"tcp", "udp"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				conn, err := listener.Accept()
				if err == nil {
					err = conn.(*tls.Conn).HandshakeContext(ctx)
					// A lost TLS alert can look exactly like this EOF before SETTINGS.
					_ = conn.Close()
				}
				done <- err
			}()
			var err error
			if mode == "tcp" {
				_, err = DialTCP(ctx, remote, "echo.test:80")
			} else {
				_, err = DialPacket(ctx, remote, mode, "echo.test:53", 1280)
			}
			var retryable *BeforeOpenError
			if !errors.Is(err, errClientAuth) || errors.As(err, &retryable) {
				t.Fatalf("could retry an unconfirmed TLS client identity: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeAdmissionFailureStopsTransportAndGroupFallback(t *testing.T) {
	ca := newClientTestCA(t)
	cert, key, _ := ca.issue(t, nil)
	for _, transport := range []string{"quic", "h3"} {
		t.Run(transport, func(t *testing.T) {
			var fallbacks atomic.Int32
			fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fallbacks.Add(1)
				w.WriteHeader(http.StatusBadRequest)
			}))
			fixture.EnableHTTP2 = true
			fixture.StartTLS()
			defer fixture.Close()
			tc := fixture.TLS.Clone()
			tc.ClientAuth, tc.ClientCAs = tls.RequireAndVerifyClientCert, ca.pool
			tc.NextProtos = []string{protocol.ALPN, "h3"}
			listener, err := quic.ListenAddr(fixture.Listener.Addr().String(), tc, &quic.Config{EnableDatagrams: true})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			go func() {
				for {
					conn, err := listener.Accept(ctx)
					if err != nil {
						return
					}
					_ = conn.CloseWithError(protocol.NativeAuthenticationFailed, "")
				}
			}()
			remote := testRemote(t, fixture)
			remote.Token, remote.ClientCertificateFile, remote.ClientKeyFile = "", cert, key
			remote.Protocols = []string{transport, "h2"}
			c, err := New(Config{Outbounds: map[string]Remote{"edge": remote}, Groups: map[string]Group{
				"auto": {Type: "fallback", Members: []string{"edge", "direct"}},
			}, DefaultOutbound: "auto"})
			if err != nil {
				t.Fatal(err)
			}
			for attempt := 0; attempt < 2; attempt++ {
				stream, err := c.DialContext(ctx, "tcp", "127.0.0.1:1", "socks")
				if stream != nil {
					_ = stream.Close()
					t.Fatal("admission failure opened a stream")
				}
				var retryable *BeforeOpenError
				if !isAuthenticationError(err) || errors.As(err, &retryable) {
					t.Fatalf("admission failure must be terminal: %v", err)
				}
				if chosen, err := c.choose("auto"); err != nil || chosen != "edge" {
					t.Fatalf("admission failure promoted DIRECT: %q, %v", chosen, err)
				}
			}
			if fallbacks.Load() != 0 {
				t.Fatalf("admission failure attempted HTTP/2 fallback %d times", fallbacks.Load())
			}
		})
	}
}

func TestUnsupportedALPNAllowsCertificateTransportFallback(t *testing.T) {
	ca := newClientTestCA(t)
	cert, key, _ := ca.issue(t, nil)
	encoded, err := protocol.EncodeConfig(protocol.Reply{Version: 1, Status: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	fixture := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.ProtoMajor != 3 || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "" {
			t.Error("fallback lost the authenticated HTTP/3 profile")
		}
		w.Header().Set(protocol.ConfigHeader, encoded)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	fixture.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	fixture.StartTLS()
	defer fixture.Close()
	pc, err := net.ListenPacket("udp", fixture.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	h3 := &http3.Server{TLSConfig: fixture.TLS.Clone(), Handler: fixture.Config.Handler, EnableDatagrams: true}
	go func() { _ = h3.Serve(pc) }()
	defer h3.Close()
	remote := testRemote(t, fixture)
	remote.Token, remote.ClientCertificateFile, remote.ClientKeyFile = "", cert, key
	remote.Protocols = []string{"quic", "h3"}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	stream, err := DialTCP(ctx, remote, "echo.test:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.Close()
	if requests.Load() != 1 {
		t.Fatalf("fallback replayed the flow %d times", requests.Load())
	}
}
