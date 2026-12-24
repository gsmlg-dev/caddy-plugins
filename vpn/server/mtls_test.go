package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/dhcp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func testClientCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(10), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "client-ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMTLSConfigurationIsExplicitAndUnambiguous(t *testing.T) {
	ca := testClientCA(t)
	leaf, _ := testTLS(t)
	nonCA := filepath.Join(t.TempDir(), "leaf.crt")
	if err := os.WriteFile(nonCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificates[0].Certificate[0]}), 0600); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.AuthMode = "token"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	alice := cfg.Identities["alice"]
	token := alice.Token
	alice.Token, alice.ClientDNSName = "", "ALICE.nodes.test."
	cfg.Identities["alice"] = alice
	cfg.ClientCAFile, cfg.AuthMode = ca, "mtls"
	cc, err := compile(cfg)
	if err != nil || cc.byClientDNSName["alice.nodes.test"] == nil {
		t.Fatalf("mTLS configuration lost exact DNS grant: %v", err)
	}
	for _, raw := range []string{"", token} {
		if _, err := cc.authenticate(raw); err == nil {
			t.Fatal("mTLS configuration authenticated a bearer")
		}
	}
	for _, tc := range []struct{ name, mode, ca, san, token string }{
		{"unknown-mode", "auto", ca, "node.example", ""},
		{"implicit-mode", "", ca, "node.example", token},
		{"token-with-san", "token", "", "node.example", token},
		{"token-with-ca", "token", ca, "", token},
		{"mtls-with-token", "mtls", ca, "node.example", token},
		{"missing-ca", "mtls", "", "node.example", ""},
		{"unreadable-ca", "mtls", ca + ".missing", "node.example", ""},
		{"empty-ca", "mtls", empty, "node.example", ""},
		{"leaf-trust-anchor", "mtls", nonCA, "node.example", ""},
		{"empty-selector", "mtls", ca, "", ""},
		{"wildcard", "mtls", ca, "*.nodes.test", ""},
		{"ip", "mtls", ca, "127.0.0.1", ""},
		{"port", "mtls", ca, "alice.test:443", ""},
		{"empty-label", "mtls", ca, "alice..test", ""},
		{"invalid-label", "mtls", ca, "-alice.test", ""},
		{"long-label", "mtls", ca, strings.Repeat("a", 64) + ".test", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := testConfig()
			bad.AuthMode, bad.ClientCAFile = tc.mode, tc.ca
			person := bad.Identities["alice"]
			person.ClientDNSName, person.Token = tc.san, tc.token
			bad.Identities["alice"] = person
			if bad.Validate() == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
	bob := alice
	bob.ClientDNSName, bob.Addresses = "alice.nodes.test", []string{"10.77.0.3/32"}
	cfg.Identities["bob"] = bob
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "unique") {
		t.Fatalf("ambiguous identity mapping accepted: %v", err)
	}
}

func TestMTLSRejectionDoesNotReserveIPResources(t *testing.T) {
	cfg := leaseConfig()
	cfg.AuthMode, cfg.ClientCAFile = "mtls", testClientCA(t)
	alice := cfg.Identities["alice"]
	token := alice.Token
	alice.Token, alice.ClientDNSName = "", "alice.nodes.test"
	cfg.Identities["alice"] = alice
	engine, err := New(cfg, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.requestLease = func(context.Context, dhcp.Config, string, string) (*binding, error) {
		t.Error("unauthenticated request tried to acquire a DHCP lease")
		return nil, errors.New("unexpected DHCP")
	}
	for _, auth := range []string{"", "Bearer " + token} {
		req := packetLifecycleRequest(http.NoBody)
		req.Header.Del("Authorization")
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		req.TLS.HandshakeComplete = true
		req.Header.Set("X-VPN-Identity", "alice")
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		if w.Code != 400 || w.Body.String() != "Bad Request\n" || w.Header().Get(protocol.ConfigHeader) != "" {
			t.Fatalf("unexpected rejection %d %q", w.Code, w.Body.String())
		}
	}
	if len(engine.ipLocks) != 0 || len(engine.leases) != 0 || len(engine.flows) != 0 || len(engine.ipSessions) != 0 {
		t.Fatal("failed admission allocated session resources")
	}
}

func TestHTTPAdmissionBindsFirstAuthorizedNode(t *testing.T) {
	cfg := testConfig()
	alice := cfg.Identities["alice"]
	bob := alice
	bob.Token, bob.Addresses = "test-only-bob-token", []string{"10.77.0.3/32"}
	cfg.Identities["bob"] = bob
	engine, err := New(cfg, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	ctx := HTTPConnContext(t.Context(), nil)
	for _, tc := range []struct {
		token string
		want  int
	}{{"unknown", 400}, {alice.Token, 200}, {bob.Token, 400}, {alice.Token, 200}} {
		req := httptest.NewRequestWithContext(ctx, "GET", "https://vpn.test/.well-known/vpn", nil)
		req.ProtoMajor, req.TLS.ServerName = 2, "vpn.test"
		req.Header.Set("Authorization", "Bearer "+tc.token)
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		if w.Code != tc.want || (tc.want == 400 && w.Body.String() != "Bad Request\n") {
			t.Fatalf("got %d %q, want status %d", w.Code, w.Body.String(), tc.want)
		}
	}
}

func TestMTLSPolicyIsAppliedAfterCertificateSelection(t *testing.T) {
	cfg := testConfig()
	cfg.AuthMode, cfg.ClientCAFile = "mtls", testClientCA(t)
	alice := cfg.Identities["alice"]
	alice.Token, alice.ClientDNSName = "", "alice.nodes.test"
	cfg.Identities["alice"] = alice
	selected := &tls.Config{NextProtos: []string{"h2"}}
	e, err := New(cfg, &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return selected, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	hello := &tls.ClientHelloInfo{ServerName: "vpn.test"}
	for _, strict := range []bool{false, true} {
		want := tls.VerifyClientCertIfGiven
		if strict {
			selected.ClientAuth = tls.RequireAndVerifyClientCert
			want = tls.RequireAndVerifyClientCert
		}
		got, err := e.serverTLS().GetConfigForClient(hello)
		if err != nil || got.ClientAuth != want || got.ClientCAs == nil || !got.SessionTicketsDisabled {
			t.Fatalf("TLS selection failed (strict=%t): %v", strict, err)
		}
		if selected.ClientCAs != nil || selected.SessionTicketsDisabled || selected.NextProtos[0] != "h2" {
			t.Fatal("changed a shared HTTP site's TLS configuration")
		}
	}
}
