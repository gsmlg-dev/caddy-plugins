package vpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
)

// A failed reload releases the newer lease first. The Caddy site from the
// surviving generation still uses the original in-memory trust bundle.
func TestAcceptanceMTLSRollbackSamePath(t *testing.T) {
	issue := func(serial int64, name string, parent *x509.Certificate, signer *ecdsa.PrivateKey, usage x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if parent == nil {
			tpl.IsCA = true
			tpl.KeyUsage |= x509.KeyUsageCertSign
			parent, signer = tpl, key
		} else {
			tpl.DNSNames = []string{name}
			tpl.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}
	caA, keyA := issue(1, "Original CA", nil, nil, 0)
	caB, _ := issue(2, "Replacement CA", nil, nil, 0)
	gateway, gatewayKey := issue(3, "vpn.test", caA, keyA, x509.ExtKeyUsageServerAuth)
	device, deviceKey := issue(4, "one.nodes.test", caA, keyA, x509.ExtKeyUsageClientAuth)
	roots := x509.NewCertPool()
	roots.AddCert(caA)
	path := filepath.Join(t.TempDir(), "nodes-ca.pem")
	writeCA := func(ca *x509.Certificate) {
		t.Helper()
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	siteTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{gateway.Raw}, PrivateKey: gatewayKey}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: roots,
	}
	activate := func() *serverLease {
		t.Helper()
		cfg := leaseConfig()
		cfg.AuthMode, cfg.ClientCAFile = "mtls", path
		node := cfg.Identities["one"]
		node.Token, node.ClientDNSName = "", "one.nodes.test"
		cfg.Identities["one"] = node
		l, err := acquireServer(t.Name(), cfg, siteTLS.Clone())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.release() })
		if err := l.activate(); err != nil {
			t.Fatal(err)
		}
		return l
	}
	writeCA(caA)
	old := activate()
	site := httptest.NewUnstartedServer(old.runtime.engine)
	site.Config.ConnContext = server.HTTPConnContext
	site.EnableHTTP2 = true
	site.TLS = siteTLS.Clone()
	site.StartTLS()
	defer site.Close()
	discover := func(stage string, want int) {
		t.Helper()
		// Use a fresh TCP connection and TLS handshake after every state change.
		tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{
			ServerName: "vpn.test", RootCAs: roots,
			Certificates: []tls.Certificate{{Certificate: [][]byte{device.Raw}, PrivateKey: deviceKey}},
		}}
		defer tr.CloseIdleConnections()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, site.URL+"/.well-known/vpn", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "vpn.test"
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		t.Logf("%s: %s %d", stage, resp.Proto, resp.StatusCode)
		if err != nil || resp.ProtoMajor != 2 || resp.StatusCode != want {
			t.Fatalf("%s wanted HTTP/2 %d, got %s %d, body %q, err %v", stage, want, resp.Proto, resp.StatusCode, body, err)
		}
	}
	discover("generation A", http.StatusOK)
	writeCA(caB)
	newer := activate()
	discover("generation B activated", http.StatusBadRequest)
	if err := newer.release(); err != nil {
		t.Fatal(err)
	}
	discover("rolled back to generation A", http.StatusOK)
}
