package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type mtlsCertificate struct {
	TLS               tls.Certificate
	CertFile, KeyFile string
}

type mtlsPKI struct {
	CAFile                                                    string
	CAPool                                                    *x509.CertPool
	Server, Alice, Bob, Unknown, Expired, WrongUsage          mtlsCertificate
	Ambiguous, Foreign, CommonNameOnly, NoUsage, AnyUsage, CA mtlsCertificate
}

// Every fixture uses a temporary CA and a fresh key per certificate. The
// server's CA is independent of the client CA trusted by VPN admission.
func newMTLSPKI(t *testing.T) *mtlsPKI {
	t.Helper()
	dir := t.TempDir()
	clientCA, clientKey, clientPEM := mtlsCA(t, "VPN test client CA")
	serverCA, serverKey, _ := mtlsCA(t, "VPN test server CA")
	foreignCA, foreignKey, _ := mtlsCA(t, "Untrusted client CA")
	p := &mtlsPKI{CAFile: filepath.Join(dir, "clients-ca.pem"), CAPool: x509.NewCertPool()}
	p.CAPool.AddCert(clientCA)
	if err := os.WriteFile(p.CAFile, clientPEM, 0600); err != nil {
		t.Fatal(err)
	}
	var intermediate *x509.Certificate
	issue := func(name string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dns []string, usage []x509.ExtKeyUsage, expired, isCA bool) mtlsCertificate {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: dns,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage,
			BasicConstraintsValid: true, IsCA: isCA,
		}
		if ca == serverCA {
			template.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		}
		if expired {
			template.NotBefore = time.Now().Add(-3 * time.Hour)
			template.NotAfter = time.Now().Add(-2 * time.Hour)
		}
		if isCA {
			template.KeyUsage |= x509.KeyUsageCertSign
		}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certificate := mtlsCertificate{
			TLS:      tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
			CertFile: filepath.Join(dir, name+".pem"), KeyFile: filepath.Join(dir, name+".key"),
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if ca == serverCA || ca == intermediate {
			certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
			certificate.TLS.Certificate = append(certificate.TLS.Certificate, ca.Raw)
		}
		if err := os.WriteFile(certificate.CertFile, certPEM, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(certificate.KeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	clientUsage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	p.Server = issue("server", serverCA, serverKey, []string{"vpn.test", "alias.vpn.test", "site.test", "proxy.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false, false)
	p.Alice = issue("alice", clientCA, clientKey, []string{"alice.nodes.test"}, clientUsage, false, false)
	// Bob's leaf needs the intermediate in both the TLS handshake and
	// the per-request verification against the VPN's private trust pool.
	issuer := issue("intermediate", clientCA, clientKey, nil, clientUsage, false, true)
	var err error
	intermediate, err = x509.ParseCertificate(issuer.TLS.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	p.Bob = issue("bob", intermediate, issuer.TLS.PrivateKey.(*ecdsa.PrivateKey), []string{"bob.nodes.test"}, clientUsage, false, false)
	p.Unknown = issue("unknown", clientCA, clientKey, []string{"unknown.nodes.test"}, clientUsage, false, false)
	p.Expired = issue("expired", clientCA, clientKey, []string{"alice.nodes.test"}, clientUsage, true, false)
	p.WrongUsage = issue("server-only", clientCA, clientKey, []string{"alice.nodes.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, false, false)
	p.Ambiguous = issue("ambiguous", clientCA, clientKey, []string{"alice.nodes.test", "bob.nodes.test"}, clientUsage, false, false)
	p.Foreign = issue("foreign", foreignCA, foreignKey, []string{"alice.nodes.test"}, clientUsage, false, false)
	p.CommonNameOnly = issue("alice.nodes.test", clientCA, clientKey, nil, clientUsage, false, false)
	p.NoUsage = issue("no-usage", clientCA, clientKey, []string{"alice.nodes.test"}, nil, false, false)
	p.AnyUsage = issue("any-usage", clientCA, clientKey, []string{"alice.nodes.test"}, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, false, false)
	p.CA = issue("ca-client", clientCA, clientKey, []string{"alice.nodes.test"}, clientUsage, false, true)
	return p
}

func mtlsCA(t *testing.T, name string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (p *mtlsPKI) serverRoots() *x509.CertPool {
	roots := x509.NewCertPool()
	certificate, err := x509.ParseCertificate(p.Server.TLS.Certificate[1])
	if err != nil {
		panic(err) // Generated by newMTLSPKI in this process.
	}
	roots.AddCert(certificate)
	return roots
}

func (p *mtlsPKI) clientTLS(certificate *mtlsCertificate) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "vpn.test", RootCAs: p.serverRoots()}
	if certificate != nil {
		// Force presenting negative fixtures, including the wrong CA and EKU,
		// so rejection is verified at the server rather than client selection.
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &certificate.TLS, nil
		}
	}
	return cfg
}
