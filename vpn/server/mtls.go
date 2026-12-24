package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

// A VPN server has a private trust domain. In particular, never fall back to
// system roots or accept a leaf accidentally installed as a trust anchor.
func loadClientCAs(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, errors.New("auth_mode mtls requires client_ca_file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("client_ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	for data = bytes.TrimSpace(data); len(data) > 0; data = bytes.TrimSpace(data) {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("client_ca_file must contain PEM CA certificates")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || (cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0) {
			return nil, errors.New("client_ca_file contains an invalid CA certificate")
		}
		pool.AddCert(cert)
		data = rest
	}
	if len(pool.Subjects()) == 0 {
		return nil, errors.New("client_ca_file contains no CA certificates")
	}
	return pool, nil
}

// certificateIdentity requires both a verified TLS peer and verification
// against this server's current CA bundle. H2's Caddy site may trust a wider
// pool, and the connection may predate a policy reload or certificate expiry.
func (c *configuration) certificateIdentity(state *tls.ConnectionState) *identity {
	if c.clientCAs == nil || state == nil || !state.HandshakeComplete || !c.names[protocol.CanonicalDNSName(state.ServerName)] ||
		len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil
	}
	leaf := state.PeerCertificates[0]
	if !leaf.Equal(state.VerifiedChains[0][0]) || leaf.IsCA || len(leaf.DNSNames) != 1 || !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) ||
		(leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return nil
	}
	i := c.byClientDNSName[protocol.CanonicalDNSName(leaf.DNSNames[0])]
	if i == nil || i.config.Disabled {
		return nil
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: c.clientCAs, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil
	}
	return i
}
