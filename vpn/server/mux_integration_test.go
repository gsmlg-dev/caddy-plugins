package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/mux"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func testTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"vpn.test", "site.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	parsed, _ := x509.ParseCertificate(der)
	pool.AddCert(parsed)
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}, &tls.Config{RootCAs: pool, ServerName: "vpn.test", MinVersion: tls.VersionTLS13}
}

// This runs both real QUIC stacks on one UDP socket and migrates the VPN
// connection to another source port. It catches address-only demultiplexers,
// broken Initial decryption and accidental stealing of ordinary HTTP/3 traffic.
func TestSharedUDP443RoutesSNIAndSurvivesConnectionMigration(t *testing.T) {
	for _, version := range []quic.Version{quic.Version1, quic.Version2} {
		t.Run(version.String(), func(t *testing.T) {
			serverTLS, clientTLS := testTLS(t)
			engine, err := New(testConfig(), serverTLS)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = engine.Close() })
			engine.BackendFactory = func(ctx context.Context, _ string, _ device.Config) (device.PacketConn, error) {
				a, b := device.Pipe(8)
				go func() {
					defer b.Close()
					for {
						p, err := b.ReadPacket(ctx)
						if err != nil {
							return
						}
						parsed, err := protocol.ParseIPPacket(p)
						if err != nil {
							return
						}
						response, err := protocol.UpdateIPAddresses(p, parsed.DstIP, parsed.SrcIP)
						if err != nil {
							return
						}
						if err = b.WritePacket(ctx, response); err != nil {
							return
						}
					}
				}()
				return a, nil
			}
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			router, err := mux.New(pc, engine.Matches)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = router.Close() })
			go func() { _ = engine.ServeQUIC(router.Tunnel, router) }()
			ordinary := &http3.Server{TLSConfig: serverTLS, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ordinary site intact") })}
			go func() { _ = ordinary.Serve(router.Default) }()
			t.Cleanup(func() { _ = ordinary.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			clientTLS.NextProtos = []string{protocol.ALPN}
			firstSocket, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer firstSocket.Close()
			firstTransport := &quic.Transport{Conn: firstSocket, ConnectionIDLength: 8}
			defer firstTransport.Close()
			conn, err := firstTransport.Dial(ctx, pc.LocalAddr(), clientTLS, &quic.Config{Versions: []quic.Version{version}, EnableDatagrams: true, InitialPacketSize: 1400})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			defer stream.CancelRead(0)
			if err = protocol.WriteControl(stream, protocol.Open{Version: 1, Mode: "ip", Token: testConfig().Identities["alice"].Token, MTU: 1280}); err != nil {
				t.Fatal(err)
			}
			var reply protocol.Reply
			if err = protocol.ReadControl(stream, &reply); err != nil || reply.Status != "ok" {
				t.Fatalf("reply %+v: %v", reply, err)
			}
			checkPacket := func(port uint16) {
				t.Helper()
				packet := ipv4Packet([4]byte{10, 77, 0, 2}, [4]byte{10, 1, 1, 1}, port)
				frame, _ := protocol.EncodeDatagram(0, packet)
				if err := conn.SendDatagram(frame); err != nil {
					t.Fatal(err)
				}
				response, err := conn.ReceiveDatagram(ctx)
				if err != nil {
					t.Fatal(err)
				}
				id, p, err := protocol.DecodeDatagram(response)
				if err != nil || id != 0 {
					t.Fatal("invalid datagram", err)
				}
				parsed, err := protocol.ParseIPPacket(p)
				if err != nil || parsed.DstIP != netip.MustParseAddr("10.77.0.2") || parsed.DstPort != port {
					t.Fatalf("packet not forwarded: %+v %v", parsed, err)
				}
			}
			checkPacket(53)
			ordinaryTLS := clientTLS.Clone()
			ordinaryTLS.ServerName = "site.test"
			ordinaryTLS.NextProtos = []string{"h3"}
			tr := &http3.Transport{TLSClientConfig: ordinaryTLS, QUICConfig: &quic.Config{Versions: []quic.Version{version}}}
			defer tr.Close()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+pc.LocalAddr().String()+"/", nil)
			req.Host = "site.test"
			response, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || !bytes.Equal(body, []byte("ordinary site intact")) {
				t.Fatalf("ordinary H3 broken: %s, %v", body, err)
			}
			vpnTLS := clientTLS.Clone()
			vpnTLS.NextProtos = []string{"h3"}
			vpnHTTP := &http3.Transport{TLSClientConfig: vpnTLS, QUICConfig: &quic.Config{Versions: []quic.Version{version}}}
			defer vpnHTTP.Close()
			vpnRequest, _ := http.NewRequestWithContext(ctx, "GET", "https://"+pc.LocalAddr().String()+"/.well-known/vpn", nil)
			vpnRequest.Host = "vpn.test"
			vpnRequest.Header.Set("Authorization", "Bearer "+testConfig().Identities["alice"].Token)
			vpnResponse, err := vpnHTTP.RoundTrip(vpnRequest)
			if err != nil {
				t.Fatal(err)
			}
			vpnBody, err := io.ReadAll(vpnResponse.Body)
			vpnResponse.Body.Close()
			if err != nil || vpnResponse.StatusCode != http.StatusOK || !bytes.Contains(vpnBody, []byte(`"transports"`)) {
				t.Fatalf("VPN H3 did not reach its SNI branch: %s, %v", vpnBody, err)
			}
			newSocket, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer newSocket.Close()
			newTransport := &quic.Transport{Conn: newSocket, ConnectionIDLength: 8}
			defer newTransport.Close()
			path, err := conn.AddPath(newTransport)
			if err != nil {
				t.Fatal(err)
			}
			if err = path.Probe(ctx); err != nil {
				t.Fatal(err)
			}
			if err = path.Switch(); err != nil {
				t.Fatal(err)
			}
			checkPacket(54)
		})
	}
}
