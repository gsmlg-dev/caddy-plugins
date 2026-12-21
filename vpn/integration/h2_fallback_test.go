package integration_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func TestBlockedUDPUsesH2ForIP(t *testing.T) {
	remote := startEndpoint(t, false)
	remote.Protocols = []string{"h3", "quic", "h2"}
	remote.DialTimeoutMS = 150
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	s, err := client.DialPacket(ctx, remote, "ip", "", 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.Protocol() != "h2-capsule" || s.Info().MTU != 1280 {
		t.Fatalf("unexpected IP session: %s, MTU %d", s.Protocol(), s.Info().MTU)
	}
	// Cross the initial HTTP/2 flow-control window in both directions.
	for i := range 96 {
		packet := ipv4Packet(1280)
		if i%2 != 0 {
			packet = ipv6Packet(1280)
		}
		// Vary each payload without changing its UDP checksum.
		j := 62 + 2*i
		packet[60], packet[j] = packet[j], packet[60]
		sent, err := protocol.ParseIPPacket(packet)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WritePacket(ctx, packet); err != nil {
			t.Fatalf("write packet %d: %v", i, err)
		}
		got, err := s.ReadPacket(ctx)
		if err != nil {
			t.Fatalf("read packet %d: %v", i, err)
		}
		reply, err := protocol.ParseIPPacket(got)
		if err != nil || len(got) != 1280 || len(reply.Payload) < 8 || reply.SrcIP != sent.DstIP || reply.DstIP != sent.SrcIP ||
			reply.SrcPort != sent.DstPort || reply.DstPort != sent.SrcPort || !bytes.Equal(reply.Payload[8:], sent.Payload[8:]) {
			t.Fatalf("wrong IP reply to packet %d: %d bytes, %v", i, len(got), err)
		}
	}
}

func TestH2PacketOpenIsNeverReplayed(t *testing.T) {
	for _, outcome := range []string{"unauthorized", "denied", "lost_reply", "cancel"} {
		t.Run(outcome, func(t *testing.T) {
			dir := t.TempDir()
			certFile, keyFile, _ := caddyFixtureCertificate(t, dir)
			cert, err := tls.LoadX509KeyPair(certFile, keyFile)
			if err != nil {
				t.Fatal(err)
			}
			var opens atomic.Int32
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			peer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				opens.Add(1)
				if r.Method != http.MethodConnect || r.ProtoMajor != 2 || r.Host != "vpn.test" ||
					r.Header.Get(":protocol") != "connect-ip" || r.URL.Path != protocol.IPPath ||
					r.Header.Get("Capsule-Protocol") != "?1" || r.Header.Get("Authorization") != "Bearer "+testToken {
					t.Error("gateway did not receive the authenticated CONNECT-IP")
				}
				switch outcome {
				case "unauthorized":
					w.WriteHeader(http.StatusUnauthorized)
				case "denied":
					w.WriteHeader(http.StatusForbidden)
				case "lost_reply":
					panic(http.ErrAbortHandler)
				case "cancel":
					cancel()
					<-r.Context().Done()
				}
			}))
			peer.EnableHTTP2 = true
			peer.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
			peer.StartTLS()
			defer peer.Close()
			// Any attempt to switch to QUIC or H3 reaches this UDP socket.
			udp, err := net.ListenPacket("udp4", peer.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			remote := client.Remote{Address: peer.Listener.Addr().String(), ServerName: "vpn.test", CAFile: certFile,
				Token: testToken, Protocols: []string{"h2", "quic", "h3"}, DialTimeoutMS: 500}
			session, err := client.DialPacket(ctx, remote, "ip", "", 1280)
			var retryable *client.BeforeOpenError
			if session != nil || err == nil || errors.As(err, &retryable) || opens.Load() != 1 {
				t.Fatalf("expected one terminal Open, received %d, error %v", opens.Load(), err)
			}
			if want := map[string]string{"unauthorized": "http_401", "denied": "http_403"}[outcome]; want != "" {
				var rejection *protocol.RemoteError
				if !errors.As(err, &rejection) || rejection.Code != want {
					t.Fatalf("wrong rejection: %v", err)
				}
			}
			if err := udp.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := udp.ReadFrom(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("received a fallback attempt after CONNECT-IP or unexpected read error: %v", err)
			}
		})
	}
}
