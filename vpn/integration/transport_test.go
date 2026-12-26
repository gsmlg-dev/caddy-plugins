package integration_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
)

const testToken = "integration-test-token-32-bytes-1234"

// Go 1.26 reads this experimental HTTP/2 switch at package initialization.
// Re-exec the test process rather than pretending t.Setenv enables it later.
func TestMain(m *testing.M) {
	if !strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
		cmd := exec.Command(os.Args[0], os.Args[1:]...)
		for _, v := range os.Environ() {
			if !strings.HasPrefix(v, "GODEBUG=") {
				cmd.Env = append(cmd.Env, v)
			}
		}
		cmd.Env = append(cmd.Env, "GODEBUG="+os.Getenv("GODEBUG")+",http2xconnect=1")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		err := cmd.Run()
		if e, ok := err.(*exec.ExitError); ok {
			os.Exit(e.ExitCode())
		}
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func endpoint(t *testing.T) client.Remote {
	return startEndpoint(t, true)
}

func startEndpoint(t *testing.T, withUDP bool) client.Remote {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vpn.test"}, DNSNames: []string{"vpn.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf := *template
	leaf.Subject = pkix.Name{CommonName: "vpn.test leaf"}
	leaf.SerialNumber = big.NewInt(2)
	leaf.IsCA = false
	leaf.KeyUsage = x509.KeyUsageDigitalSignature
	leafDER, err := x509.CreateCertificate(rand.Reader, &leaf, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := server.Config{ServerNames: []string{"vpn.test"}, MTU: 1280, Identities: map[string]server.Identity{"test": {Token: testToken, Modes: []string{"ip", "udp", "tcp"}, AllowedCIDRs: []string{"0.0.0.0/0", "::/0"}, Addresses: []string{"10.77.0.2/32", "fd77::2/128"}, Routes: []string{"0.0.0.0/0", "::/0"}}}}
	engine, err := server.New(cfg, &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	engine.BackendFactory = echoIPBackend
	if err := engine.StartDevices(); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewUnstartedServer(engine)
	httpServer.EnableHTTP2 = true
	httpServer.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	httpServer.StartTLS()
	if withUDP {
		pc, err := net.ListenPacket("udp", httpServer.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = engine.ServeQUIC(pc, nil) }()
		t.Cleanup(func() { _ = pc.Close() })
	}
	t.Cleanup(func() { _ = engine.Close(); httpServer.Close() })
	return client.Remote{Address: httpServer.Listener.Addr().String(), ServerName: "vpn.test", Token: testToken, CAFile: ca, DialTimeoutMS: 3000}
}

func echoIPBackend(ctx context.Context, _ string, _ device.Config) (device.PacketConn, error) {
	a, b := device.Pipe(32)
	go func() {
		defer b.Close()
		for {
			packet, err := b.ReadPacket(ctx)
			if err != nil {
				return
			}
			p, err := protocol.ParseIPPacket(packet)
			if err != nil {
				return
			}
			packet, err = protocol.UpdateIPAddresses(packet, p.DstIP, p.SrcIP)
			if err != nil {
				return
			}
			offset := p.HeaderLength
			packet[offset], packet[offset+2] = packet[offset+2], packet[offset]
			packet[offset+1], packet[offset+3] = packet[offset+3], packet[offset+1]
			if err = b.WritePacket(ctx, packet); err != nil {
				return
			}
		}
	}()
	return a, nil
}

func TestBlockedUDPUsesExplicitH2Fallback(t *testing.T) {
	remote := startEndpoint(t, false)
	remote.DialTimeoutMS = 100
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.DialPacket(ctx, remote, "udp", udpEcho(t), 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if session.Protocol() != "h2-capsule" {
		t.Fatal("expected reliable fallback", session.Protocol())
	}
	if err = session.WritePacket(ctx, []byte("fallback")); err != nil {
		t.Fatal(err)
	}
	got, err := session.ReadPacket(ctx)
	if err != nil || string(got) != "fallback" {
		t.Fatal("fallback echo failed", err)
	}
}

func TestTUNPipelineWithMemoryBackend(t *testing.T) {
	remote := endpoint(t)
	remote.Protocols = []string{"quic"}
	core, err := client.New(client.Config{Outbounds: map[string]client.Remote{"edge": remote}, DefaultOutbound: "edge", TUN: &device.Config{MTU: 1280}})
	if err != nil {
		t.Fatal(err)
	}
	var host device.PacketConn
	core.BackendFactory = func(context.Context, device.Config) (device.PacketConn, error) {
		a, b := device.Pipe(8)
		host = b
		return a, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = core.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	defer host.Close()
	if err = host.WritePacket(ctx, ipv4Packet(64)); err != nil {
		t.Fatal(err)
	}
	packet, err := host.ReadPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ip, err := protocol.ParseIPPacket(packet)
	if err != nil || ip.DstIP.String() != "10.77.0.2" || ip.SrcPort != 12345 {
		t.Fatalf("TUN reverse routing: %+v %v", ip, err)
	}
	if core.Status().PacketsOut != 1 {
		t.Fatal("TUN counters did not update")
	}
}

func udpEcho(t *testing.T) string {
	t.Helper()
	return udpEchoAt(t, "127.0.0.1:0")
}

func udpEchoAt(t *testing.T, address string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		p := make([]byte, 65535)
		for {
			n, a, e := conn.ReadFrom(p)
			if e != nil {
				return
			}
			_, _ = conn.WriteTo(p[:n], a)
		}
	}()
	return conn.LocalAddr().String()
}
func tcpEcho(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return listener.Addr().String()
}
func ipv4Packet(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	p[8] = 64
	p[9] = 17
	binary.BigEndian.PutUint16(p[2:4], uint16(size))
	src := netip.MustParseAddr("10.77.0.2").As4()
	dst := netip.MustParseAddr("10.77.0.1").As4()
	copy(p[12:16], src[:])
	copy(p[16:20], dst[:])
	binary.BigEndian.PutUint16(p[20:22], 32123)
	binary.BigEndian.PutUint16(p[22:24], 12345)
	binary.BigEndian.PutUint16(p[24:26], uint16(size-20))
	for i := 28; i < size; i++ {
		p[i] = byte(i)
	}
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(p[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	return p
}

func ipv6Packet(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x60
	p[6] = 17
	p[7] = 64
	binary.BigEndian.PutUint16(p[4:6], uint16(size-40))
	src := netip.MustParseAddr("fd77::2").As16()
	dst := netip.MustParseAddr("fd77::1").As16()
	copy(p[8:24], src[:])
	copy(p[24:40], dst[:])
	binary.BigEndian.PutUint16(p[40:42], 32123)
	binary.BigEndian.PutUint16(p[42:44], 12345)
	binary.BigEndian.PutUint16(p[44:46], uint16(size-40))
	for i := 48; i < size; i++ {
		p[i] = byte(i)
	}
	pseudo := make([]byte, 40)
	copy(pseudo[:32], p[8:40])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(size-40))
	pseudo[39] = 17
	pseudo = append(pseudo, p[40:]...)
	var sum uint32
	for i := 0; i < len(pseudo); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pseudo[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	checksum := ^uint16(sum)
	if checksum == 0 {
		checksum = 65535
	}
	binary.BigEndian.PutUint16(p[46:48], checksum)
	return p
}

func TestGoTransports(t *testing.T) {
	for _, transport := range []string{"quic", "h3", "h2"} {
		t.Run(transport, func(t *testing.T) {
			remote := endpoint(t)
			remote.Protocols = []string{transport}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			udp, err := client.DialPacket(ctx, remote, "udp", udpEcho(t), 1280)
			if err != nil {
				t.Fatal(err)
			}
			if err = udp.WritePacket(ctx, []byte("udp-echo")); err != nil {
				t.Fatal(err)
			}
			packet, err := udp.ReadPacket(ctx)
			if err != nil || string(packet) != "udp-echo" {
				t.Fatalf("UDP echo: %q %v", packet, err)
			}
			_ = udp.Close()
			tcp, err := client.DialTCP(ctx, remote, tcpEcho(t))
			if err != nil {
				t.Fatal(err)
			}
			_ = tcp.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = tcp.Write([]byte("tcp-echo")); err != nil {
				t.Fatal(err)
			}
			response := make([]byte, 8)
			if _, err = io.ReadFull(tcp, response); err != nil || string(response) != "tcp-echo" {
				t.Fatalf("TCP echo: %q %v", response, err)
			}
			_ = tcp.Close()
			ip, err := client.DialPacket(ctx, remote, "ip", "", 1280)
			if err != nil {
				t.Fatal(err)
			}
			defer ip.Close()
			if transport == "h2" && ip.Protocol() != "h2-capsule" {
				t.Fatal("reliable fallback mislabeled")
			}
			for _, size := range []int{32, 1280} {
				p := ipv4Packet(size)
				if err = ip.WritePacket(ctx, p); err != nil {
					t.Fatal(err)
				}
				reply, err := ip.ReadPacket(ctx)
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := protocol.ParseIPPacket(reply)
				if err != nil || parsed.SrcIP.String() != "10.77.0.1" || parsed.DstIP.String() != "10.77.0.2" || len(reply) != size {
					t.Fatalf("IP echo: %v %v", parsed, err)
				}
			}
			if err = ip.WritePacket(ctx, ipv6Packet(1280)); err != nil {
				t.Fatal(err)
			}
			v6, err := ip.ReadPacket(ctx)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := protocol.ParseIPPacket(v6)
			if err != nil || parsed.DstIP.String() != "fd77::2" || parsed.SrcIP.String() != "fd77::1" {
				t.Fatal("IPv6 echo mismatch", err)
			}
		})
	}
}

func TestCertificateAndAuthenticationAreTerminal(t *testing.T) {
	remote := endpoint(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	remote.CAFile = ""
	if _, err := client.DialTCP(ctx, remote, tcpEcho(t)); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	remote = endpoint(t)
	remote.Token = "incorrect-token-1234567890"
	if _, err := client.DialTCP(ctx, remote, tcpEcho(t)); err == nil {
		t.Fatal("bad token accepted")
	}
}

func TestRustHTTPProxyEvents(t *testing.T) {
	binary := os.Getenv("HTTP_EVENTS_RUST")
	if binary == "" {
		t.Skip("set HTTP_EVENTS_RUST to the Rust http_events integration test executable")
	}
	for _, test := range []struct {
		want      string
		protocols []string
	}{
		{"H3", []string{"h3", "quic", "h2"}},
		{"Quic", []string{"quic", "h2"}},
		{"H2", []string{"h3", "quic", "h2"}},
	} {
		t.Run(test.want, func(t *testing.T) {
			remote := startEndpoint(t, test.want != "H2")
			remote.Protocols = test.protocols
			if test.want == "H2" {
				remote.DialTimeoutMS = 500
			}
			cfg, err := json.Marshal(client.Config{Outbounds: map[string]client.Remote{"edge": remote}, DefaultOutbound: "edge"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "--ignored", "--exact", "live_upstream")
			cmd.Env = append(os.Environ(), "TEST_TRANSPORT="+test.want, "TEST_VPN_CONFIG="+string(cfg))
			if out, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(out, []byte("1 passed")) {
				t.Fatalf("Rust HTTP observer: %v\n%s", err, out)
			}
		})
	}
}

func TestRustTransports(t *testing.T) {
	binaryPath := os.Getenv("VPN_RUST_CLIENT")
	if binaryPath == "" {
		t.Skip("set VPN_RUST_CLIENT to the built Rust gsmlg-vpn binary")
	}
	for _, transport := range []string{"quic", "h3", "h2"} {
		t.Run(transport, func(t *testing.T) {
			remote := endpoint(t)
			cfg := client.Config{Outbounds: map[string]client.Remote{"edge": remote}, DefaultOutbound: "edge"}
			data, _ := json.Marshal(cfg)
			path := filepath.Join(t.TempDir(), "client.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			run := func(arguments ...string) map[string]json.RawMessage {
				t.Helper()
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				args := append([]string{"--config", path, "--outbound", "edge", "--protocol", transport}, arguments...)
				cmd := exec.CommandContext(ctx, binaryPath, args...)
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				out, err := cmd.Output()
				if err != nil {
					t.Fatalf("Rust %s: %v\n%s\n%s", transport, err, out, stderr.String())
				}
				var result map[string]json.RawMessage
				if err = json.Unmarshal(out, &result); err != nil {
					t.Fatalf("Rust JSON: %v: %s", err, out)
				}
				return result
			}
			result := run("packet-probe", "--mode", "udp", "--target", udpEcho(t), "--packet", "727573742d756470")
			var payload string
			_ = json.Unmarshal(result["packet_hex"], &payload)
			if payload != "727573742d756470" {
				t.Fatal("Rust UDP payload mismatch", payload)
			}
			result = run("tcp-probe", "--target", tcpEcho(t), "--data", "727573742d746370")
			_ = json.Unmarshal(result["data_hex"], &payload)
			if payload != "727573742d746370" {
				t.Fatal("Rust TCP payload mismatch", payload)
			}
			result = run("packet-probe", "--mode", "ip", "--packet", hex.EncodeToString(ipv4Packet(1280)))
			_ = json.Unmarshal(result["packet_hex"], &payload)
			raw, err := hex.DecodeString(payload)
			if err != nil {
				t.Fatal(err)
			}
			packet, err := protocol.ParseIPPacket(raw)
			if err != nil || len(raw) != 1280 || packet.DstIP.String() != "10.77.0.2" {
				t.Fatal("Rust IP payload mismatch", err)
			}
			result = run("packet-probe", "--mode", "ip", "--packet", hex.EncodeToString(ipv6Packet(1280)))
			_ = json.Unmarshal(result["packet_hex"], &payload)
			raw, err = hex.DecodeString(payload)
			if err != nil {
				t.Fatal(err)
			}
			packet, err = protocol.ParseIPPacket(raw)
			if err != nil || len(raw) != 1280 || packet.DstIP.String() != "fd77::2" {
				t.Fatal("Rust IPv6 payload mismatch", err)
			}
		})
	}
}

func TestLocalSessionHooksOnlyForReadyTUN(t *testing.T) {
	for _, transport := range []string{"quic", "h3", "h2"} {
		t.Run(transport, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "session")
			if err := os.WriteFile(path, []byte(`#!/bin/sh
echo "$VPN_EVENT/$VPN_ROLE/$VPN_OUTBOUND/$VPN_CLIENT_IP/$VPN_PROTOCOL/$VPN_REMOTE_ADDR/$VPN_INTERFACE/$VPN_SESSION_ID/$VPN_DISCONNECT_REASON" >> "$0.log"
`), 0700); err != nil {
				t.Fatal(err)
			}
			remote := endpoint(t)
			remote.Protocols = []string{transport}
			remote.OnConnect, remote.OnDisconnect = path, path
			probe, err := client.DialPacket(t.Context(), remote, "ip", "", 1280)
			if err != nil {
				t.Fatal(err)
			}
			probe.Close()
			for _, fail := range []bool{true, false} {
				core, err := client.New(client.Config{Outbounds: map[string]client.Remote{"edge": remote}, DefaultOutbound: "edge", TUN: &device.Config{Name: "test0"}})
				if err != nil {
					t.Fatal(err)
				}
				defer core.Close()
				core.BackendFactory = func(context.Context, device.Config) (device.PacketConn, error) {
					if fail {
						return nil, io.ErrClosedPipe
					}
					a, b := device.Pipe(1)
					t.Cleanup(func() { b.Close() })
					return a, nil
				}
				if err = core.Start(t.Context()); (err != nil) != fail {
					t.Fatal(err)
				}
				core.Close()
				if fail {
					if _, err = os.Stat(path + ".log"); !os.IsNotExist(err) {
						t.Fatal("probe or failed backend triggered hook")
					}
				}
			}
			data, err := os.ReadFile(path + ".log")
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(data)), "\n")
			prefix := "/client/edge/10.77.0.2/" + transport + "/" + remote.Address + "/test0/"
			if len(lines) != 2 || !strings.HasPrefix(lines[0], "connect"+prefix) || len(strings.TrimPrefix(lines[0], "connect"+prefix)) != 33 || lines[1] != "dis"+lines[0]+"local_close" {
				t.Fatalf("unexpected client events: %q", data)
			}
		})
	}
}
