package client

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

type localProxyDialer struct {
	mu       sync.Mutex
	inbounds []string
	targets  []string
	peers    []netip.AddrPort
	sessions chan *localProxyPacket
}

func (d *localProxyDialer) dialContextFrom(ctx context.Context, network, target, inbound string, peer netip.AddrPort) (net.Conn, error) {
	d.mu.Lock()
	d.inbounds = append(d.inbounds, inbound)
	d.targets = append(d.targets, target)
	d.peers = append(d.peers, peer)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, target)
}

func (d *localProxyDialer) dialUDPFrom(ctx context.Context, target, inbound string, peer netip.AddrPort) (PacketSession, error) {
	d.mu.Lock()
	d.inbounds = append(d.inbounds, inbound)
	d.targets = append(d.targets, target)
	d.peers = append(d.peers, peer)
	d.mu.Unlock()
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", target)
	if err != nil {
		return nil, err
	}
	s := &localProxyPacket{conn: conn, closed: make(chan struct{})}
	if d.sessions != nil {
		d.sessions <- s
	}
	return s, nil
}

func (d *localProxyDialer) checkPeers(t *testing.T, addr net.Addr, count int) {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.peers) != count {
		t.Fatalf("routed %d connections, want %d", len(d.peers), count)
	}
	for _, peer := range d.peers {
		if peer.String() != addr.String() {
			t.Errorf("peer = %s, want actual socket %s", peer, addr)
		}
	}
}

type localProxyPacket struct {
	conn   net.Conn
	closed chan struct{}
	once   sync.Once
}

func (s *localProxyPacket) ReadPacket(ctx context.Context) ([]byte, error) {
	_ = s.conn.SetReadDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { _ = s.conn.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 65535)
	n, err := s.conn.Read(buf)
	return buf[:n], err
}
func (s *localProxyPacket) WritePacket(ctx context.Context, payload []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := s.conn.Write(payload)
	return err
}
func (s *localProxyPacket) Close() error {
	s.once.Do(func() { _ = s.conn.Close(); close(s.closed) })
	return nil
}
func (s *localProxyPacket) Info() protocol.Reply {
	return protocol.Reply{Version: 1, Status: "ok"}
}
func (s *localProxyPacket) Protocol() string { return "test-udp" }

func startLocalProxy(t *testing.T, kind string, dialer proxyDialer) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		if kind == "socks" {
			done <- serveSOCKSProxy(ctx, listener, dialer)
		} else {
			done <- serveHTTPProxy(ctx, listener, dialer)
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = listener.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("proxy did not stop")
		}
	})
	return listener.Addr().String()
}

func startHalfCloseTarget(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		data, _ := io.ReadAll(conn)
		_, _ = conn.Write(append([]byte("ack:"), data...))
	}()
	return listener.Addr().String()
}

func socksGreeting(t *testing.T, proxy string) *net.TCPConn {
	t.Helper()
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var selected [2]byte
	if _, err := io.ReadFull(conn, selected[:]); err != nil || selected != [2]byte{5, 0} {
		t.Fatalf("SOCKS method negotiation: %v %v", selected, err)
	}
	return conn.(*net.TCPConn)
}

func readSOCKSBound(t *testing.T, reader io.Reader) string {
	t.Helper()
	var header [3]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil || header != [3]byte{5, 0, 0} {
		t.Fatalf("SOCKS reply: %v %v", header, err)
	}
	bound, err := readSOCKSAddress(reader)
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

func TestSOCKSConnectPreservesPipelinedDataAndHalfClose(t *testing.T) {
	dialer := &localProxyDialer{}
	proxy := startLocalProxy(t, "socks", dialer)
	target := startHalfCloseTarget(t)
	conn := socksGreeting(t, proxy)
	address, _ := encodeSOCKSAddress(target)
	request := append(append([]byte{5, 1, 0}, address...), []byte("pipelined")...)
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	readSOCKSBound(t, conn)
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(conn)
	if err != nil || string(data) != "ack:pipelined" {
		t.Fatalf("half-close response: %q %v", data, err)
	}
	dialer.checkPeers(t, conn.LocalAddr(), 1)
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if len(dialer.inbounds) != 1 || dialer.inbounds[0] != "socks" || dialer.targets[0] != target {
		t.Fatalf("rule metadata: %+v %+v", dialer.inbounds, dialer.targets)
	}
}

func TestHTTPConnectPreservesBufferedBytesAndHalfClose(t *testing.T) {
	dialer := &localProxyDialer{}
	proxy := startLocalProxy(t, "http", dialer)
	target := startHalfCloseTarget(t)
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\npipelined", target, target)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	if err != nil || response.StatusCode != 200 {
		t.Fatalf("CONNECT response: %v %v", response, err)
	}
	_ = conn.(*net.TCPConn).CloseWrite()
	data, err := io.ReadAll(reader)
	if err != nil || string(data) != "ack:pipelined" {
		t.Fatalf("CONNECT half-close: %q %v", data, err)
	}
	dialer.checkPeers(t, conn.LocalAddr(), 1)
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if len(dialer.inbounds) != 1 || dialer.inbounds[0] != "http" {
		t.Fatalf("wrong inbound metadata: %+v", dialer.inbounds)
	}
}

func TestHTTPForwardEvaluatesEachRequestAndStripsProxyHeaders(t *testing.T) {
	requests := make(chan http.Header, 2)
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	go func() {
		for i := 0; i < 2; i++ {
			conn, err := upstream.Accept()
			if err != nil {
				return
			}
			request, err := http.ReadRequest(bufio.NewReader(conn))
			if err == nil {
				requests <- request.Header.Clone()
				_ = request.Body.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nConnection: X-Remove\r\nX-Remove: private\r\nContent-Length: 9\r\n\r\nforwarded")
			}
			_ = conn.Close()
		}
	}()
	dialer := &localProxyDialer{}
	proxy := startLocalProxy(t, "http", dialer)
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	reader := bufio.NewReader(conn)
	for i := 0; i < 2; i++ {
		_, _ = fmt.Fprintf(conn, "GET http://%s/path HTTP/1.1\r\nHost: irrelevant.invalid\r\nProxy-Authorization: Bearer never-forward\r\nConnection: X-Remove\r\nX-Remove: never-forward\r\n\r\n", upstream.Addr())
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if response.StatusCode != 200 || string(body) != "forwarded" || response.Header.Get("X-Remove") != "" {
			t.Fatalf("forward response %d: %+v %q", i, response, body)
		}
		headers := <-requests
		if headers.Get("Proxy-Authorization") != "" || headers.Get("X-Remove") != "" {
			t.Fatalf("hop-by-hop credential leaked: %+v", headers)
		}
	}
	dialer.checkPeers(t, conn.LocalAddr(), 2)
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if len(dialer.inbounds) != 2 || dialer.inbounds[0] != "http" || dialer.inbounds[1] != "http" {
		t.Fatalf("reused upstream bypassed per-request rules: %+v", dialer.inbounds)
	}
}

func TestSOCKSUDPAssociationPinsEndpointAndClosesWithControl(t *testing.T) {
	echo, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, err := echo.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buffer[:n], from)
		}
	}()
	dialer := &localProxyDialer{sessions: make(chan *localProxyPacket, 4)}
	proxy := startLocalProxy(t, "socks", dialer)
	control := socksGreeting(t, proxy)
	_, _ = control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	bound := readSOCKSBound(t, control)
	relay, err := net.ResolveUDPAddr("udp", bound)
	if err != nil {
		t.Fatal(err)
	}
	client, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	address, _ := encodeSOCKSAddress(echo.LocalAddr().String())
	for _, payload := range [][]byte{[]byte("hello"), {}} {
		frame := append(append([]byte{0, 0, 0}, address...), payload...)
		_, _ = client.WriteToUDP(frame, relay)
		_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
		buffer := make([]byte, 65535)
		n, _, err := client.ReadFromUDP(buffer)
		if err != nil || !bytes.Equal(buffer[:n], frame) {
			t.Fatalf("UDP association message: %x %v", buffer[:n], err)
		}
	}
	dialer.checkPeers(t, client.LocalAddr(), 1)
	var session *localProxyPacket
	select {
	case session = <-dialer.sessions:
	case <-time.After(time.Second):
		t.Fatal("no UDP flow opened")
	}
	attacker, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	_, _ = attacker.WriteToUDP(append(append([]byte{0, 0, 0}, address...), []byte("injected")...), relay)
	// A fragmented SOCKS datagram from the correct endpoint must also be dropped.
	_, _ = client.WriteToUDP(append(append([]byte{0, 0, 1}, address...), []byte("fragmented")...), relay)
	_ = client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, _, err := client.ReadFromUDP(make([]byte, 128)); err == nil {
		t.Fatal("accepted a datagram from another endpoint or SOCKS fragment")
	}
	_ = control.Close()
	select {
	case <-session.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("UDP flow survived its control connection")
	}
}

func TestLocalProxyRejectsPublicListener(t *testing.T) {
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := serveSOCKSProxy(context.Background(), listener, &localProxyDialer{}); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("public unauthenticated proxy listener accepted: %v", err)
	}
}
