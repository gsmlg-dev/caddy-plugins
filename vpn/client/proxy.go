package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

const (
	proxyHandshakeTimeout = 10 * time.Second
	maxSOCKSConnections   = 128
	maxUDPAssociations    = 64
	udpAssociationIdle    = 2 * time.Minute
)

type proxyDialer interface {
	dialContextFrom(context.Context, string, string, string, netip.AddrPort) (net.Conn, error)
	dialUDPFrom(context.Context, string, string, netip.AddrPort) (PacketSession, error)
}

func (c *Client) serveSOCKS(ctx context.Context, listener net.Listener) error {
	return serveSOCKSProxy(ctx, listener, c)
}

func (c *Client) serveHTTP(ctx context.Context, listener net.Listener) error {
	return serveHTTPProxy(ctx, listener, c)
}

func requireLoopback(listener net.Listener) error {
	host, _, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return fmt.Errorf("local proxy listener: %w", err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return errors.New("unauthenticated local proxies must listen on a loopback IP")
	}
	return nil
}

func serveSOCKSProxy(ctx context.Context, listener net.Listener, dialer proxyDialer) error {
	if err := requireLoopback(listener); err != nil {
		return err
	}
	life, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(life, func() { _ = listener.Close() })
	var workers sync.WaitGroup
	defer func() { cancel(); stop(); _ = listener.Close(); workers.Wait() }()
	slots := make(chan struct{}, maxSOCKSConnections)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if life.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				handleSOCKS(life, conn, dialer)
			})
		default:
			_ = conn.Close()
		}
	}
}

func handleSOCKS(ctx context.Context, conn net.Conn, dialer proxyDialer) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(proxyHandshakeTimeout))
	reader := bufio.NewReaderSize(conn, 4096)
	var greeting [2]byte
	if _, err := io.ReadFull(reader, greeting[:]); err != nil || greeting[0] != 5 || greeting[1] == 0 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(reader, methods); err != nil {
		return
	}
	supported := false
	for _, method := range methods {
		supported = supported || method == 0
	}
	if !supported {
		_, _ = conn.Write([]byte{5, 0xff})
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return
	}
	var header [3]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	target, err := readSOCKSAddress(reader)
	if err != nil {
		_ = writeSOCKSReply(conn, 8, "0.0.0.0:0")
		return
	}
	switch header[1] {
	case 1:
		if _, _, err := protocol.ParseTarget(target); err != nil {
			_ = writeSOCKSReply(conn, 8, "0.0.0.0:0")
			return
		}
		peer, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil {
			return
		}
		upstream, err := dialer.dialContextFrom(ctx, "tcp", target, "socks", peer)
		if err != nil {
			_ = writeSOCKSReply(conn, 5, "0.0.0.0:0")
			return
		}
		defer upstream.Close()
		// QUIC stream LocalAddr is the outer transport, not the target TCP
		// socket. An unspecified bind address is preferable to misreporting it.
		if err := writeSOCKSReply(conn, 0, "0.0.0.0:0"); err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		proxyDuplex(ctx, conn, reader, upstream)
	case 3:
		handleSOCKSUDP(ctx, conn, reader, target, dialer)
	default:
		_ = writeSOCKSReply(conn, 7, "0.0.0.0:0")
	}
}

func readSOCKSAddress(reader io.Reader) (string, error) {
	var kind [1]byte
	if _, err := io.ReadFull(reader, kind[:]); err != nil {
		return "", err
	}
	var host string
	switch kind[0] {
	case 1:
		var address [4]byte
		if _, err := io.ReadFull(reader, address[:]); err != nil {
			return "", err
		}
		host = netip.AddrFrom4(address).String()
	case 4:
		var address [16]byte
		if _, err := io.ReadFull(reader, address[:]); err != nil {
			return "", err
		}
		host = netip.AddrFrom16(address).String()
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(reader, size[:]); err != nil || size[0] == 0 {
			return "", errors.New("invalid SOCKS hostname length")
		}
		name := make([]byte, int(size[0]))
		if _, err := io.ReadFull(reader, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		return "", errors.New("unsupported SOCKS address type")
	}
	var port [2]byte
	if _, err := io.ReadFull(reader, port[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), nil
}

func encodeSOCKSAddress(target string) ([]byte, error) {
	host, rawPort, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return nil, errors.New("invalid SOCKS target")
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil {
		return nil, err
	}
	var result []byte
	if address, err := netip.ParseAddr(host); err == nil {
		address = address.Unmap()
		if address.Zone() != "" {
			return nil, errors.New("scoped SOCKS address unsupported")
		}
		if address.Is4() {
			result = append(result, 1)
		} else {
			result = append(result, 4)
		}
		result = append(result, address.AsSlice()...)
	} else {
		if len(host) > 255 || strings.ContainsAny(host, "\x00\r\n") {
			return nil, errors.New("invalid SOCKS hostname")
		}
		result = append(result, 3, byte(len(host)))
		result = append(result, host...)
	}
	return binary.BigEndian.AppendUint16(result, uint16(port)), nil
}

func writeSOCKSReply(writer io.Writer, status byte, bind string) error {
	address, err := encodeSOCKSAddress(bind)
	if err != nil {
		return err
	}
	_, err = writer.Write(append([]byte{5, status, 0}, address...))
	return err
}

// proxyDuplex preserves TCP directional EOF while cancellation or an I/O error
// closes both directions. bufferedDownstream includes bytes read past CONNECT.
func proxyDuplex(ctx context.Context, downstream net.Conn, bufferedDownstream io.Reader, upstream net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = downstream.Close(); _ = upstream.Close() })
	defer stop()
	finished := make(chan error, 2)
	copyDirection := func(destination net.Conn, source io.Reader) {
		_, err := io.Copy(destination, source)
		if closer, ok := destination.(interface{ CloseWrite() error }); ok {
			if closeErr := closer.CloseWrite(); err == nil {
				err = closeErr
			}
		} else {
			_ = destination.Close()
		}
		finished <- err
	}
	go copyDirection(upstream, bufferedDownstream)
	go copyDirection(downstream, upstream)
	if err := <-finished; err != nil {
		_ = downstream.Close()
		_ = upstream.Close()
	}
	<-finished
}

type socksUDPFlow struct {
	target string
	ctx    context.Context
	cancel context.CancelFunc
	queue  chan []byte
	last   atomic.Int64
}

func handleSOCKSUDP(ctx context.Context, control net.Conn, reader io.Reader, requested string, dialer proxyDialer) {
	peerHost, _, err := net.SplitHostPort(control.RemoteAddr().String())
	if err != nil {
		return
	}
	peer, err := netip.ParseAddr(peerHost)
	if err != nil || !peer.IsLoopback() {
		return
	}
	peer = peer.Unmap()
	host, rawPort, err := net.SplitHostPort(requested)
	if err != nil {
		return
	}
	expectedIP, err := netip.ParseAddr(host)
	if err != nil || (!expectedIP.IsUnspecified() && expectedIP.Unmap() != peer) {
		_ = writeSOCKSReply(control, 2, "0.0.0.0:0")
		return
	}
	expectedPort, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil {
		return
	}
	localHost, _, _ := net.SplitHostPort(control.LocalAddr().String())
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(localHost), Port: 0})
	if err != nil {
		_ = writeSOCKSReply(control, 1, "0.0.0.0:0")
		return
	}
	defer udp.Close()
	if err := writeSOCKSReply(control, 0, udp.LocalAddr().String()); err != nil {
		return
	}
	_ = control.SetDeadline(time.Time{})
	life, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(life, func() { _ = udp.Close(); _ = control.Close() })
	var workers sync.WaitGroup
	defer func() { cancel(); stop(); _ = udp.Close(); _ = control.Close(); workers.Wait() }()
	workers.Go(func() { _, _ = io.Copy(io.Discard, reader); cancel() })
	var endpointMu sync.Mutex
	var endpoint *net.UDPAddr
	var flowMu sync.Mutex
	flows := make(map[string]*socksUDPFlow)
	closeFlow := func(flow *socksUDPFlow) {
		flow.cancel()
		flowMu.Lock()
		if flows[flow.target] == flow {
			delete(flows, flow.target)
		}
		flowMu.Unlock()
	}
	workers.Go(func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-life.Done():
				return
			case now := <-ticker.C:
				flowMu.Lock()
				for target, flow := range flows {
					if now.Sub(time.Unix(0, flow.last.Load())) > udpAssociationIdle {
						delete(flows, target)
						flow.cancel()
					}
				}
				flowMu.Unlock()
			}
		}
	})
	startFlow := func(flow *socksUDPFlow, peer netip.AddrPort) {
		workers.Go(func() {
			defer closeFlow(flow)
			session, err := dialer.dialUDPFrom(flow.ctx, flow.target, "socks", peer)
			if err != nil {
				return
			}
			defer session.Close()
			address, err := encodeSOCKSAddress(flow.target)
			if err != nil {
				return
			}
			// Read and write remain independent; a slow upstream never blocks
			// packets for another destination in this SOCKS association.
			readDone := make(chan struct{})
			go func() {
				defer close(readDone)
				defer flow.cancel()
				for {
					payload, err := session.ReadPacket(flow.ctx)
					if err != nil {
						return
					}
					if len(payload)+len(address)+3 > 65507 {
						continue
					}
					frame := append(append(append([]byte(nil), 0, 0, 0), address...), payload...)
					endpointMu.Lock()
					to := endpoint
					endpointMu.Unlock()
					if to != nil {
						_, _ = udp.WriteToUDP(frame, to)
					}
					flow.last.Store(time.Now().UnixNano())
				}
			}()
			defer func() { flow.cancel(); _ = session.Close(); <-readDone }()
			for {
				select {
				case <-flow.ctx.Done():
					return
				case payload := <-flow.queue:
					// UDP sends are best effort. Oversized datagrams are dropped,
					// never turned into reliable TCP data behind the caller's back.
					_ = session.WritePacket(flow.ctx, payload)
				}
			}
		})
	}
	buffer := make([]byte, 65535)
	for {
		n, from, err := udp.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		fromIP, ok := netip.AddrFromSlice(from.IP)
		if !ok || fromIP.Unmap() != peer || (expectedPort != 0 && uint64(from.Port) != expectedPort) {
			continue
		}
		if n < 4 || buffer[0] != 0 || buffer[1] != 0 || buffer[2] != 0 {
			continue // RFC 1928 fragmentation is deliberately unsupported.
		}
		packet := bytes.NewReader(buffer[3:n])
		target, err := readSOCKSAddress(packet)
		if err != nil {
			continue
		}
		if _, _, err := protocol.ParseTarget(target); err != nil {
			continue
		}
		endpointMu.Lock()
		if endpoint == nil {
			endpoint = from
		}
		matches := endpoint.Port == from.Port && endpoint.IP.Equal(from.IP)
		endpointMu.Unlock()
		if !matches {
			continue
		}
		payload, _ := io.ReadAll(packet)
		flowMu.Lock()
		flow := flows[target]
		if flow == nil && len(flows) < maxUDPAssociations {
			flowCtx, flowCancel := context.WithCancel(life)
			flow = &socksUDPFlow{target: target, ctx: flowCtx, cancel: flowCancel, queue: make(chan []byte, 32)}
			flow.last.Store(time.Now().UnixNano())
			flows[target] = flow
			startFlow(flow, from.AddrPort())
		}
		flowMu.Unlock()
		if flow != nil {
			flow.last.Store(time.Now().UnixNano())
			select {
			case flow.queue <- payload:
			default:
			}
		}
	}
}

func serveHTTPProxy(ctx context.Context, listener net.Listener, dialer proxyDialer) error {
	if err := requireLoopback(listener); err != nil {
		return err
	}
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	server := &http.Server{
		ReadHeaderTimeout: proxyHandshakeTimeout,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return life },
		Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			peer, err := netip.ParseAddrPort(request.RemoteAddr)
			if err != nil {
				http.Error(writer, "invalid client address", http.StatusBadRequest)
				return
			}
			if request.Method == http.MethodConnect {
				handleHTTPConnect(life, writer, request, dialer, peer)
				return
			}
			handleHTTPForward(writer, request, dialer, peer)
		}),
	}
	stop := context.AfterFunc(life, func() { _ = server.Close() })
	defer func() { stop(); _ = server.Close() }()
	err := server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) || life.Err() != nil {
		return nil
	}
	return err
}

func handleHTTPConnect(parent context.Context, writer http.ResponseWriter, request *http.Request, dialer proxyDialer, peer netip.AddrPort) {
	if _, _, err := protocol.ParseTarget(request.Host); err != nil {
		http.Error(writer, "invalid CONNECT target", http.StatusBadRequest)
		return
	}
	hijacker, ok := writer.(http.Hijacker)
	if !ok {
		http.Error(writer, "local CONNECT requires HTTP/1.1", http.StatusHTTPVersionNotSupported)
		return
	}
	// net/http can cancel the request context when the client half-closes its
	// send direction. A CONNECT tunnel must still deliver the peer's response.
	// Bind its lifetime to the proxy and explicit relay teardown instead.
	flow, cancel := context.WithCancel(parent)
	defer cancel()
	upstream, err := dialer.dialContextFrom(flow, "tcp", request.Host, "http", peer)
	if err != nil {
		http.Error(writer, "connection rejected or unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	downstream, buffered, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer downstream.Close()
	_ = downstream.SetDeadline(time.Time{})
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	proxyDuplex(flow, downstream, buffered.Reader, upstream)
}

func handleHTTPForward(writer http.ResponseWriter, request *http.Request, dialer proxyDialer, peer netip.AddrPort) {
	if request.URL.Host == "" || (request.URL.Scheme != "http" && request.URL.Scheme != "https") {
		http.Error(writer, "absolute http(s) URL required", http.StatusBadRequest)
		return
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(_ context.Context, network, target string) (net.Conn, error) {
			return dialer.dialContextFrom(request.Context(), network, target, "http", peer)
		},
		// Each new HTTP request evaluates the current routing policy. Existing
		// CONNECT streams, like other flows, remain pinned to their selected exit.
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   proxyHandshakeTimeout,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	defer transport.CloseIdleConnections()
	outgoing := request.Clone(request.Context())
	outgoing.RequestURI = ""
	outgoing.Host = outgoing.URL.Host
	removeHopHeaders(outgoing.Header)
	response, err := transport.RoundTrip(outgoing)
	if err != nil {
		http.Error(writer, "upstream rejected or unavailable", http.StatusBadGateway)
		return
	}
	defer response.Body.Close()
	removeHopHeaders(response.Header)
	for name, values := range response.Header {
		for _, value := range values {
			writer.Header().Add(name, value)
		}
	}
	writer.WriteHeader(response.StatusCode)
	var dst io.Writer = writer
	mediaType, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.ContentLength < 0 || mediaType == "text/event-stream" {
		controller := http.NewResponseController(writer)
		if err := controller.Flush(); err == nil {
			dst = streamingWriter{writer, controller}
		} else if !errors.Is(err, http.ErrNotSupported) {
			return
		}
	}
	_, _ = io.Copy(dst, response.Body)
}

// Flush synchronously so a slow downstream still backpressures the upstream.
type streamingWriter struct {
	io.Writer
	controller *http.ResponseController
}

func (w streamingWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil {
		err = w.controller.Flush()
	}
	return n, err
}

func removeHopHeaders(header http.Header) {
	for _, connection := range header.Values("Connection") {
		for _, field := range strings.Split(connection, ",") {
			header.Del(strings.TrimSpace(field))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Keep-Alive", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(name)
	}
}
