package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/dhcp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/hooks"
	"github.com/gsmlg-dev/caddy-plugins/vpn/mdns"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type datagramServerKey struct{}

type httpPeerKey struct{}

type httpPeer struct {
	once sync.Once
	name string
}

// HTTPConnContext pins the first admitted node for the lifetime of an HTTP
// connection. A reload can revoke a mapping, but reassigning its SAN to a
// different identity requires a new connection. Install as http.Server.ConnContext.
func HTTPConnContext(ctx context.Context, _ net.Conn) context.Context {
	if ctx.Value(httpPeerKey{}) != nil {
		return ctx
	}
	return context.WithValue(ctx, httpPeerKey{}, new(httpPeer))
}

func (c *configuration) httpIdentity(r *http.Request) *identity {
	if r.TLS == nil || strings.HasPrefix(r.Host, "[") {
		return nil
	}
	host := r.Host
	if h, port, err := net.SplitHostPort(host); err == nil {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil
		}
		host = h
	}
	auth := r.Header.Values("Authorization")
	var i *identity
	if c.clientCAs == nil {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if !c.names[host] || !strings.EqualFold(strings.TrimSuffix(r.TLS.ServerName, "."), host) ||
			len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
			return nil
		}
		var err error
		i, err = c.authenticate(strings.TrimPrefix(auth[0], "Bearer "))
		if err != nil {
			return nil
		}
	} else {
		if len(auth) != 0 || protocol.CanonicalDNSName(host) != protocol.CanonicalDNSName(r.TLS.ServerName) {
			return nil
		}
		i = c.certificateIdentity(r.TLS)
		if i == nil {
			return nil
		}
	}
	if peer, ok := r.Context().Value(httpPeerKey{}).(*httpPeer); ok {
		peer.once.Do(func() { peer.name = i.name })
		if peer.name != i.name {
			return nil
		}
	}
	return i
}

func unwrap(w http.ResponseWriter) http.ResponseWriter {
	for {
		next, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return w
		}
		w = next.Unwrap()
	}
}

// ServeHTTP handles standard CONNECT-IP/CONNECT-UDP and the documented private
// duplex POST TCP endpoint. HTTP/1 is deliberately not a supported transport.
func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx, releaseRequest := e.requestContext(r.Context())
	defer releaseRequest()
	r = r.WithContext(ctx)
	// The request and its packet association can be canceled together.
	// Interrupt flow-controlled I/O once, directly on the underlying stream.
	// Caddy's idle timeout wrapper updates handler-owned state during writes
	// and flushes, so a cancellation goroutine must not mutate that state.
	controller := http.NewResponseController(unwrap(w))
	interrupt := sync.OnceFunc(func() {
		now := time.Now()
		_ = controller.SetWriteDeadline(now)
		_ = controller.SetReadDeadline(now)
	})
	deadlineDone := make(chan struct{})
	stopDeadline := context.AfterFunc(ctx, func() {
		defer close(deadlineDone)
		interrupt()
	})
	defer func() {
		if !stopDeadline() {
			<-deadlineDone
		}
	}()
	// Admission precedes discovery, path parsing and all protocol hints.
	grant := e.config.Load().httpIdentity(r)
	if grant == nil || !e.enabled.Load() {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if r.ProtoMajor != 2 && r.ProtoMajor != 3 {
		http.Error(w, "HTTP/2 or HTTP/3 required", http.StatusHTTPVersionNotSupported)
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/.well-known/vpn" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"version": protocol.Version, "transports": []string{"quic", "h3", "h2"}, "ip_path": protocol.IPPath, "tcp_method": "POST"})
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "query not allowed", http.StatusBadRequest)
		return
	}
	mode, target, err := protocol.ParseTargetPath(r.URL.EscapedPath())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if mode == "tcp" {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/octet-stream" {
			http.Error(w, "duplex POST required", http.StatusMethodNotAllowed)
			return
		}
	} else {
		proto := r.Header.Get(":protocol")
		if r.ProtoMajor == 3 {
			proto = r.Proto
		}
		if r.Method != http.MethodConnect || proto != "connect-"+mode || r.Header.Get("Capsule-Protocol") != "?1" {
			http.Error(w, "Extended CONNECT and Capsule-Protocol required", http.StatusBadRequest)
			return
		}
	}
	open := protocol.Open{Version: protocol.Version, Mode: mode, Target: target}
	if mode == "ip" {
		for _, offer := range r.Header.Values("X-VPN-MDNS") {
			if strings.HasPrefix(offer, mdns.CapabilityPrefix) {
				open.Capabilities = append(open.Capabilities, offer)
			}
		}
		if r.Header.Get(protocol.DHCPOptionsHeader) == "1" {
			open.Capabilities = append(open.Capabilities, protocol.DHCPOptionsCapability)
		}
	}
	if value := r.Header.Get("X-VPN-MTU"); value != "" {
		n, er := strconv.Atoi(value)
		if er != nil {
			http.Error(w, "invalid MTU", 400)
			return
		}
		open.MTU = n
	}
	i, err := e.authorize(open, grant)
	if err != nil {
		if errors.Is(err, errModeDenied) {
			http.Error(w, "mode denied", http.StatusForbidden)
		} else {
			http.Error(w, "Bad Request", http.StatusBadRequest)
		}
		return
	}
	if mode == "tcp" {
		e.serveHTTPTCP(w, r, i, open)
		return
	}
	var hs *http3.Stream
	useDatagrams := false
	if r.ProtoMajor == 3 && r.Header.Get("X-VPN-Datagrams") != "off" && r.Context().Value(datagramServerKey{}) == true {
		if settings, ok := unwrap(w).(http3.Settingser); ok {
			select {
			case <-settings.ReceivedSettings():
				useDatagrams = settings.Settings().EnableDatagrams
			case <-r.Context().Done():
				return
			case <-time.After(5 * time.Second):
				http.Error(w, "HTTP/3 SETTINGS timeout", http.StatusRequestTimeout)
				return
			}
		}
	}
	maxMTU := 0
	if useDatagrams {
		maxMTU = 1280
	}
	a, err := e.openAssociation(r.Context(), i, open, maxMTU)
	if err != nil {
		if errors.Is(err, dhcp.ErrUnavailable) {
			w.Header().Set("X-VPN-Error", "lease_unavailable")
		}
		http.Error(w, "association denied", http.StatusForbidden)
		return
	}
	defer a.end("transport_error")
	// A replacement IP session can retire this association independently of
	// the HTTP request, even before the first configuration write completes.
	ctx, cancel := a.ctx, a.cancel
	var workers sync.WaitGroup
	waitDiscovery := func() {}
	packetDeadlineDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(packetDeadlineDone)
		// Packet upload EOF ends the whole association. Interrupt both
		// directions before waiting for any flow-controlled output to finish.
		interrupt()
		_ = a.end(hooks.Reason(context.Cause(ctx)))
		_ = r.Body.Close()
	})
	defer func() {
		cancel()
		if !stop() {
			<-packetDeadlineDone
		}
		workers.Wait()
		waitDiscovery()
		if hs != nil {
			hs.CancelRead(0)
			_ = hs.Close()
		}
	}()

	a.reply.ContextID = 0
	encoded, err := protocol.EncodeConfig(a.reply)
	if err != nil {
		http.Error(w, "configuration error", http.StatusInternalServerError)
		return
	}
	w.Header().Set(protocol.ConfigHeader, encoded)
	w.Header().Set("Capsule-Protocol", "?1")
	w.Header().Set("Cache-Control", "no-store")
	if useDatagrams {
		w.Header().Set("X-VPN-Datagrams", "on")
	} else {
		w.Header().Set("X-VPN-Datagrams", "off")
	}

	// Read uploads before writing even the response headers or initial IP
	// configuration. Queue control replies so a blocked configuration write
	// cannot prevent detecting upload EOF, and preserve configuration order.
	addressRequests := make(chan []byte, 16)
	workers.Add(1)
	go func() {
		defer workers.Done()
		defer cancel()
		requestIDs := make(map[uint64]bool)
		for {
			capsule, err := protocol.ReadCapsule(r.Body)
			if err != nil {
				_ = a.end(hooks.Reason(err))
				return
			}
			switch capsule.Type {
			case protocol.CapsuleMDNS:
				if a.reflector != nil {
					a.reflector.Receive(capsule.Data)
				}
			case protocol.CapsuleDatagram:
				id, p, err := protocol.DecodeDatagram(capsule.Data)
				if err == nil && id == 0 {
					_ = a.Write(ctx, p)
				}
			case protocol.CapsuleAddressRequest:
				if mode == "ip" {
					requests, err := protocol.DecodeAddresses(capsule.Data)
					if err != nil {
						return
					}
					for _, request := range requests {
						if request.RequestID == 0 || requestIDs[request.RequestID] || len(requestIDs) >= 4096 {
							return
						}
						requestIDs[request.RequestID] = true
					}
					select {
					case addressRequests <- capsule.Data:
					default:
						return
					}
				}
			}
		}
	}()
	w.WriteHeader(http.StatusOK)
	var writer io.Writer = &flushWriter{w: w}
	if r.ProtoMajor == 3 {
		if h, ok := unwrap(w).(http3.HTTPStreamer); ok {
			hs = h.HTTPStream()
			writer = hs
		}
	}
	if hs == nil {
		if err := http.NewResponseController(w).Flush(); err != nil {
			return
		}
	}
	var writeMu sync.Mutex
	writeCapsule := func(typ uint64, p []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return protocol.WriteCapsule(writer, typ, p)
	}
	if mode == "ip" {
		if err = sendIPConfiguration(writeCapsule, a.reply); err != nil {
			return
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer cancel()
			for {
				select {
				case <-ctx.Done():
					return
				case data := <-addressRequests:
					if err := respondAddressRequest(writeCapsule, a.reply, data); err != nil {
						return
					}
				}
			}
		}()
	}
	a.ready("h"+strconv.Itoa(r.ProtoMajor), r.RemoteAddr)
	waitDiscovery = a.sendDiscovery(ctx, cancel, writeCapsule)
	if useDatagrams && hs != nil {
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer cancel()
			for {
				data, err := hs.ReceiveDatagram(ctx)
				if err != nil {
					return
				}
				id, p, err := protocol.DecodeDatagram(data)
				if err == nil && id == 0 {
					_ = a.Write(ctx, p)
				}
			}
		}()
	}
	for {
		p, err := a.Read(ctx)
		if err != nil {
			break
		}
		if mode == "ip" && len(p) > a.reply.MTU {
			continue
		}
		data, err := protocol.EncodeDatagram(0, p)
		if err != nil {
			continue
		}
		if useDatagrams && hs != nil {
			err = hs.SendDatagram(data)
			if err != nil {
				var tooLarge *quic.DatagramTooLargeError
				if errors.As(err, &tooLarge) {
					hs.CancelWrite(0x33)
				}
				break
			}
		} else if err = writeCapsule(protocol.CapsuleDatagram, data); err != nil {
			break
		}
	}
}

type flushWriter struct{ w http.ResponseWriter }

func (w *flushWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err == nil {
		err = http.NewResponseController(w.w).Flush()
	}
	return n, err
}

// net/http ends both sides of an HTTP request on handler return. For
// negotiated TCP streams a zero-length response frame signals target FIN
// without closing the client's upload or canceling the request context.
type httpDuplex struct {
	io.ReadCloser
	w      http.ResponseWriter
	framed bool
}

func (d *httpDuplex) Write(p []byte) (int, error) {
	if !d.framed {
		return (&flushWriter{d.w}).Write(p)
	}
	written := 0
	for len(p) != 0 {
		n := min(len(p), 65535)
		var header [2]byte
		binary.BigEndian.PutUint16(header[:], uint16(n))
		if _, err := d.w.Write(header[:]); err != nil {
			return written, err
		}
		sent, err := (&flushWriter{d.w}).Write(p[:n])
		written += sent
		if err != nil {
			return written, err
		}
		if sent < n {
			return written, io.ErrShortWrite
		}
		p = p[n:]
	}
	return written, nil
}

func (d *httpDuplex) CloseWrite() error {
	if !d.framed {
		return d.Close()
	}
	_, err := (&flushWriter{d.w}).Write([]byte{0, 0})
	return err
}

func (e *Engine) serveHTTPTCP(w http.ResponseWriter, r *http.Request, i *identity, open protocol.Open) {
	conn, release, err := e.dialTCP(r.Context(), i, open.Target)
	if err != nil {
		http.Error(w, "destination denied", http.StatusForbidden)
		return
	}
	defer release()
	defer conn.Close()
	reply := protocol.Reply{Version: protocol.Version, Status: "ok", SessionID: newSessionID()}
	encoded, err := protocol.EncodeConfig(reply)
	if err != nil {
		http.Error(w, "configuration error", 500)
		return
	}
	w.Header().Set(protocol.ConfigHeader, encoded)
	w.Header().Set("Content-Type", protocol.TCPContentType)
	framed := r.Header.Get(protocol.TCPFramingHeader) == protocol.TCPFramingLength16
	if framed {
		w.Header().Set(protocol.TCPFramingHeader, protocol.TCPFramingLength16)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	if !framed && r.ProtoMajor == 3 {
		// Older clients stream the raw POST through the low-level H3 API.
		if h, ok := unwrap(w).(http3.HTTPStreamer); ok {
			stream := h.HTTPStream()
			defer stream.CancelRead(0)
			_ = relayTCP(r.Context(), stream, conn)
			return
		}
	}
	duplex := &httpDuplex{ReadCloser: r.Body, w: w, framed: framed}
	if err := relayTCP(r.Context(), duplex, conn); err != nil && framed && r.Context().Err() == nil {
		// Don't translate a failed transfer into a clean HTTP end-of-stream.
		panic(http.ErrAbortHandler)
	}
}

func sendIPConfiguration(write func(uint64, []byte) error, reply protocol.Reply) error {
	addresses := make([]protocol.Address, 0, len(reply.Addresses))
	for _, raw := range reply.Addresses {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		addresses = append(addresses, protocol.Address{Prefix: p})
	}
	encoded, err := protocol.EncodeAddresses(addresses)
	if err != nil {
		return err
	}
	if err = write(protocol.CapsuleAddressAssign, encoded); err != nil {
		return err
	}
	prefixes := make([]netip.Prefix, 0, len(reply.Routes))
	for _, raw := range reply.Routes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		prefixes = append(prefixes, p)
	}
	routes, err := protocol.RoutesFromPrefixes(prefixes)
	if err != nil {
		return err
	}
	encoded, err = protocol.EncodeRoutes(routes)
	if err != nil {
		return err
	}
	return write(protocol.CapsuleRouteAdvertisement, encoded)
}

func respondAddressRequest(write func(uint64, []byte) error, reply protocol.Reply, data []byte) error {
	requested, err := protocol.DecodeAddresses(data)
	if err != nil {
		return err
	}
	prefixes := make([]netip.Prefix, 0, len(reply.Addresses))
	for _, raw := range reply.Addresses {
		p, _ := netip.ParsePrefix(raw)
		prefixes = append(prefixes, p)
	}
	assigned, err := protocol.AnswerAddressRequest(requested, prefixes)
	if err != nil {
		return err
	}
	encoded, err := protocol.EncodeAddresses(assigned)
	if err != nil {
		return err
	}
	return write(protocol.CapsuleAddressAssign, encoded)
}
