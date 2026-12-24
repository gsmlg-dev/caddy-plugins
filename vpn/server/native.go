package server

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/dhcp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/hooks"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
)

const (
	nativeAuthenticationTimeout = 10 * time.Second
	maxPendingNativeConnections = 32
)

// nativeAuthentication owns the pending quota until authentication, expiry or
// connection close. A single state transition decides whether expiry may close
// the connection, even when a stopped timer's callback is already running.
type nativeAuthentication struct {
	mu            sync.Mutex
	authenticated bool
	finished      bool
	timer         *time.Timer
	deadline      time.Time
	onExpired     func()
	release       func()
}

func newNativeAuthentication(deadline time.Time, onExpired, release func()) *nativeAuthentication {
	a := &nativeAuthentication{deadline: deadline, onExpired: onExpired, release: sync.OnceFunc(release)}
	a.timer = time.AfterFunc(time.Until(deadline), a.expire)
	return a
}

func (a *nativeAuthentication) authenticate() bool {
	a.mu.Lock()
	if a.finished {
		a.mu.Unlock()
		return false
	}
	if !a.authenticated && !time.Now().Before(a.deadline) {
		a.finished = true
		a.timer.Stop()
		a.mu.Unlock()
		a.release()
		a.onExpired()
		return false
	}
	a.authenticated = true
	a.timer.Stop()
	a.mu.Unlock()
	a.release()
	return true
}

func (a *nativeAuthentication) expire() {
	a.mu.Lock()
	if a.finished || a.authenticated {
		a.mu.Unlock()
		return
	}
	a.finished = true
	a.mu.Unlock()
	a.release()
	a.onExpired()
}

func (a *nativeAuthentication) close() {
	a.mu.Lock()
	a.finished = true
	a.timer.Stop()
	a.mu.Unlock()
	a.release()
}

type nativeSession struct {
	engine         *Engine
	conn           *quic.Conn
	mu             sync.Mutex
	identity       string
	associations   map[uint64]*association
	nextID         uint64
	workers        sync.WaitGroup
	authentication *nativeAuthentication
}

func (e *Engine) serveNative(conn *quic.Conn, authentication *nativeAuthentication) {
	s := &nativeSession{engine: e, conn: conn, associations: make(map[uint64]*association), nextID: 1, authentication: authentication}
	s.workers.Add(1)
	go func() { defer s.workers.Done(); s.receiveDatagrams() }()
	limit := make(chan struct{}, 256)
	var acceptErr error
acceptLoop:
	for {
		stream, err := conn.AcceptStream(conn.Context())
		if err != nil {
			acceptErr = err
			break
		}
		select {
		case limit <- struct{}{}:
		case <-conn.Context().Done():
			acceptErr = context.Cause(conn.Context())
			stream.CancelRead(0)
			break acceptLoop
		}
		s.workers.Add(1)
		go func() { defer s.workers.Done(); defer func() { <-limit }(); s.handleStream(stream) }()
	}
	// AcceptStream may report a timeout before the connection context
	// has been canceled. Preserve its terminal error for notifications.
	s.mu.Lock()
	pending := make([]*association, 0, len(s.associations))
	for _, a := range s.associations {
		pending = append(pending, a)
	}
	s.mu.Unlock()
	for _, a := range pending {
		_ = a.end(hooks.Reason(acceptErr))
	}
	s.workers.Wait()
}

func (s *nativeSession) receiveDatagrams() {
	for {
		data, err := s.conn.ReceiveDatagram(s.conn.Context())
		if err != nil {
			return
		}
		id, p, err := protocol.DecodeDatagram(data)
		if err != nil {
			continue
		}
		s.mu.Lock()
		a := s.associations[id]
		s.mu.Unlock()
		if a != nil {
			_ = a.Write(s.conn.Context(), p)
		}
	}
}

func (s *nativeSession) handleStream(stream *quic.Stream) {
	defer stream.Close()
	defer stream.CancelRead(0)
	_ = stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	var open protocol.Open
	if err := protocol.ReadControl(stream, &open); err != nil {
		_ = protocol.WriteControl(stream, failure("bad_request"))
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	var cert *identity
	if cc := s.engine.config.Load(); cc.clientCAs != nil {
		state := s.conn.ConnectionState().TLS
		cert = cc.certificateIdentity(&state)
		if cert == nil || open.Token != "" {
			_ = s.conn.CloseWithError(protocol.NativeAuthenticationFailed, "")
			return
		}
	}
	i, err := s.engine.authorize(open, cert)
	if err != nil {
		_ = protocol.WriteControl(stream, failure("unauthorized"))
		return
	}
	s.mu.Lock()
	if s.identity != "" && s.identity != i.name {
		s.mu.Unlock()
		_ = protocol.WriteControl(stream, failure("identity_mismatch"))
		return
	}
	s.identity = i.name
	s.mu.Unlock()
	if !s.authentication.authenticate() {
		return
	}
	if open.Mode == "tcp" {
		conn, release, err := s.engine.dialTCP(s.conn.Context(), i, open.Target)
		if err != nil {
			_ = protocol.WriteControl(stream, failure("destination_denied"))
			return
		}
		defer release()
		defer conn.Close()
		if err = protocol.WriteControl(stream, protocol.Reply{Version: protocol.Version, Status: "ok", SessionID: newSessionID()}); err != nil {
			return
		}
		relayTCP(s.conn.Context(), stream, conn)
		return
	}
	if !s.conn.ConnectionState().SupportsDatagrams.Remote {
		_ = protocol.WriteControl(stream, failure("datagrams_required"))
		return
	}
	a, err := s.engine.openAssociation(s.conn.Context(), i, open, 1280)
	if err != nil {
		code := "association_denied"
		if errors.Is(err, dhcp.ErrUnavailable) {
			code = "lease_unavailable"
		}
		_ = protocol.WriteControl(stream, failure(code))
		return
	}
	defer a.end("transport_error")
	s.mu.Lock()
	id := uint64(0)
	if open.Mode == "udp" {
		id = s.nextID
		s.nextID++
		if id > protocol.MaxVarint {
			s.mu.Unlock()
			return
		}
	}
	if old, exists := s.associations[id]; exists && !old.closed.Load() {
		s.mu.Unlock()
		_ = protocol.WriteControl(stream, failure("context_busy"))
		return
	}
	a.reply.ContextID = id
	s.associations[id] = a
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.associations[id] == a {
			delete(s.associations, id)
		}
		s.mu.Unlock()
	}()
	if err = protocol.WriteControl(stream, a.reply); err != nil {
		return
	}
	a.ready("quic", s.conn.RemoteAddr().String())
	ctx, cancel := context.WithCancel(s.conn.Context())
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = a.end(hooks.Reason(context.Cause(ctx))); stream.CancelRead(0) })
	defer stop()
	waitDiscovery := a.sendDiscovery(ctx, cancel, func(typ uint64, p []byte) error { return protocol.WriteCapsule(stream, typ, p) })
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		defer cancel()
		if a.reflector != nil {
			for {
				capsule, err := protocol.ReadCapsule(stream)
				if err != nil {
					_ = a.end(hooks.Reason(err))
					return
				}
				if capsule.Type == protocol.CapsuleMDNS {
					a.reflector.Receive(capsule.Data)
				}
			}
		}
		var one [1]byte
		_, err := stream.Read(one[:])
		_ = a.end(hooks.Reason(err))
	}()
	for {
		p, err := a.Read(ctx)
		if err != nil {
			break
		}
		if a.mode == "ip" && len(p) > a.reply.MTU {
			continue
		}
		frame, err := protocol.EncodeDatagram(id, p)
		if err != nil {
			continue
		}
		if err = s.conn.SendDatagram(frame); err != nil {
			var tooLarge *quic.DatagramTooLargeError
			if errors.As(err, &tooLarge) {
				_ = s.conn.CloseWithError(2, "path MTU insufficient; reconnect using HTTP capsules")
			}
			break
		}
	}
	cancel()
	stream.CancelRead(0)
	<-readDone
	_ = stream.SetWriteDeadline(time.Now())
	waitDiscovery()
}

var _ io.ReadWriteCloser = (*quic.Stream)(nil)
