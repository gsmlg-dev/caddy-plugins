// Package hooks delivers local IP session notifications outside packet loops.
package hooks

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxSessions = 128

var running = make(chan struct{}, 8)

type Info struct {
	Role, SessionID, Interface, ClientID, Outbound, ClientIP, RemoteAddr, Protocol string
}

func Validate(paths ...string) error {
	for _, path := range paths {
		if path != "" && (!filepath.IsAbs(path) || strings.ContainsRune(path, 0)) {
			return errors.New("session hook requires an absolute executable path")
		}
	}
	return nil
}

type Dispatcher struct {
	mu      sync.Mutex
	last    map[string]chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	pending sync.WaitGroup
	slots   chan struct{}
	timeout time.Duration
}

func New() *Dispatcher {
	ctx, cancel := context.WithCancel(context.Background())
	return &Dispatcher{ctx: ctx, cancel: cancel, last: make(map[string]chan struct{}), slots: make(chan struct{}, maxSessions), timeout: 3 * time.Second}
}

type Session struct {
	d                        *Dispatcher
	key, connect, disconnect string
	mu                       sync.Mutex
	ready, ended             bool
	info                     Info
	lastActivity             atomic.Int64
}

// Reserve accounts for both events through completion of the disconnect.
// A new association can be refused without losing any earlier notification.
func (d *Dispatcher) Reserve(key, connect, disconnect string) (*Session, error) {
	if connect == "" && disconnect == "" {
		return nil, nil
	}
	select {
	case d.slots <- struct{}{}:
		return &Session{d: d, key: key, connect: connect, disconnect: disconnect}, nil
	default:
		slog.Warn("VPN session hook queue full", "name", key)
		return nil, errors.New("VPN session hook queue full")
	}
}

func (s *Session) Ready(info Info) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ready || s.ended {
		return
	}
	s.info = info
	s.Activity()
	s.ready = true
	if s.connect != "" {
		s.enqueue(s.connect, "connect", "")
	}
}

// Activity records the last observable inbound session traffic. Transport
// control packets are internal to QUIC and HTTP, so this is an upper bound.
func (s *Session) Activity() {
	if s != nil {
		s.lastActivity.Store(time.Now().UnixNano())
	}
}

func (s *Session) End(reason string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return
	}
	s.ended = true
	if !s.ready {
		<-s.d.slots
		return
	}
	if reason == "timeout" {
		slog.Info("VPN transport timed out", "session", s.info.SessionID, "protocol", s.info.Protocol, "since_last_session_data", time.Since(time.Unix(0, s.lastActivity.Load())))
	}
	s.enqueue(s.disconnect, "disconnect", reason)
}

func (s *Session) enqueue(path, event, reason string) {
	d := s.d
	done := make(chan struct{})
	d.mu.Lock()
	prev := d.last[s.key]
	d.last[s.key] = done
	d.pending.Add(1)
	d.mu.Unlock()
	go func() {
		defer d.pending.Done()
		defer func() {
			d.mu.Lock()
			if d.last[s.key] == done {
				delete(d.last, s.key)
			}
			close(done)
			d.mu.Unlock()
			if event == "disconnect" {
				<-d.slots
			}
		}()
		if prev != nil {
			<-prev
		}
		if path == "" {
			return
		}
		select {
		case running <- struct{}{}:
			defer func() { <-running }()
		case <-d.ctx.Done():
			return
		}
		ctx, cancel := context.WithTimeout(d.ctx, d.timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, path)
		isolate(cmd)
		// Nil standard streams go to the null device. Never collect script
		// output, inherit the Caddy environment or invoke a shell.
		i := s.info
		cmd.Env = []string{"VPN_EVENT=" + event, "VPN_ROLE=" + i.Role, "VPN_SESSION_ID=" + i.SessionID,
			"VPN_INTERFACE=" + i.Interface, "VPN_CLIENT_IP=" + i.ClientIP, "VPN_REMOTE_ADDR=" + i.RemoteAddr, "VPN_PROTOCOL=" + i.Protocol}
		if i.ClientID != "" {
			cmd.Env = append(cmd.Env, "VPN_CLIENT_ID="+i.ClientID)
		}
		if i.Outbound != "" {
			cmd.Env = append(cmd.Env, "VPN_OUTBOUND="+i.Outbound)
		}
		if reason != "" {
			cmd.Env = append(cmd.Env, "VPN_DISCONNECT_REASON="+reason)
		}
		if err := cmd.Run(); err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			slog.Warn("VPN session hook failed", "event", event, "name", s.key, "error", err)
		}
	}()
}

// Close drains after the owner has ended all sessions.
func (d *Dispatcher) Close() {
	timer := time.AfterFunc(5*time.Second, d.cancel)
	d.pending.Wait()
	timer.Stop()
	d.cancel()
}

func Reason(err error) string {
	var timeout net.Error
	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.Is(err, io.EOF), errors.Is(err, context.Canceled), errors.Is(err, net.ErrClosed):
		return "peer_close"
	case err != nil:
		return "transport_error"
	default:
		return "unknown"
	}
}
