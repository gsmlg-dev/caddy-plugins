// Package vpn registers a Caddy application containing both complete VPN
// clients and VPN servers. The HTTP and UDP modules are adapters to this app.
package vpn

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
	"go.uber.org/zap"
)

func init() { caddy.RegisterModule(new(App)) }

type App struct {
	Servers      map[string]server.Config `json:"servers,omitempty"`
	Clients      map[string]client.Config `json:"clients,omitempty"`
	ctx          caddy.Context
	logger       *zap.Logger
	serverLeases map[string]*serverLease
	clientLeases map[string]*clientRuntime
	tlsApp       *caddytls.TLS
	automate     map[string]struct{}
	cleanup      sync.Once
	cleanupErr   error
}

func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "vpn", New: func() caddy.Module { return new(App) }}
}

func (a *App) Provision(ctx caddy.Context) error {
	a.ctx = ctx
	a.logger = ctx.Logger()
	a.serverLeases = make(map[string]*serverLease)
	a.clientLeases = make(map[string]*clientRuntime)
	a.automate = make(map[string]struct{})
	if len(a.Servers) == 0 && len(a.Clients) == 0 {
		return errors.New("vpn requires at least one server or client")
	}
	replacer := caddy.NewReplacer()
	names := make(map[string]string)
	for name, cfg := range a.Servers {
		if name == "" {
			return errors.New("empty VPN server name")
		}
		for id, identity := range cfg.Identities {
			if cfg.AuthMode != "mtls" {
				identity.Token = replacer.ReplaceAll(identity.Token, "")
			}
			cfg.Identities[id] = identity
		}
		a.Servers[name] = cfg
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("VPN server %s: %w", name, err)
		}
		for _, hostname := range cfg.ServerNames {
			hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
			if previous, ok := names[hostname]; ok {
				return fmt.Errorf("VPN server name %s belongs to both %s and %s", hostname, previous, name)
			}
			names[hostname] = name
		}
		var tlsConfig *tls.Config
		if cfg.CertificateFile != "" {
			cert, err := tls.LoadX509KeyPair(cfg.CertificateFile, cfg.KeyFile)
			if err != nil {
				return fmt.Errorf("VPN TLS: %w", err)
			}
			tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		} else {
			if a.tlsApp == nil {
				app, err := ctx.App("tls")
				if err != nil {
					return err
				}
				a.tlsApp = app.(*caddytls.TLS)
			}
			policies := caddytls.ConnectionPolicies{&caddytls.ConnectionPolicy{ALPN: []string{protocol.ALPN, "h3"}}}
			if err := policies.Provision(ctx); err != nil {
				return err
			}
			tlsConfig = policies.TLSConfig(ctx)
			a.tlsApp.RegisterServerNames(cfg.ServerNames, []string{protocol.ALPN, "h3"})
			for _, hostname := range cfg.ServerNames {
				a.automate[hostname] = struct{}{}
			}
		}
		lease, err := acquireServer(name, cfg, tlsConfig)
		if err != nil {
			return err
		}
		a.serverLeases[name] = lease
	}
	for name, cfg := range a.Clients {
		if name == "" {
			return errors.New("empty VPN client name")
		}
		for outbound, remote := range cfg.Outbounds {
			if remote.ClientCertificateFile == "" && remote.ClientKeyFile == "" {
				remote.Token = replacer.ReplaceAll(remote.Token, "")
			}
			cfg.Outbounds[outbound] = remote
		}
		a.Clients[name] = cfg
		lease, err := acquireClient(name, cfg)
		if err != nil {
			return fmt.Errorf("VPN client %s: %w", name, err)
		}
		a.clientLeases[name] = lease
	}
	return nil
}

func (a *App) Start() error {
	if a.tlsApp != nil && len(a.automate) > 0 {
		if err := a.tlsApp.Manage(a.automate); err != nil {
			return err
		}
	}
	for name, lease := range a.serverLeases {
		if err := lease.activate(); err != nil {
			return fmt.Errorf("starting VPN server %s: %w", name, err)
		}
	}
	for _, c := range a.clientLeases {
		c.start(a.logger)
	}
	return nil
}
func (a *App) Stop() error { return a.Cleanup() }
func (a *App) Cleanup() error {
	a.cleanup.Do(func() {
		for _, c := range a.clientLeases {
			releaseClient(c)
		}
		for _, s := range a.serverLeases {
			a.cleanupErr = errors.Join(a.cleanupErr, s.release())
		}
	})
	return a.cleanupErr
}

type serverGeneration struct {
	snapshot server.Snapshot
	sequence uint64
}
type serverRuntime struct {
	name        string
	engine      *server.Engine
	refs        int
	mu          sync.Mutex
	generations map[*serverLease]serverGeneration
	sequence    uint64
	initial     server.Config
	standalone  net.PacketConn
}
type serverLease struct {
	runtime *serverRuntime
	config  server.Config
	tls     *tls.Config
	once    sync.Once
	err     error
}

var runtimes = struct {
	sync.Mutex
	servers map[string]*serverRuntime
	clients map[string]*clientRuntime
}{servers: make(map[string]*serverRuntime), clients: make(map[string]*clientRuntime)}

func acquireServer(name string, cfg server.Config, tc *tls.Config) (*serverLease, error) {
	runtimes.Lock()
	defer runtimes.Unlock()
	r := runtimes.servers[name]
	if r == nil {
		engine, err := server.New(cfg, tc)
		if err != nil {
			return nil, err
		}
		engine.SetEnabled(false)
		r = &serverRuntime{name: name, engine: engine, initial: cfg, generations: make(map[*serverLease]serverGeneration)}
		runtimes.servers[name] = r
	} else if cfg.Listen != r.initial.Listen || !reflect.DeepEqual(cfg.ServerNames, r.initial.ServerNames) {
		return nil, fmt.Errorf("VPN server %s: changing listener or SNI ownership requires restarting Caddy", name)
	}
	r.refs++
	return &serverLease{runtime: r, config: cfg, tls: tc}, nil
}

func (l *serverLease) activate() (err error) {
	r := l.runtime
	r.mu.Lock()
	defer r.mu.Unlock()
	previous := r.engine.Snapshot()
	if err := r.engine.Configure(l.config, l.tls); err != nil {
		return err
	}
	// If listener/device setup fails, this lease never enters generations.
	// Restore the last published policy before another lease can proceed.
	defer func() {
		if err != nil {
			err = errors.Join(err, r.engine.Restore(previous))
		}
	}()
	var pc net.PacketConn
	if l.config.Listen != "" && r.standalone == nil {
		var err error
		pc, err = net.ListenPacket("udp", l.config.Listen)
		if err != nil {
			return err
		}
	}
	if err := r.engine.StartDevices(); err != nil {
		if pc != nil {
			err = errors.Join(err, pc.Close())
		}
		return err
	}
	if pc != nil {
		r.standalone = pc
		go func() { _ = r.engine.ServeQUIC(pc, nil) }()
	}
	r.sequence++
	r.generations[l] = serverGeneration{snapshot: r.engine.Snapshot(), sequence: r.sequence}
	r.engine.SetEnabled(true)
	return nil
}
func (l *serverLease) release() error {
	l.once.Do(func() {
		r := l.runtime
		defer releaseServer(r)
		r.mu.Lock()
		defer r.mu.Unlock()
		released, active := r.generations[l]
		if !active {
			return
		}
		delete(r.generations, l)
		var newest *serverGeneration
		for _, g := range r.generations {
			g := g
			if newest == nil || g.sequence > newest.sequence {
				newest = &g
			}
		}
		if newest == nil {
			r.engine.SetEnabled(false)
			r.engine.Revoke()
			// The UDP wrapper may outlive the last active VPN configuration.
			l.err = r.engine.StopDevices()
		} else if released.sequence > newest.sequence {
			l.err = r.engine.Restore(newest.snapshot)
		}
	})
	return l.err
}
func retainServer(r *serverRuntime) { runtimes.Lock(); r.refs++; runtimes.Unlock() }
func releaseServer(r *serverRuntime) {
	runtimes.Lock()
	r.refs--
	if r.refs > 0 {
		runtimes.Unlock()
		return
	}
	delete(runtimes.servers, r.name)
	runtimes.Unlock()
	_ = r.engine.Close()
	r.mu.Lock()
	if r.standalone != nil {
		_ = r.standalone.Close()
	}
	r.mu.Unlock()
}

type clientRuntime struct {
	name, key string
	config    []byte
	first     *client.Client
	refs      int
	once      sync.Once
	done      chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
}

func acquireClient(name string, cfg client.Config) (*clientRuntime, error) {
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(encoded)
	key := hex.EncodeToString(sum[:])
	runtimes.Lock()
	defer runtimes.Unlock()
	if r := runtimes.clients[name]; r != nil {
		if r.key != key {
			return nil, errors.New("changing a running VPN client requires removing it before loading its replacement, or restarting Caddy")
		}
		r.refs++
		return r, nil
	}
	c, err := client.New(cfg)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &clientRuntime{
		name: name, key: key, config: encoded, first: c, refs: 1,
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	runtimes.clients[name] = r
	return r, nil
}

func releaseClient(r *clientRuntime) {
	runtimes.Lock()
	r.refs--
	if r.refs > 0 {
		runtimes.Unlock()
		return
	}
	delete(runtimes.clients, r.name)
	runtimes.Unlock()
	r.cancel()
	// Validation-only leases have no worker to close the provisioned client.
	r.once.Do(func() {
		_ = r.first.Close()
		close(r.done)
	})
	<-r.done
}

var (
	_ caddy.App          = (*App)(nil)
	_ caddy.Provisioner  = (*App)(nil)
	_ caddy.CleanerUpper = (*App)(nil)
)
