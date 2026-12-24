package vpn

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/mux"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
)

func init() { caddy.RegisterModule(Handler{}); caddy.RegisterModule(PacketWrapper{}) }

// Handler delegates VPN HTTP requests to a named server in the VPN app.
type Handler struct {
	Server  string `json:"server"`
	runtime *serverRuntime
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.vpn", New: func() caddy.Module { return new(Handler) }}
}
func (h *Handler) Provision(ctx caddy.Context) error {
	app, err := ctx.AppIfConfigured("vpn")
	if err != nil {
		return err
	}
	lease := app.(*App).serverLeases[h.Server]
	if lease == nil {
		return fmt.Errorf("VPN server %q is not configured", h.Server)
	}
	if srv, ok := ctx.Value(caddyhttp.ServerCtxKey).(*caddyhttp.Server); ok {
		srv.RegisterConnContext(server.HTTPConnContext)
	}
	h.runtime = lease.runtime
	return nil
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if !strings.HasPrefix(r.URL.Path, "/.well-known/") {
		return next.ServeHTTP(w, r)
	}
	h.runtime.engine.ServeHTTP(w, r)
	return nil
}
func (h *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if !d.AllArgs(&h.Server) {
		return d.ArgErr()
	}
	if d.NextBlock(0) {
		return d.Err("vpn handler takes only a server name")
	}
	return nil
}

// PacketWrapper handles the UDP socket owned by Caddy's HTTP app. The wrapper
// lifetime follows that socket, not the config generation that created it.
type PacketWrapper struct {
	Server  string `json:"server"`
	runtime *serverRuntime
}

func (PacketWrapper) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "caddy.packetconns.vpn", New: func() caddy.Module { return new(PacketWrapper) }}
}
func (w *PacketWrapper) Provision(ctx caddy.Context) error {
	app, err := ctx.AppIfConfigured("vpn")
	if err != nil {
		return err
	}
	lease := app.(*App).serverLeases[w.Server]
	if lease == nil {
		return fmt.Errorf("VPN server %q is not configured", w.Server)
	}
	if lease.config.Listen != "" {
		return errors.New("shared VPN packet wrapper and a standalone listen cannot be combined")
	}
	w.runtime = lease.runtime
	return nil
}
func (w *PacketWrapper) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if !d.AllArgs(&w.Server) {
		return d.ArgErr()
	}
	if d.NextBlock(0) {
		return d.Err("vpn packet wrapper takes only a server name")
	}
	return nil
}
func (w *PacketWrapper) WrapPacketConn(pc net.PacketConn) net.PacketConn {
	r := w.runtime
	retainServer(r)
	router, err := mux.New(pc, r.engine.Matches)
	if err != nil {
		releaseServer(r)
		return &failedPacketConn{PacketConn: pc, err: err}
	}
	go func() { _ = r.engine.ServeQUIC(router.Tunnel, router) }()
	go func() { <-router.Done(); releaseServer(r) }()
	return router.Default
}

type failedPacketConn struct {
	net.PacketConn
	err error
}

func (f *failedPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, f.err }
func (f *failedPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, f.err }

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
	_ caddy.Provisioner           = (*PacketWrapper)(nil)
	_ caddy.PacketConnWrapper     = (*PacketWrapper)(nil)
	_ caddyfile.Unmarshaler       = (*PacketWrapper)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
)
