//go:build linux

package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func socketControl(iface string) func(string, string, syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	return func(_, _ string, raw syscall.RawConn) error {
		var err error
		if e := raw.Control(func(fd uintptr) { err = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface) }); e != nil {
			return e
		}
		return err
	}
}

type osRoute struct {
	Dev     string `json:"dev"`
	Gateway string `json:"gateway"`
	Dst     string `json:"dst"`
}

func routeCommand(ctx context.Context, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (c *Client) prepareRoutes(endpoints []netip.Addr) error {
	if !c.cfg.TUN.Configure {
		return nil
	}
	undo, iface, err := pinEndpointRoutes(c.ctx, endpoints, c.cfg.EgressInterface)
	if err != nil {
		return err
	}
	c.undoRoutes = undo
	c.cfg.EgressInterface = iface
	return nil
}

// Only host routes created here are removed. Existing default routes remain
// intact; VPN defaults use /1 routes on their exclusively owned TUN instead.
func pinEndpointRoutes(ctx context.Context, endpoints []netip.Addr, iface string) (func(), string, error) {
	var undo [][]string
	cleanup := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for i := len(undo) - 1; i >= 0; i-- {
			_, _ = routeCommand(ctx, undo[i]...)
		}
	}
	if iface != "" {
		if _, err := net.InterfaceByName(iface); err != nil {
			return nil, "", err
		}
	}
	seen := map[netip.Addr]bool{}
	for _, ip := range endpoints {
		if seen[ip] {
			continue
		}
		seen[ip] = true
		family := "-4"
		if ip.Is6() {
			family = "-6"
		}
		args := []string{"-j", family, "route", "get", ip.String()}
		if iface != "" {
			args = append(args, "oif", iface)
		}
		raw, err := routeCommand(ctx, args...)
		if err != nil {
			cleanup()
			return nil, "", err
		}
		var routes []osRoute
		if err = json.Unmarshal(raw, &routes); err != nil || len(routes) != 1 || routes[0].Dev == "" {
			cleanup()
			return nil, "", errors.New("cannot determine physical egress route")
		}
		route := routes[0]
		if iface == "" {
			iface = route.Dev
		}
		if route.Dev != iface {
			cleanup()
			return nil, "", errors.New("multiple physical interfaces require an explicit egress_interface")
		}
		prefix := netip.PrefixFrom(ip, ip.BitLen()).String()
		raw, err = routeCommand(ctx, "-j", family, "route", "show", "exact", prefix)
		if err != nil {
			cleanup()
			return nil, "", err
		}
		var existing []osRoute
		if err = json.Unmarshal(raw, &existing); err != nil {
			cleanup()
			return nil, "", err
		}
		if len(existing) > 0 {
			for _, current := range existing {
				if current.Dev != route.Dev {
					cleanup()
					return nil, "", fmt.Errorf("existing VPN endpoint route for %s does not use %s", ip, route.Dev)
				}
			}
			continue
		}
		add := []string{family, "route", "add", prefix}
		if route.Gateway != "" {
			add = append(add, "via", route.Gateway)
		}
		add = append(add, "dev", route.Dev)
		if _, err = routeCommand(ctx, add...); err != nil {
			cleanup()
			return nil, "", err
		}
		del := append([]string(nil), add...)
		del[2] = "del"
		undo = append(undo, del)
	}
	return cleanup, iface, nil
}

func (c *Client) protectEndpoint(ctx context.Context, ip netip.Addr) error {
	if !c.cfg.TUN.Configure {
		return c.checkEndpointRoute(ip)
	}
	// The TUN may now own the default route. Always constrain route lookup
	// to the physical interface selected during startup.
	if c.cfg.EgressInterface == "" {
		return errors.New("physical egress unavailable")
	}
	undo, _, err := pinEndpointRoutes(ctx, []netip.Addr{ip}, c.cfg.EgressInterface)
	if err != nil {
		return err
	}
	previous := c.undoRoutes
	c.undoRoutes = func() {
		undo()
		if previous != nil {
			previous()
		}
	}
	return nil
}
