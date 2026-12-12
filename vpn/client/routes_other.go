//go:build !linux

package client

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
)

func socketControl(iface string) func(string, string, syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	return func(string, string, syscall.RawConn) error {
		return errors.New("egress_interface requires a platform socket adapter")
	}
}
func prepareRoutes(context.Context, []netip.Addr, string) (func(), string, error) {
	return nil, "", errors.New("automatic TUN routing currently supports Linux; configure a platform PacketConn adapter")
}
