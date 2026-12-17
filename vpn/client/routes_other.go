//go:build !linux && !freebsd

package client

import (
	"errors"
	"net/netip"
)

func (c *Client) prepareRoutes([]netip.Addr) error {
	if c.cfg.TUN.Configure {
		return errors.New("automatic TUN routing currently supports Linux and FreeBSD; configure a platform PacketConn adapter")
	}
	return nil
}
