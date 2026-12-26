//go:build !linux && !freebsd

package client

import (
	"context"
	"errors"
	"net/netip"
)

func (c *Client) prepareRoutes([]netip.Addr) error {
	if c.cfg.TUN.Configure {
		return errors.New("automatic TUN routing currently supports Linux and FreeBSD; configure a platform PacketConn adapter")
	}
	return nil
}

func (c *Client) protectEndpoint(_ context.Context, ip netip.Addr) error {
	if err := c.checkEndpointRoute(ip); err != nil {
		return err
	}
	c.splitPeers = append(c.splitPeers, ip)
	return nil
}
