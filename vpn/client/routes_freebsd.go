//go:build freebsd

package client

import (
	"context"
	"errors"
	"net/netip"
)

// Keep the system's existing routes to all VPN endpoints. The device installs
// only split routes checked against these addresses, never a gateway override.
func (c *Client) prepareRoutes(endpoints []netip.Addr) error {
	if c.cfg.EgressInterface != "" {
		return errors.New("egress_interface is not supported on FreeBSD")
	}
	c.splitPeers = endpoints
	if c.cfg.DirectDevice != nil {
		if err := c.checkTUNRoutes(*c.cfg.DirectDevice); err != nil {
			return err
		}
	}
	return c.checkTUNRoutes(*c.cfg.TUN)
}

func (c *Client) protectEndpoint(_ context.Context, ip netip.Addr) error {
	if err := c.checkEndpointRoute(ip); err != nil {
		return err
	}
	c.splitPeers = append(c.splitPeers, ip)
	return nil
}
