//go:build !go1.27 || http2legacy

package client

import (
	"context"
	"net"
)

// The original x/net transport accepts Extended CONNECT pseudo-headers.
func newPacketH2(_ context.Context, conn net.Conn) (h2Client, error) {
	return newStandardH2(conn)
}
