//go:build !linux

package device

import (
	"context"
	"errors"
)

// Other hosts can use the portable SOCKS/HTTP client, or supply their platform's
// packet interface through PacketConn. System VPN adapters are explicit.
func Open(context.Context, Config) (PacketConn, error) {
	return nil, errors.New("built-in TUN adapter currently supports Linux; embed a platform PacketConn or use SOCKS/HTTP")
}
