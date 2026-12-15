//go:build !linux

package mdns

import (
	"errors"
	"net"
)

type socketHub struct{ family byte }

func subscribe(_ *net.Interface, _ byte, _ *Session) (*socketHub, error) {
	return nil, errors.New("mDNS reflection currently requires Linux")
}
func unsubscribe(_ *socketHub, _ *Session) {}
func (*socketHub) write(_ []byte, _ *net.UDPAddr) error {
	return errors.New("mDNS reflection currently requires Linux")
}
