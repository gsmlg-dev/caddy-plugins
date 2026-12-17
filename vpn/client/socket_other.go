//go:build !linux

package client

import (
	"errors"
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
