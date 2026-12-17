//go:build linux

package device

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func openTUN(_ context.Context, name string) (*tun, error) {
	if name == "" {
		name = "cvpn%d"
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open TUN (requires /dev/net/tun and CAP_NET_ADMIN): %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err = unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("create TUN: %w", err)
	}
	return &tun{file: os.NewFile(uintptr(fd), ifr.Name()), name: ifr.Name()}, nil
}

func (t *tun) apply(ctx context.Context, cfg Config) error {
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	if err := t.command(ctx, "ip", "link", "set", "dev", t.name, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	for _, addr := range cfg.Addresses {
		if err := t.add(ctx, []string{"ip", "address", "add", addr, "dev", t.name}, []string{"ip", "address", "del", addr, "dev", t.name}); err != nil {
			return err
		}
	}
	for _, route := range cfg.Routes {
		family := "-4"
		if strings.Contains(route, ":") {
			family = "-6"
		}
		if err := t.add(ctx, []string{"ip", family, "route", "add", route, "dev", t.name}, []string{"ip", family, "route", "del", route, "dev", t.name}); err != nil {
			return err
		}
	}
	if len(cfg.DNS) > 0 {
		args := append([]string{"resolvectl", "dns", t.name}, cfg.DNS...)
		if err := t.add(ctx, args, []string{"resolvectl", "revert", t.name}); err != nil {
			return err
		}
		if err := t.command(ctx, "resolvectl", "domain", t.name, "~."); err != nil {
			return err
		}
	}
	return nil
}

func (t *tun) ReadPacket(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := make([]byte, 65535)
	n, err := t.file.Read(p)
	if err != nil {
		return nil, err
	}
	return p[:n], nil
}

func (t *tun) WritePacket(ctx context.Context, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(p) == 0 || len(p) > 65535 {
		return errors.New("invalid IP packet size")
	}
	n, err := t.file.Write(p)
	if err == nil && n != len(p) {
		err = errors.New("short TUN write")
	}
	return err
}

func (t *tun) release() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(t.reset(ctx), t.file.Close())
}
