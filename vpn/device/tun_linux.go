//go:build linux

package device

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type tun struct {
	file     *os.File
	name     string
	once     sync.Once
	undo     [][]string
	cancel   context.CancelFunc
	closeErr error
}

// Open creates an exclusively owned non-persistent TUN. With Configure enabled,
// only newly added interface-scoped resources are removed on Close. It does not
// enable forwarding or add NAT/firewall rules on behalf of the operator.
func Open(ctx context.Context, cfg Config) (PacketConn, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name := cfg.Name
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
	t := &tun{file: os.NewFile(uintptr(fd), ifr.Name()), name: ifr.Name()}
	if cfg.Configure {
		mtu := cfg.MTU
		if mtu == 0 {
			mtu = 1280
		}
		if err = t.command(ctx, "ip", "link", "set", "dev", t.name, "mtu", strconv.Itoa(mtu), "up"); err != nil {
			t.Close()
			return nil, err
		}
		for _, addr := range cfg.Addresses {
			if err = t.add(ctx, []string{"ip", "address", "add", addr, "dev", t.name}, []string{"ip", "address", "del", addr, "dev", t.name}); err != nil {
				t.Close()
				return nil, err
			}
		}
		for _, route := range cfg.Routes {
			family := "-4"
			if strings.Contains(route, ":") {
				family = "-6"
			}
			if err = t.add(ctx, []string{"ip", family, "route", "add", route, "dev", t.name}, []string{"ip", family, "route", "del", route, "dev", t.name}); err != nil {
				t.Close()
				return nil, err
			}
		}
		if len(cfg.DNS) > 0 {
			args := append([]string{"resolvectl", "dns", t.name}, cfg.DNS...)
			if err = t.add(ctx, args, []string{"resolvectl", "revert", t.name}); err != nil {
				t.Close()
				return nil, err
			}
			if err = t.command(ctx, "resolvectl", "domain", t.name, "~."); err != nil {
				t.Close()
				return nil, err
			}
		}
	}
	watchCtx, cancel := context.WithCancel(ctx)
	t.cancel = cancel
	go func() { <-watchCtx.Done(); _ = t.Close() }()
	return t, nil
}
func (t *tun) Name() string { return t.name }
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
func (t *tun) command(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
func (t *tun) add(ctx context.Context, do, undo []string) error {
	if err := t.command(ctx, do...); err != nil {
		return err
	}
	t.undo = append(t.undo, undo)
	return nil
}
func (t *tun) Close() error {
	t.once.Do(func() {
		if t.cancel != nil {
			t.cancel()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for i := len(t.undo) - 1; i >= 0; i-- {
			_ = t.command(ctx, t.undo[i]...)
		}
		t.closeErr = t.file.Close()
	})
	return t.closeErr
}
