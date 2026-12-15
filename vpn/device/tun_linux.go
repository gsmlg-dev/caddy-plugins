//go:build linux

package device

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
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
	mu       sync.Mutex
	closed   bool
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
		if err = t.apply(ctx, cfg); err != nil {
			_ = t.Close()
			return nil, err
		}
	}
	watchCtx, cancel := context.WithCancel(ctx)
	t.cancel = cancel
	go func() { <-watchCtx.Done(); _ = t.Close() }()
	return t, nil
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

func (t *tun) reset(ctx context.Context) error {
	var failures []error
	var remaining [][]string
	for i := len(t.undo) - 1; i >= 0; i-- {
		if err := t.command(ctx, t.undo[i]...); err != nil {
			failures = append(failures, err)
			remaining = append(remaining, t.undo[i])
		}
	}
	slices.Reverse(remaining)
	t.undo = remaining
	return errors.Join(failures...)
}

func (t *tun) Reconfigure(ctx context.Context, old, next Config) (err error) {
	t.mu.Lock()
	fatal := false
	defer func() {
		t.mu.Unlock()
		if fatal {
			err = errors.Join(err, t.Close())
		}
	}()
	if t.closed {
		return os.ErrClosed
	}
	// A failed replacement must not strand a partial address, route or DNS
	// snapshot. Rollback also runs when the handshake context was cancelled.
	err = t.reset(ctx)
	if err == nil {
		err = t.apply(ctx, next)
	}
	if err == nil {
		return nil
	}
	rollback, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rollbackErr := t.reset(rollback)
	if rollbackErr == nil {
		rollbackErr = t.apply(rollback, old)
	}
	if rollbackErr != nil {
		// A partially restored interface cannot carry another session. Mark it
		// closed under the lock, then release it before Close takes the lock.
		t.closed = true
		fatal = true
		return errors.Join(err, fmt.Errorf("restore TUN configuration: %w", rollbackErr))
	}
	return err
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
		t.mu.Lock()
		defer t.mu.Unlock()
		t.closed = true
		t.closeErr = errors.Join(t.reset(ctx), t.file.Close())
	})
	return t.closeErr
}
