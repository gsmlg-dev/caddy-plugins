//go:build freebsd

package device

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// FreeBSD <net/if_tun.h>, _IOW('t', n, int). These are not in x/sys/unix.
const (
	tunSetMode      = 0x8004745e
	tunSetHeader    = 0x80047460
	tunSetTransient = 0x80047462
	ifconfig        = "/sbin/ifconfig"
)

func isTUNUnit(name string) bool {
	suffix, ok := strings.CutPrefix(name, "tun")
	if !ok {
		return false
	}
	_, err := strconv.ParseUint(suffix, 10, 32)
	return err == nil
}

func openTUN(ctx context.Context, name string) (*tun, error) {
	if name == "tun" || strings.HasPrefix(name, "-") {
		return nil, errors.New("invalid FreeBSD TUN interface name")
	}
	// Clone first, even with an explicit name. Opening an existing /dev/tunN
	// could otherwise take over an idle interface belonging to another service.
	clone := "tun"
	if isTUNUnit(name) {
		clone = name
	}
	// Finish the clone before observing cancellation so we know what to release.
	out, err := exec.Command(ifconfig, clone, "create").Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return nil, fmt.Errorf("create FreeBSD %s (requires if_tuntap and network privileges): %w", clone, err)
	}
	// ifconfig prints the unit only if the kernel supplied its name.
	unit := clone
	if clone == "tun" {
		unit = strings.TrimSpace(string(out))
		if !isTUNUnit(unit) {
			return nil, fmt.Errorf("unexpected FreeBSD TUN clone name %q", unit)
		}
	}
	t := &tun{name: unit}
	destroy := func(cause error) error {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return errors.Join(cause, t.command(cleanup, ifconfig, unit, "destroy"))
	}
	fd, err := unix.Open("/dev/"+unit, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, destroy(fmt.Errorf("open /dev/%s: %w", unit, err))
	}
	if err = unix.IoctlSetPointerInt(fd, tunSetTransient, 1); err != nil {
		return nil, destroy(errors.Join(fmt.Errorf("TUNSTRANSIENT: %w", err), unix.Close(fd)))
	}
	// From here, last close destroys this clone, even after a rename or crash.
	if err = unix.IoctlSetPointerInt(fd, tunSetHeader, 1); err != nil {
		return nil, errors.Join(fmt.Errorf("TUNSIFHEAD: %w", err), unix.Close(fd))
	}
	// Broadcast mode makes an address prefix install a connected subnet.
	// The default point-to-point mode would require inventing a remote peer.
	if err = unix.IoctlSetPointerInt(fd, tunSetMode, unix.IFF_BROADCAST|unix.IFF_MULTICAST); err != nil {
		return nil, errors.Join(fmt.Errorf("TUNSIFMODE: %w", err), unix.Close(fd))
	}
	if name != "" && name != unit {
		if err = t.command(ctx, ifconfig, unit, "name", name); err != nil {
			return nil, errors.Join(err, unix.Close(fd))
		}
		t.name = name
	}
	t.file = os.NewFile(uintptr(fd), t.name)
	return t, nil
}

func (t *tun) apply(ctx context.Context, cfg Config) error {
	if len(cfg.DNS) > 0 {
		return errors.New("manage DNS externally on FreeBSD; omit TUN DNS on the client and server")
	}
	if err := checkFreeBSDRoutes(cfg); err != nil {
		return err
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	if err := t.command(ctx, ifconfig, t.name, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	for _, addr := range cfg.Addresses {
		p, err := netip.ParsePrefix(addr)
		if err != nil {
			return err
		}
		family := "inet"
		if p.Addr().Is6() {
			family = "inet6"
		}
		if err := t.add(ctx, []string{ifconfig, t.name, family, addr, "alias"},
			[]string{ifconfig, t.name, family, p.Addr().String(), "-alias"}); err != nil {
			return err
		}
	}
	for _, route := range cfg.Routes {
		p, err := netip.ParsePrefix(route)
		if err != nil {
			return err
		}
		family := "-inet"
		if p.Addr().Is6() {
			family = "-inet6"
		}
		cmd := func(action string) []string {
			return []string{"/sbin/route", "-n", action, family, p.Masked().String(), "-interface", t.name}
		}
		if err := t.add(ctx, cmd("add"), cmd("delete")); err != nil {
			return err
		}
	}
	return nil
}

// TUNSIFHEAD prefixes every packet with its address family in network order.
func packetFamily(p []byte) (uint32, error) {
	if len(p) == 0 || len(p) > 65535 {
		return 0, errors.New("invalid IP packet size")
	}
	switch p[0] >> 4 {
	case 4:
		return unix.AF_INET, nil
	case 6:
		return unix.AF_INET6, nil
	default:
		return 0, errors.New("invalid IP packet version")
	}
}

func (t *tun) ReadPacket(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	buf := make([]byte, 4+65535)
	n, err := t.file.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 5 {
		return nil, io.ErrUnexpectedEOF
	}
	p := buf[4:n]
	family, err := packetFamily(p)
	if err != nil || binary.BigEndian.Uint32(buf) != family {
		return nil, errors.New("invalid FreeBSD TUN address family")
	}
	return p, nil
}

func (t *tun) WritePacket(ctx context.Context, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	family, err := packetFamily(p)
	if err != nil {
		return err
	}
	buf := make([]byte, 4+len(p))
	binary.BigEndian.PutUint32(buf, family)
	copy(buf[4:], p)
	n, err := t.file.Write(buf)
	if err == nil && n != len(buf) {
		return io.ErrShortWrite
	}
	return err
}

func (t *tun) release() error {
	// TUNSTRANSIENT removes only routes still attached to this interface.
	// A route that an administrator moved elsewhere must survive shutdown.
	return t.file.Close()
}
