//go:build freebsd

package device

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestFreeBSDPacketFraming(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	reader, writer := &tun{file: r}, &tun{file: w}
	for _, tc := range []struct {
		family uint32
		packet []byte
	}{{unix.AF_INET, []byte{0x45, 1, 2}}, {unix.AF_INET6, []byte{0x60, 3, 4}}} {
		want := binary.BigEndian.AppendUint32(nil, tc.family)
		want = append(want, tc.packet...)
		if err := writer.WritePacket(t.Context(), tc.packet); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 32)
		if n, err := r.Read(buf); err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("encoded %x, want %x, err %v", buf[:n], want, err)
		}
		if _, err := w.Write(want); err != nil {
			t.Fatal(err)
		}
		if p, err := reader.ReadPacket(t.Context()); err != nil || !bytes.Equal(p, tc.packet) {
			t.Fatalf("decoded %x, want %x, err %v", p, tc.packet, err)
		}
	}
	for _, bad := range [][]byte{{1}, {0, 0, 0, unix.AF_INET, 0x60}} {
		if _, err := w.Write(bad); err != nil {
			t.Fatal(err)
		}
		if _, err := reader.ReadPacket(t.Context()); err == nil {
			t.Fatalf("accepted bad TUN frame %x", bad)
		}
	}
}

func TestFreeBSDRejectDefaultRoutes(t *testing.T) {
	for _, prefix := range []string{"0.0.0.0/0", "::/0", "0.0.0.0/1", "8000::/1"} {
		for _, cfg := range []Config{{Addresses: []string{prefix}}, {Routes: []string{prefix}}} {
			if err := checkFreeBSDRoutes(cfg); err == nil || !strings.Contains(err.Error(), "default route") {
				t.Fatalf("prefix %s: %v", prefix, err)
			}
		}
	}
}

func TestFreeBSDManualTUN(t *testing.T) {
	if os.Getenv("VPN_PRIVILEGED_TUN") != "1" {
		t.Skip("requires permission to create TUNs")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	conn, err := Open(ctx, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	name := InterfaceName(conn, "")
	iface, err := net.InterfaceByName(name)
	if err != nil || !strings.HasPrefix(name, "tun") || iface.Flags&net.FlagUp != 0 {
		t.Fatal("expected an unconfigured kernel-named TUN", iface, err)
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := net.InterfaceByName(name); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cancellation left a TUN behind")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestFreeBSDPreservesIdleTUN(t *testing.T) {
	if os.Getenv("VPN_PRIVILEGED_TUN") != "1" {
		t.Skip("requires permission to create TUNs")
	}
	out, err := exec.Command(ifconfig, "tun", "create").Output()
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimSpace(string(out))
	if !isTUNUnit(name) {
		t.Fatalf("unexpected clone name %q", name)
	}
	defer func() {
		if err := exec.Command(ifconfig, name, "destroy").Run(); err != nil {
			t.Error(err)
		}
	}()
	before, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := Open(t.Context(), Config{Name: name}); err == nil {
		conn.Close()
		t.Fatal("opened an idle interface belonging to another service")
	}
	after, err := net.InterfaceByName(name)
	if err != nil || before.Index != after.Index || before.Flags != after.Flags {
		t.Fatalf("changed idle TUN: before %v, after %v, error %v", before, after, err)
	}
}

// Only run on an isolated FreeBSD test host with the example networks unused.
func TestFreeBSDTUNLifecycle(t *testing.T) {
	if os.Getenv("VPN_PRIVILEGED_TUN") != "1" {
		t.Skip("requires a private FreeBSD network and permission to create TUNs")
	}
	name := fmt.Sprintf("cvtest%d", os.Getpid())
	cfg := Config{Name: name, MTU: 1280, Configure: true, Addresses: []string{"192.0.2.2/24"}, Routes: []string{"198.18.0.0/24"}}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	route := func(ip string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", ip).CombinedOutput()
		if err != nil {
			t.Fatal(string(out), err)
		}
		return string(out)
	}
	before := route("default")
	conn, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.MTU != 1280 || InterfaceName(conn, "") != name {
		t.Fatal("interface name or MTU", iface, err)
	}
	if dupe, err := Open(ctx, cfg); err == nil {
		dupe.Close()
		t.Fatal("opened an existing TUN")
	}
	// An address on a second TUN must not displace the first TUN's static route.
	overlap := Config{Configure: true, Addresses: []string{"198.18.0.2/24"}}
	if second, err := Open(ctx, overlap); err == nil {
		second.Close()
		t.Fatal("connected route replaced an existing static route")
	} else if !strings.Contains(err.Error(), "conflicts with an existing route") {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.1", "198.18.0.1"} {
		if got := route(ip); !strings.Contains(got, "interface: "+name) {
			t.Fatalf("%s routed incorrectly: %s", ip, got)
		}
	}
	if got := route("default"); got != before {
		t.Fatalf("changed default route: %s", got)
	}
	next := cfg
	next.Addresses = []string{"192.0.2.3/24"}
	next.Routes = []string{"198.18.1.0/24"}
	if err = Reconfigure(ctx, conn, cfg, next); err != nil {
		t.Fatal(err)
	}
	conflict := cfg
	conflict.Routes = []string{"198.18.0.0/24", "198.18.0.0/24"}
	if err = Reconfigure(ctx, conn, next, conflict); err == nil {
		t.Fatal("duplicate route accepted")
	}
	addrs, err := iface.Addrs()
	if err != nil || !strings.Contains(fmt.Sprint(addrs), next.Addresses[0]) || strings.Contains(fmt.Sprint(addrs), cfg.Addresses[0]) {
		t.Fatal("configuration not restored", addrs, err)
	}
	if !strings.Contains(route("198.18.1.1"), name) || strings.Contains(route("198.18.0.1"), name) {
		t.Fatal("route rollback failed")
	}
	done := make(chan error, 1)
	go func() {
		for {
			if _, err := conn.ReadPacket(ctx); err != nil {
				done <- err
				return
			}
		}
	}()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock ReadPacket")
	}
	if _, err := net.InterfaceByName(name); err == nil || route("default") != before ||
		strings.Contains(route("198.18.1.1"), name) || strings.Contains(route("192.0.2.1"), name) {
		t.Fatal("TUN or route remained after close")
	}
	if failed, err := Open(ctx, conflict); err == nil {
		failed.Close()
		t.Fatal("expected partial setup failure")
	}
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("partial setup leaked TUN")
	}
}
