//go:build linux

package device

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This opt-in test touches only its own temporary interface and routes. It
// does not enable forwarding or change NAT, firewall, or host default routes.
func TestLinuxTUNLifecycle(t *testing.T) {
	if os.Getenv("VPN_PRIVILEGED_TUN") != "1" {
		t.Skip("requires Linux /dev/net/tun and CAP_NET_ADMIN; set VPN_PRIVILEGED_TUN=1")
	}
	name := fmt.Sprintf("cvtest%d", os.Getpid())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tun, err := Open(ctx, Config{Name: name, MTU: 1280, Configure: true, Addresses: []string{"10.254.231.1/30"}, Routes: []string{"10.254.231.2/32"}})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()
	packet := make([]byte, 32)
	packet[0] = 0x45
	packet[8] = 64
	packet[9] = 1
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:16], []byte{10, 254, 231, 2})
	copy(packet[16:20], []byte{10, 254, 231, 1})
	packet[20] = 8
	packet[24] = 0x52
	packet[27] = 1
	copy(packet[28:], []byte("test"))
	binary.BigEndian.PutUint16(packet[22:24], packetChecksum(packet[20:]))
	binary.BigEndian.PutUint16(packet[10:12], packetChecksum(packet[:20]))
	if err = tun.WritePacket(ctx, packet); err != nil {
		t.Fatal(err)
	}
	for {
		reply, err := tun.ReadPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(reply) >= 28 && reply[0]>>4 == 4 && reply[9] == 1 && reply[int(reply[0]&15)*4] == 0 {
			break
		}
	}
	if err = tun.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = net.InterfaceByName(name); err == nil {
		t.Fatal("temporary TUN remains after Close")
	}
}
func packetChecksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) > 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	return ^uint16(sum)
}

func TestLinuxReplaceConfigurationRollback(t *testing.T) {
	if os.Getenv("VPN_PRIVILEGED_TUN") != "1" {
		t.Skip("requires isolated Linux network namespace and CAP_NET_ADMIN")
	}
	cfg := Config{Name: fmt.Sprintf("cvswap%d", os.Getpid()), MTU: 1280, Configure: true, Addresses: []string{"10.74.0.2/32"}, Routes: []string{"10.75.0.0/24"}}
	ctx := t.Context()
	conn, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	next := cfg
	next.Addresses = []string{"10.74.0.3/32"}
	next.Routes = []string{"10.76.0.0/24"}
	if err = Reconfigure(ctx, conn, cfg, next); err != nil {
		t.Fatal(err)
	}
	fail := cfg
	fail.Routes = []string{"10.77.0.0/24", "10.77.0.0/24"}
	if err = Reconfigure(ctx, conn, next, fail); err == nil {
		t.Fatal("duplicate route succeeded")
	}
	iface, err := net.InterfaceByName(cfg.Name)
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, addr := range addresses {
		if addr.String() == cfg.Addresses[0] {
			t.Fatal("stale address after rollback")
		}
		found = found || addr.String() == next.Addresses[0]
	}
	if !found {
		t.Fatal("missing active address", addresses)
	}
	if err = Reconfigure(ctx, conn, next, cfg); err != nil {
		t.Fatal(err)
	}
}

func TestResetRetainsFailedCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	device := &tun{undo: [][]string{{"true"}}}
	if err := device.reset(ctx); err == nil {
		t.Fatal("canceled cleanup succeeded")
	}
	if len(device.undo) != 1 {
		t.Fatal("failed cleanup was discarded")
	}
	if err := device.reset(t.Context()); err != nil || len(device.undo) != 0 {
		t.Fatalf("retry cleanup: %v, remaining %v", err, device.undo)
	}
}

func TestLinuxCanceledReplacementRestoresRoutes(t *testing.T) {
	if os.Getenv("VPN_PRIVILEGED_TUN") != "1" {
		t.Skip("requires isolated Linux network namespace and CAP_NET_ADMIN")
	}
	cfg := Config{Name: fmt.Sprintf("cvcancel%d", os.Getpid()), Configure: true, Addresses: []string{"10.74.0.2/32"}, Routes: []string{"10.75.0.0/24"}}
	conn, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	next := cfg
	next.Addresses = []string{"10.74.0.3/32"}
	if err = Reconfigure(ctx, conn, cfg, next); err == nil {
		t.Fatal("canceled replacement succeeded")
	}
	output, err := exec.Command("ip", "-4", "route", "show", "exact", cfg.Routes[0]).CombinedOutput()
	if err != nil || !strings.Contains(string(output), "dev "+cfg.Name) {
		t.Fatalf("route missing after rollback: %s %v", output, err)
	}
	if err = Reconfigure(t.Context(), conn, cfg, next); err != nil {
		t.Fatalf("canceled replacement left an inconsistent configuration: %v", err)
	}
	output, err = exec.Command("ip", "-4", "route", "show", "exact", cfg.Routes[0]).CombinedOutput()
	if err != nil || !strings.Contains(string(output), "dev "+cfg.Name) {
		t.Fatalf("route missing after replacement: %s %v", output, err)
	}
}

func TestLinuxFailedRollbackClosesTUN(t *testing.T) {
	if os.Getenv("VPN_PRIVILEGED_TUN") != "1" {
		t.Skip("requires isolated Linux network namespace and CAP_NET_ADMIN")
	}
	cfg := Config{Name: fmt.Sprintf("cvfatal%d", os.Getpid()), Configure: true, Addresses: []string{"10.74.0.2/32"}, Routes: []string{"10.75.0.0/24"}}
	conn, err := Open(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ip, err := exec.LookPath("ip")
	if err != nil {
		t.Fatal(err)
	}
	shell, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := "#!" + shell + "\nif [ \"$1 $2\" = \"address del\" ]; then exit 1; fi\nexec '" + strings.ReplaceAll(ip, "'", "'\\''") + "' \"$@\"\n"
	if err = os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	next := cfg
	next.Addresses = []string{"10.74.0.3/32"}
	if err = Reconfigure(t.Context(), conn, cfg, next); err == nil {
		t.Fatal("replacement with failed rollback succeeded")
	}
	if _, err = net.InterfaceByName(cfg.Name); err == nil {
		t.Fatal("unrecoverable rollback retained the TUN")
	}
}
