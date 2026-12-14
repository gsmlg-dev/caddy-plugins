//go:build linux

package device

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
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
