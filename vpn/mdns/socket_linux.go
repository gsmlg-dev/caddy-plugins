//go:build linux

package mdns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

var sockets = struct {
	sync.Mutex
	hubs map[string]*socketHub
}{hubs: make(map[string]*socketHub)}

type unicastReceiver struct {
	conn *net.UDPConn
	v4   *ipv4.PacketConn
	v6   *ipv6.PacketConn
}

type socketHub struct {
	unicast     []unicastReceiver
	key         string
	family      byte
	iface       *net.Interface
	prefixes    []netip.Prefix
	conn        *net.UDPConn
	v4          *ipv4.PacketConn
	v6          *ipv6.PacketConn
	mu          sync.Mutex
	subscribers map[*Session]bool
	injected    map[[32]byte]time.Time
	writeMu     sync.Mutex
	done        chan struct{}
}

func subscribe(iface *net.Interface, family byte, s *Session) (*socketHub, error) {
	key := fmt.Sprintf("%d/%d", iface.Index, family)
	sockets.Lock()
	defer sockets.Unlock()
	if h := sockets.hubs[key]; h != nil {
		h.mu.Lock()
		h.subscribers[s] = true
		h.mu.Unlock()
		return h, nil
	}
	h, err := openSocket(iface, family)
	if err != nil {
		return nil, fmt.Errorf("mDNS UDP 5353 on %s IPv%d (requires reusable multicast socket): %w", iface.Name, family, err)
	}
	if err = h.openUnicast(); err != nil {
		h.closeSockets()
		return nil, fmt.Errorf("mDNS unicast replies on %s: %w", iface.Name, err)
	}
	h.key = key
	h.subscribers[s] = true
	sockets.hubs[key] = h
	go h.read()
	return h, nil
}
func unsubscribe(h *socketHub, s *Session) {
	sockets.Lock()
	defer sockets.Unlock()
	h.mu.Lock()
	delete(h.subscribers, s)
	last := len(h.subscribers) == 0
	h.mu.Unlock()
	if last {
		delete(sockets.hubs, h.key)
		h.closeSockets()
		<-h.done
	}
}
func openSocket(iface *net.Interface, family byte) (*socketHub, error) {
	h := &socketHub{family: family, iface: iface, subscribers: make(map[*Session]bool), injected: make(map[[32]byte]time.Time), done: make(chan struct{})}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	for _, raw := range addrs {
		if p, err := netip.ParsePrefix(raw.String()); err == nil {
			h.prefixes = append(h.prefixes, p)
		}
	}
	network, address := "udp4", "0.0.0.0:5353"
	if family == 6 {
		network, address = "udp6", "[::]:5353"
	}
	lc := socketConfig(iface)
	pc, err := lc.ListenPacket(context.Background(), network, address)
	if err != nil {
		return nil, err
	}
	h.conn = pc.(*net.UDPConn)
	fail := func(err error) (*socketHub, error) { _ = h.conn.Close(); return nil, err }
	if family == 4 {
		h.v4 = ipv4.NewPacketConn(h.conn)
		for _, step := range []func() error{
			func() error { return h.v4.SetControlMessage(ipv4.FlagTTL|ipv4.FlagInterface|ipv4.FlagDst, true) },
			func() error { return h.v4.JoinGroup(iface, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251)}) },
			func() error { return h.v4.SetMulticastInterface(iface) },
			func() error { return h.v4.SetMulticastTTL(255) },
			func() error { return h.v4.SetTTL(255) },
			func() error { return h.v4.SetMulticastLoopback(true) },
		} {
			if err := step(); err != nil {
				return fail(err)
			}
		}
	} else {
		h.v6 = ipv6.NewPacketConn(h.conn)
		for _, step := range []func() error{
			func() error { return h.v6.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface|ipv6.FlagDst, true) },
			func() error {
				return h.v6.JoinGroup(iface, &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Zone: iface.Name})
			},
			func() error { return h.v6.SetMulticastInterface(iface) },
			func() error { return h.v6.SetMulticastHopLimit(255) },
			func() error { return h.v6.SetHopLimit(255) },
			func() error { return h.v6.SetMulticastLoopback(true) },
		} {
			if err := step(); err != nil {
				return fail(err)
			}
		}
	}
	return h, nil
}

// Reusable multicast sockets receive every multicast packet. Unicast QU
// replies need an exact local-address listener so a competing wildcard
// SO_REUSEPORT group cannot take them during UDP socket lookup.
func socketConfig(iface *net.Interface) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var socketErr error
		err := raw.Control(func(fd uintptr) {
			// SO_REUSEADDR permits coexistence with local mDNS responders.
			// Do not enable SO_REUSEPORT. Its UDP6 selection can distribute
			// unicast replies to a wildcard listener despite this device bind.
			socketErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface.Name)
			if socketErr != nil {
				return
			}
			socketErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
		})
		if err != nil {
			return err
		}
		return socketErr
	}}
}

func (h *socketHub) openUnicast() error {
	lc := socketConfig(h.iface)
	seen := make(map[netip.Addr]bool)
	for _, prefix := range h.prefixes {
		ip := prefix.Addr()
		if (h.family == 4) != ip.Is4() || ip.IsMulticast() || ip.IsUnspecified() || seen[ip] {
			continue
		}
		seen[ip] = true
		if len(seen) > 64 {
			return errors.New("too many mDNS interface addresses")
		}
		network := "udp4"
		if h.family == 6 {
			network = "udp6"
			if ip.IsLinkLocalUnicast() {
				ip = ip.WithZone(strconv.Itoa(h.iface.Index))
			}
		}
		pc, err := lc.ListenPacket(context.Background(), network, net.JoinHostPort(ip.String(), "5353"))
		// Interface.Addrs includes tentative IPv6 addresses during duplicate
		// address detection. Only bind usable addresses, and still require
		// at least one listener for each negotiated family below.
		if h.family == 6 && errors.Is(err, unix.EADDRNOTAVAIL) {
			continue
		}
		if err != nil {
			return err
		}
		receiver := unicastReceiver{conn: pc.(*net.UDPConn)}
		if h.family == 4 {
			receiver.v4 = ipv4.NewPacketConn(receiver.conn)
			err = receiver.v4.SetControlMessage(ipv4.FlagTTL|ipv4.FlagInterface|ipv4.FlagDst, true)
		} else {
			receiver.v6 = ipv6.NewPacketConn(receiver.conn)
			err = receiver.v6.SetControlMessage(ipv6.FlagHopLimit|ipv6.FlagInterface|ipv6.FlagDst, true)
		}
		h.unicast = append(h.unicast, receiver)
		if err != nil {
			return err
		}
	}
	if len(h.unicast) == 0 {
		return errors.New("no local address for selected mDNS family")
	}
	return nil
}

func (h *socketHub) closeSockets() {
	_ = h.conn.Close()
	for _, receiver := range h.unicast {
		_ = receiver.conn.Close()
	}
}

func (h *socketHub) onLink(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	for _, p := range h.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
func (h *socketHub) validDestination(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, p := range h.prefixes {
		if p.Addr() == addr {
			return true
		}
	}
	return false
}
func (h *socketHub) read() {
	defer close(h.done)
	var readers sync.WaitGroup
	for _, receiver := range h.unicast {
		readers.Add(1)
		go func() { defer readers.Done(); h.readPackets(receiver.v4, receiver.v6) }()
	}
	h.readPackets(h.v4, h.v6)
	readers.Wait()
}

func (h *socketHub) readPackets(v4 *ipv4.PacketConn, v6 *ipv6.PacketConn) {
	buf := make([]byte, MaxDNSSize+1)
	for {
		var n, index, ttl int
		var dst net.IP
		var from net.Addr
		var err error
		if h.family == 4 {
			var cm *ipv4.ControlMessage
			n, cm, from, err = v4.ReadFrom(buf)
			if cm != nil {
				index, ttl, dst = cm.IfIndex, cm.TTL, cm.Dst
			}
		} else {
			var cm *ipv6.ControlMessage
			n, cm, from, err = v6.ReadFrom(buf)
			if cm != nil {
				index, ttl, dst = cm.IfIndex, cm.HopLimit, cm.Dst
			}
		}
		if err != nil {
			return
		}
		source, ok := from.(*net.UDPAddr)
		if !ok || source.Port != 5353 || index != h.iface.Index || ttl != 255 || !h.onLink(source.IP) {
			continue
		}
		group := net.IPv4(224, 0, 0, 251)
		if h.family == 6 {
			group = net.ParseIP("ff02::fb")
		}
		multicast := dst.Equal(group)
		if !multicast && !h.validDestination(dst) {
			continue
		}
		if n < 12 || n > MaxDNSSize {
			h.mu.Lock()
			for s := range h.subscribers {
				s.dropped.Add(1)
			}
			h.mu.Unlock()
			continue
		}
		packet := append([]byte(nil), buf[:n]...)
		now := time.Now()
		key := digest(h.family, packet)
		h.mu.Lock()
		if h.injected[key].After(now) {
			h.mu.Unlock()
			continue
		}
		for k, t := range h.injected {
			if !t.After(now) {
				delete(h.injected, k)
			}
		}
		for s := range h.subscribers {
			select {
			case s.local <- localPacket{packet, source, multicast, h.family}:
			default:
				s.dropped.Add(1)
			}
		}
		h.mu.Unlock()
	}
}
func (h *socketHub) write(data []byte, target *net.UDPAddr) error {
	if len(data) < 12 || len(data) > MaxDNSSize {
		return errors.New("invalid mDNS output length")
	}
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if target == nil {
		if h.family == 4 {
			target = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
		} else {
			target = &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: 5353, Zone: h.iface.Name}
		}
	} else if target.Port != 5353 || !h.onLink(target.IP) {
		return errors.New("mDNS unicast target is outside the local link")
	}
	now := time.Now()
	key := digest(h.family, data)
	h.mu.Lock()
	for k, t := range h.injected {
		if !t.After(now) {
			delete(h.injected, k)
		}
	}
	if len(h.injected) >= maxState {
		h.mu.Unlock()
		return errors.New("mDNS loop suppression cache is full")
	}
	h.injected[key] = now.Add(2 * time.Second)
	h.mu.Unlock()
	if err := h.conn.SetWriteDeadline(now.Add(100 * time.Millisecond)); err != nil {
		return err
	}
	var n int
	var err error
	if h.family == 4 {
		n, err = h.v4.WriteTo(data, &ipv4.ControlMessage{IfIndex: h.iface.Index}, target)
	} else {
		n, err = h.v6.WriteTo(data, &ipv6.ControlMessage{IfIndex: h.iface.Index, HopLimit: 255}, target)
	}
	if err == nil && n != len(data) {
		err = errors.New("short mDNS datagram write")
	}
	return err
}
