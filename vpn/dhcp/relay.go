package dhcp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"
)

type relayPacket struct {
	data []byte
	peer *net.UDPAddr
}
type relay struct {
	conn         *net.UDPConn
	mu           sync.Mutex
	writers      sync.Mutex
	transactions map[uint32]chan relayPacket
	refs         int
	key          string
	done         chan struct{}
}

var relays = struct {
	sync.Mutex
	m map[string]*relay
}{m: make(map[string]*relay)}

func openRelay(address string, port int) (*relay, error) {
	key := net.JoinHostPort(address, fmt.Sprint(port))
	relays.Lock()
	defer relays.Unlock()
	if existing := relays.m[key]; existing != nil {
		if existing.refs >= 256 {
			return nil, errors.New("DHCP relay lease limit")
		}
		existing.refs++
		return existing, nil
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(address), Port: port})
	if err != nil {
		return nil, fmt.Errorf("binding DHCP relay %s (UDP 67 requires bind permission): %w", key, err)
	}
	r := &relay{conn: conn, transactions: make(map[uint32]chan relayPacket), refs: 1, key: key, done: make(chan struct{})}
	relays.m[key] = r
	go r.receive()
	return r, nil
}
func (r *relay) receive() {
	defer close(r.done)
	p := make([]byte, 4097)
	for {
		n, peer, err := r.conn.ReadFromUDP(p)
		if err != nil {
			return
		}
		if n < 240 || n > 4096 {
			continue
		}
		xid := binary.BigEndian.Uint32(p[4:8])
		r.mu.Lock()
		channel := r.transactions[xid]
		if channel != nil {
			select {
			case channel <- relayPacket{append([]byte(nil), p[:n]...), peer}:
			default:
			}
		}
		r.mu.Unlock()
	}
}
func (r *relay) release() {
	relays.Lock()
	r.refs--
	if r.refs == 0 {
		delete(relays.m, r.key)
		_ = r.conn.Close()
	}
	last := r.refs == 0
	relays.Unlock()
	if last {
		<-r.done
	}
}
func (r *relay) send(data []byte, peer *net.UDPAddr) error {
	r.writers.Lock()
	defer r.writers.Unlock()
	_ = r.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, err := r.conn.WriteToUDP(data, peer)
	return err
}
func (r *relay) exchange(ctx context.Context, c Config, cid []byte, mac [6]byte, typ, want byte, current, requested netip.Addr, serverPort int) (binding, error) {
	if err := ctx.Err(); err != nil {
		return binding{}, err
	}
	channel := make(chan relayPacket, 8)
	var xid uint32
	r.mu.Lock()
	if len(r.transactions) >= 256 {
		r.mu.Unlock()
		return binding{}, errors.New("DHCP transaction limit")
	}
	for {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			r.mu.Unlock()
			return binding{}, err
		}
		xid = binary.BigEndian.Uint32(b[:])
		if _, exists := r.transactions[xid]; !exists {
			break
		}
	}
	r.transactions[xid] = channel
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(r.transactions, xid); r.mu.Unlock() }()
	packet := makePacket(typ, xid, c, cid, mac, current, requested)
	peer := &net.UDPAddr{IP: net.ParseIP(c.Server), Port: serverPort}
	delay := time.Second
	// RFC 2131 measures the lease from the original DHCPREQUEST, including
	// time spent waiting for replies and retransmitting the transaction.
	started := time.Now()
	for {
		if err := r.send(packet, peer); err != nil {
			return binding{}, err
		}
		timer := time.NewTimer(delay)
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return binding{}, ctx.Err()
			case <-r.done:
				timer.Stop()
				return binding{}, ErrUnavailable
			case received := <-channel:
				if received.peer.Port != serverPort || !received.peer.IP.Equal(peer.IP) {
					continue
				}
				result, err := parseReply(received.data, xid, c, cid, mac, want)
				if err == nil || errors.Is(err, ErrNAK) {
					timer.Stop()
					result.acquired = started
					return result, err
				}
			case <-timer.C:
				goto retry
			}
		}
	retry:
		delay = min(delay*2, 8*time.Second)
	}
}
