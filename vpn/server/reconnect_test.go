package server

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
)

func TestAuthenticatedIPReconnectReplacesStaleAssociation(t *testing.T) {
	for name, managed := range map[string]bool{"association-owned": false, "server-owned": true} {
		t.Run(name, func(t *testing.T) {
			testAuthenticatedIPReconnectReplacesStaleAssociation(t, managed)
		})
	}
}

func testAuthenticatedIPReconnectReplacesStaleAssociation(t *testing.T, managed bool) {
	serverTLS, clientTLS := testTLS(t)
	engine, err := New(testConfig(), serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	var activeBackends atomic.Int64
	engine.BackendFactory = func(ctx context.Context, _ string, _ device.Config) (device.PacketConn, error) {
		a, b := device.Pipe(4)
		activeBackends.Add(1)
		go func() {
			defer b.Close()
			for {
				packet, err := b.ReadPacket(ctx)
				if err != nil {
					return
				}
				p, err := protocol.ParseIPPacket(packet)
				if err != nil {
					return
				}
				response, err := protocol.UpdateIPAddresses(packet, p.DstIP, p.SrcIP)
				if err != nil {
					return
				}
				if b.WritePacket(ctx, response) != nil {
					return
				}
			}
		}()
		return &trackedPacketBackend{PacketConn: a, onClose: func() { activeBackends.Add(-1) }}, nil
	}
	if managed {
		if err := engine.StartDevices(); err != nil {
			t.Fatal(err)
		}
		if activeBackends.Load() != 1 {
			t.Fatal("service startup did not open the TUN before a client connected")
		}
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() { _ = engine.ServeQUIC(pc, nil) }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dial := func() (*quic.Conn, *quic.Stream) {
		t.Helper()
		cfg := clientTLS.Clone()
		cfg.NextProtos = []string{protocol.ALPN}
		conn, err := quic.DialAddr(ctx, pc.LocalAddr().String(), cfg, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400})
		if err != nil {
			t.Fatal(err)
		}
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = protocol.WriteControl(stream, protocol.Open{Version: 1, Mode: "ip", Token: testConfig().Identities["alice"].Token, MTU: 1280}); err != nil {
			t.Fatal(err)
		}
		var reply protocol.Reply
		if err = protocol.ReadControl(stream, &reply); err != nil || reply.Status != "ok" {
			t.Fatalf("reconnect was denied: %+v %v", reply, err)
		}
		return conn, stream
	}
	old, oldStream := dial()
	defer old.CloseWithError(0, "")
	defer oldStream.Close()
	fresh, freshStream := dial()
	defer fresh.CloseWithError(0, "")
	defer freshStream.Close()
	_ = oldStream.SetReadDeadline(time.Now().Add(time.Second))
	var data [1]byte
	if _, err = oldStream.Read(data[:]); err == nil {
		t.Fatal("stale association remained open")
	} else if timeout := (net.Error)(nil); errors.As(err, &timeout) && timeout.Timeout() {
		t.Fatal("stale association was not closed before the replacement became usable")
	}
	packet := ipv4Packet([4]byte{10, 77, 0, 2}, [4]byte{10, 1, 1, 1}, 53)
	frame, _ := protocol.EncodeDatagram(0, packet)
	if err = fresh.SendDatagram(frame); err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.ReceiveDatagram(ctx); err != nil {
		t.Fatal("replacement cannot forward packets:", err)
	}
	// Closing the old transport after takeover must not remove the new lease.
	_ = old.CloseWithError(0, "")
	if err = fresh.SendDatagram(frame); err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.ReceiveDatagram(ctx); err != nil {
		t.Fatal("old cleanup removed new association:", err)
	}
	if activeBackends.Load() != 1 {
		t.Fatal("replacement did not retain exactly one device")
	}
	_ = freshStream.Close()
	_ = fresh.CloseWithError(0, "")
	for {
		engine.mu.Lock()
		active := len(engine.ipSessions)
		engine.mu.Unlock()
		if active == 0 {
			break
		}
		if ctx.Err() != nil {
			t.Fatal("disconnected client's association was not released")
		}
		time.Sleep(time.Millisecond)
	}
	wantBackends := int64(0)
	if managed {
		wantBackends = 1
	}
	if activeBackends.Load() != wantBackends {
		t.Fatal("device lifetime did not match its configured owner")
	}
	if err = engine.Close(); err != nil {
		t.Fatal(err)
	}
	if activeBackends.Load() != 0 {
		t.Fatal("shutdown returned before releasing the active device")
	}
}

type trackedPacketBackend struct {
	device.PacketConn
	onClose func()
	once    sync.Once
}

func (b *trackedPacketBackend) Close() error {
	err := b.PacketConn.Close()
	b.once.Do(b.onClose)
	return err
}
