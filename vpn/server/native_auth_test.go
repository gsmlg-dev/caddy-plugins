package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestNativeAuthenticationDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var expired, released atomic.Int32
		a := newNativeAuthentication(time.Now().Add(nativeAuthenticationTimeout), func() { expired.Add(1) }, func() { released.Add(1) })
		defer a.close()
		time.Sleep(nativeAuthenticationTimeout - time.Nanosecond)
		synctest.Wait()
		if expired.Load() != 0 || released.Load() != 0 {
			t.Fatalf("expired before the first-auth deadline: expired=%d released=%d", expired.Load(), released.Load())
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if expired.Load() != 1 || released.Load() != 1 || a.authenticate() {
			t.Fatalf("deadline did not reject late authentication: expired=%d released=%d", expired.Load(), released.Load())
		}
		a.expire()
		a.close()
		a.close()
		if expired.Load() != 1 || released.Load() != 1 {
			t.Fatalf("expiry or release repeated: expired=%d released=%d", expired.Load(), released.Load())
		}
	})
}

func TestNativeAuthenticationSuccessAndCloseStopDeadline(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		t.Run(fmt.Sprintf("authenticated_%v", authenticated), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var expired, released atomic.Int32
				a := newNativeAuthentication(time.Now().Add(nativeAuthenticationTimeout), func() { expired.Add(1) }, func() { released.Add(1) })
				time.Sleep(nativeAuthenticationTimeout / 2)
				if authenticated {
					if !a.authenticate() || !a.authenticate() {
						t.Fatal("valid authentication failed")
					}
				} else {
					a.close()
				}
				time.Sleep(2 * nativeAuthenticationTimeout)
				synctest.Wait()
				// Model a timer callback which had already been dispatched when
				// Stop returned. Its state check must still prevent a close.
				a.expire()
				if expired.Load() != 0 || released.Load() != 1 {
					t.Fatalf("stopped deadline ran or leaked quota: expired=%d released=%d", expired.Load(), released.Load())
				}
				a.close()
				a.close()
				if a.authenticate() || released.Load() != 1 {
					t.Fatalf("closed authentication reused or quota released twice: released=%d", released.Load())
				}
			})
		})
	}
}

func TestNativeAuthenticationExpiryRace(t *testing.T) {
	for range 256 {
		var expired, released atomic.Int32
		a := newNativeAuthentication(time.Now().Add(time.Hour), func() { expired.Add(1) }, func() { released.Add(1) })
		start := make(chan struct{})
		result := make(chan bool, 1)
		var workers sync.WaitGroup
		workers.Add(2)
		go func() { defer workers.Done(); <-start; result <- a.authenticate() }()
		go func() { defer workers.Done(); <-start; a.expire() }()
		close(start)
		workers.Wait()
		accepted := <-result
		if accepted && expired.Load() != 0 || !accepted && expired.Load() != 1 {
			t.Fatalf("authentication/expiry race lost its winner: authenticated=%v expired=%d", accepted, expired.Load())
		}
		a.close()
		if released.Load() != 1 {
			t.Fatalf("quota released %d times", released.Load())
		}
	}
}

func TestNativePendingConnectionsHaveSeparateQuota(t *testing.T) {
	for _, limit := range []struct{ total, pending int }{{4, 2}, {66, 32}} {
		t.Run(fmt.Sprintf("max_%d", limit.total), func(t *testing.T) {
			testNativePendingConnectionQuota(t, limit.total, limit.pending)
		})
	}
}

func testNativePendingConnectionQuota(t *testing.T, maxConnections, pendingLimit int) {
	serverTLS, clientTLS := testTLS(t)
	cfg := testConfig()
	cfg.MaxConnections = maxConnections
	engine, err := New(cfg, serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	serving := make(chan struct{})
	go func() { defer close(serving); _ = engine.ServeQUIC(pc, nil) }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clientTLS.NextProtos = []string{protocol.ALPN}
	dial := func() *quic.Conn {
		t.Helper()
		conn, err := quic.DialAddr(ctx, pc.LocalAddr().String(), clientTLS, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
		return conn
	}
	connections := make([]*quic.Conn, pendingLimit)
	for n := range connections {
		connections[n] = dial()
		// A completed Open exchange proves that this connection was admitted,
		// while invalid credentials leave its pending deadline and quota active.
		stream, err := connections[n].OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
		if err := protocol.WriteControl(stream, protocol.Open{Version: 1, Mode: "ip", Token: "invalid"}); err != nil {
			t.Fatal(err)
		}
		var reply protocol.Reply
		if err := protocol.ReadControl(stream, &reply); err != nil || reply.Code != "unauthorized" {
			t.Fatalf("invalid credential reply=%+v err=%v", reply, err)
		}
		_ = stream.Close()
		stream.CancelRead(0)
	}
	// Pending native connections must leave room for the other QUIC profile.
	h3TLS := clientTLS.Clone()
	h3TLS.NextProtos = []string{http3.NextProtoH3}
	h3Transport := &http3.Transport{TLSClientConfig: h3TLS}
	defer h3Transport.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+pc.LocalAddr().String()+"/.well-known/vpn", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "vpn.test"
	request.Header.Set("Authorization", "Bearer "+cfg.Identities["alice"].Token)
	response, err := h3Transport.RoundTrip(request)
	if err != nil {
		t.Fatal("pending native connections blocked H3 admission:", err)
	}
	_, readErr := io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("H3 discovery status=%d err=%v", response.StatusCode, readErr)
	}
	rejected := dial()
	select {
	case <-rejected.Context().Done():
	case <-ctx.Done():
		t.Fatal("pending connection limit did not reject another native connection")
	}
	engine.mu.Lock()
	pending, total := engine.nativePending, len(engine.connections)
	engine.mu.Unlock()
	if pending != pendingLimit || total != pendingLimit+1 {
		t.Fatalf("unexpected pending/total quota: pending=%d total=%d", pending, total)
	}
	valid, err := connections[0].OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = valid.SetDeadline(time.Now().Add(3 * time.Second))
	if err := protocol.WriteControl(valid, protocol.Open{Version: 1, Mode: "udp", Target: "127.0.0.1:9", Token: cfg.Identities["alice"].Token}); err != nil {
		t.Fatal(err)
	}
	var validReply protocol.Reply
	if err := protocol.ReadControl(valid, &validReply); err != nil || validReply.Status != "ok" {
		t.Fatalf("authentication did not promote a pending connection: reply=%+v err=%v", validReply, err)
	}
	defer valid.Close()
	defer valid.CancelRead(0)
	// Completing authentication frees pending capacity while total admission
	// remains bounded. H3 also uses only the shared total connection quota.
	replacement := dial()
	stream, err := replacement.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
	if err := protocol.WriteControl(stream, protocol.Open{Version: 1, Mode: "ip", Token: "invalid"}); err != nil {
		t.Fatal(err)
	}
	var reply protocol.Reply
	if err := protocol.ReadControl(stream, &reply); err != nil || reply.Code != "unauthorized" {
		t.Fatalf("released pending slot was not reusable: reply=%+v err=%v", reply, err)
	}
	_ = stream.Close()
	stream.CancelRead(0)
	if err := engine.Close(); err != nil {
		t.Fatal(err)
	}
	waitNativeEvent(t, serving, "QUIC listener shutdown")
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if engine.nativePending != 0 || len(engine.connections) != 0 {
		t.Fatalf("shutdown leaked connection quotas: pending=%d total=%d", engine.nativePending, len(engine.connections))
	}
}

func TestNativeAuthenticationExpiryClosesConnectionAndPreservesAuthenticatedSession(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		t.Run(fmt.Sprintf("authenticated_%v", authenticated), func(t *testing.T) {
			serverTLS, clientTLS := testTLS(t)
			engine, err := New(testConfig(), serverTLS)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = engine.Close() })
			a, b := device.Pipe(1)
			t.Cleanup(func() { _ = b.Close() })
			engine.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) { return a, nil }
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pc.Close() })
			go func() { _ = engine.ServeQUIC(pc, nil) }()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			clientTLS = clientTLS.Clone()
			clientTLS.NextProtos = []string{protocol.ALPN}
			conn, err := quic.DialAddr(ctx, pc.LocalAddr().String(), clientTLS, &quic.Config{EnableDatagrams: true, InitialPacketSize: 1400})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
			stream, err := conn.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_ = stream.SetDeadline(time.Now().Add(3 * time.Second))
			token := "invalid"
			if authenticated {
				token = testConfig().Identities["alice"].Token
			}
			if err := protocol.WriteControl(stream, protocol.Open{Version: 1, Mode: "ip", Token: token}); err != nil {
				t.Fatal(err)
			}
			var reply protocol.Reply
			if err := protocol.ReadControl(stream, &reply); err != nil {
				t.Fatal(err)
			}
			if authenticated && reply.Status != "ok" || !authenticated && reply.Code != "unauthorized" {
				t.Fatalf("unexpected authentication reply: %+v", reply)
			}
			engine.mu.Lock()
			var authentication *nativeAuthentication
			for _, current := range engine.connections {
				authentication = current
			}
			engine.mu.Unlock()
			if authentication == nil {
				t.Fatal("native connection was not registered")
			}
			// Fire the actual registered expiry callback without a real-time wait.
			// Invalid stream/datagram activity cannot replace its fixed deadline.
			frame, _ := protocol.EncodeDatagram(0, []byte("unassociated"))
			_ = conn.SendDatagram(frame)
			authentication.expire()
			if authenticated {
				packet := ipv4Packet([4]byte{10, 77, 0, 2}, [4]byte{10, 1, 1, 1}, 53)
				frame, _ = protocol.EncodeDatagram(0, packet)
				if err := conn.SendDatagram(frame); err != nil {
					t.Fatal("authenticated transport closed by expiry:", err)
				}
				if _, err := b.ReadPacket(ctx); err != nil {
					t.Fatal("authenticated transport stopped forwarding:", err)
				}
			} else {
				select {
				case <-conn.Context().Done():
				case <-ctx.Done():
					t.Fatal("first-auth expiry did not close the connection")
				}
			}
			if err := engine.Close(); err != nil {
				t.Fatal(err)
			}
			engine.mu.Lock()
			defer engine.mu.Unlock()
			if engine.nativePending != 0 || len(engine.connections) != 0 || engine.flows["alice"] != 0 {
				t.Fatalf("connection cleanup leaked: pending=%d connections=%d flows=%v", engine.nativePending, len(engine.connections), engine.flows)
			}
		})
	}
}

func TestNativeAuthenticationRejectsLateOpenBeforeTimerCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var expired, released atomic.Int32
		a := newNativeAuthentication(time.Now().Add(nativeAuthenticationTimeout), func() { expired.Add(1) }, func() { released.Add(1) })
		defer a.close()
		// Suppress timer dispatch to model scheduler delay. Authentication must
		// still enforce the absolute deadline before a callback has run.
		a.timer.Stop()
		time.Sleep(nativeAuthenticationTimeout)
		if a.authenticate() || expired.Load() != 1 || released.Load() != 1 {
			t.Fatalf("late Open accepted before timer dispatch: expired=%d released=%d", expired.Load(), released.Load())
		}
		a.expire()
		if expired.Load() != 1 || released.Load() != 1 {
			t.Fatal("late timer callback repeated close or release")
		}
	})
}

func waitNativeEvent(t *testing.T, done <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for " + description)
	}
}
