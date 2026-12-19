package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

type countedDevice struct {
	device.PacketConn
	closed *atomic.Int32
}

func (d countedDevice) Close() error {
	d.closed.Add(1)
	return d.PacketConn.Close()
}

func TestServerTUNFollowsActiveLeasesNotSocketOrSession(t *testing.T) {
	cfg := leaseConfig()
	id := cfg.Identities["one"]
	id.Modes = []string{"ip"}
	id.Addresses = []string{"10.100.24.17/32"}
	id.Device = device.Config{Name: "cvpn04", Addresses: []string{"10.100.24.1/24"}, Configure: true}
	cfg.Identities["one"] = id
	acquire := func() *serverLease {
		t.Helper()
		lease, err := acquireServer(t.Name(), cfg, &tls.Config{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { lease.release() })
		return lease
	}
	first := acquire()
	r := first.runtime
	// The packet wrapper can keep the UDP socket alive after the last app stops.
	retainServer(r)
	t.Cleanup(func() { releaseServer(r) })
	var opened, closed atomic.Int32
	r.engine.BackendFactory = func(_ context.Context, name string, dev device.Config) (device.PacketConn, error) {
		if name != "one" || dev.Name != "cvpn04" || !dev.Configure {
			return nil, errors.New("wrong device configuration")
		}
		opened.Add(1)
		a, b := device.Pipe(2)
		t.Cleanup(func() { _ = b.Close() })
		return countedDevice{a, &closed}, nil
	}
	check := func(wantOpened, wantClosed int32) {
		t.Helper()
		if opened.Load() != wantOpened || closed.Load() != wantClosed {
			t.Fatalf("opened/closed = %d/%d, want %d/%d", opened.Load(), closed.Load(), wantOpened, wantClosed)
		}
	}
	acquire().release() // A validation-only generation must not touch the device.
	check(0, 0)
	if err := first.activate(); err != nil {
		t.Fatal(err)
	}
	check(1, 0)
	second := acquire()
	if err := second.activate(); err != nil {
		t.Fatal(err)
	}
	first.release()
	acquire().release()
	check(1, 0)
	second.release()
	check(1, 1)
	third := acquire()
	if err := third.activate(); err != nil {
		t.Fatal(err)
	}
	check(2, 1)
	third.release()
	check(2, 2)
}

func leaseConfig() server.Config {
	return server.Config{ServerNames: []string{"vpn.test"}, Identities: map[string]server.Identity{"one": {Token: "test-secret-at-least-32-characters", Modes: []string{"tcp"}, AllowedCIDRs: []string{"127.0.0.0/8"}}}}
}

func TestServerLeaseSurvivesOverlappingReload(t *testing.T) {
	first, err := acquireServer(t.Name(), leaseConfig(), &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer first.release()
	if err = first.activate(); err != nil {
		t.Fatal(err)
	}
	second, err := acquireServer(t.Name(), leaseConfig(), &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer second.release()
	if first.runtime != second.runtime {
		t.Fatal("reload duplicated server runtime")
	}
	if err = second.activate(); err != nil {
		t.Fatal(err)
	}
	first.release()
	if !second.runtime.engine.Matches("vpn.test", []string{protocol.ALPN}) {
		t.Fatal("old config cleanup disabled new config")
	}
	second.release()
	if second.runtime.engine.Matches("vpn.test", []string{protocol.ALPN}) {
		t.Fatal("last owner cleanup left server active")
	}
}

func TestListenerOwnershipChangeFailsBeforeReplacingRuntime(t *testing.T) {
	first, err := acquireServer(t.Name(), leaseConfig(), &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer first.release()
	if err = first.activate(); err != nil {
		t.Fatal(err)
	}
	changed := leaseConfig()
	changed.ServerNames = []string{"different.test"}
	if lease, err := acquireServer(t.Name(), changed, &tls.Config{}); err == nil {
		lease.release()
		t.Fatal("live SNI ownership was silently changed")
	}
	if !first.runtime.engine.Matches("vpn.test", []string{protocol.ALPN}) {
		t.Fatal("failed replacement affected live server")
	}
}

func TestClientLeaseStartsOnceAndKeepsOldContextIndependent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := client.Config{DefaultOutbound: "direct"}
		first, err := acquireClient(t.Name(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer releaseClient(first)
		core, logs := observer.New(zap.InfoLevel)
		first.start(zap.New(core))
		second, err := acquireClient(t.Name(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if first != second {
			releaseClient(second)
			t.Fatal("client duplicated across reload")
		}
		second.start(zap.New(core))
		releaseClient(second)
		synctest.Wait()
		if logs.Len() != 1 || logs.All()[0].Message != "VPN client ready" {
			t.Fatalf("expected exactly one successful startup, got %v", logs.All())
		}
		select {
		case <-first.ctx.Done():
			t.Fatal("old lease cleanup stopped live client")
		default:
		}
		changed := cfg
		changed.SOCKSListen = "127.0.0.1:0"
		if lease, err := acquireClient(t.Name(), changed); err == nil {
			releaseClient(lease)
			t.Fatal("changed live client resource config silently reused")
		}
	})
}

func TestClientStartupRetriesSurviveReloadAndStopWithLastOwner(t *testing.T) {
	// Leave the port occupied. Each real listen attempt must fail immediately.
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	synctest.Test(t, func(t *testing.T) {
		cfg := client.Config{DefaultOutbound: "direct", HTTPListen: busy.Addr().String()}
		core, logs := observer.New(zap.InfoLevel)
		start := func() *App {
			t.Helper()
			r, err := acquireClient(t.Name(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			app := &App{clientLeases: map[string]*clientRuntime{t.Name(): r}, logger: zap.New(core)}
			t.Cleanup(func() { _ = app.Cleanup() })
			if err := app.Start(); err != nil {
				t.Fatalf("client runtime failure escaped App.Start: %v", err)
			}
			synctest.Wait()
			return app
		}
		owner := start()
		for i, seconds := range []time.Duration{1, 2, 4, 8, 16, 30, 30} {
			entries := logs.All()
			if len(entries) != i+1 || entries[i].Level != zap.WarnLevel || entries[i].ContextMap()["retry_in"] != seconds*time.Second {
				t.Fatalf("retry %d should wait %ds, got %v", i, seconds, entries)
			}
			if i == 2 {
				replacement := start()
				if err := owner.Stop(); err != nil {
					t.Fatal(err)
				}
				owner = replacement
			}
			time.Sleep(seconds*time.Second - time.Nanosecond)
			synctest.Wait()
			if logs.Len() != i+1 {
				t.Fatal("client restarted before the backoff expired")
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
		}
		r := owner.clientLeases[t.Name()]
		before := time.Now()
		if err := owner.Stop(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-r.done:
		default:
			t.Fatal("last owner did not join the client worker")
		}
		if !time.Now().Equal(before) {
			t.Fatal("shutdown waited for the retry timer")
		}
		time.Sleep(time.Minute)
		if logs.Len() != 8 {
			t.Fatalf("expected eight attempts and no further retries, got %v", logs.All())
		}
	})
}

func TestClientValidationDoesNotStartWorker(t *testing.T) {
	if invalid, err := acquireClient(t.Name(), client.Config{DefaultOutbound: "missing"}); err == nil {
		releaseClient(invalid)
		t.Fatal("invalid default outbound accepted")
	}
	r, err := acquireClient(t.Name(), client.Config{DefaultOutbound: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	first := r.first
	releaseClient(r)
	select {
	case <-r.done:
	default:
		t.Fatal("unstarted client not released")
	}
	if err := first.Start(t.Context()); err == nil {
		_ = first.Close()
		t.Fatal("validation left a reusable client behind")
	}
}

func TestClientStartupAndFinalReleaseRace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for range 50 {
			r, err := acquireClient(t.Name(), client.Config{DefaultOutbound: "direct"})
			if err != nil {
				t.Fatal(err)
			}
			start := make(chan struct{})
			go func() { <-start; r.start(zap.NewNop()) }()
			go func() { <-start; releaseClient(r) }()
			close(start)
			synctest.Wait()
			select {
			case <-r.done:
			default:
				t.Fatal("client worker survived its final release")
			}
			runtimes.Lock()
			registered := runtimes.clients[t.Name()] != nil
			runtimes.Unlock()
			if registered || r.ctx.Err() == nil {
				t.Fatal("final release retained a client registration or context")
			}
		}
	})
}
