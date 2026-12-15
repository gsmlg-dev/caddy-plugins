package vpn

import (
	"context"
	"crypto/tls"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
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
	cfg := client.Config{DefaultOutbound: "direct"}
	first, err := acquireClient(t.Name(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseClient(first)
	if err = first.start(); err != nil {
		t.Fatal(err)
	}
	second, err := acquireClient(t.Name(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("client duplicated across reload")
	}
	if err = second.start(); err != nil {
		t.Fatal(err)
	}
	releaseClient(second)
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
}
