package vpn

import (
	"crypto/tls"
	"testing"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"github.com/gsmlg-dev/caddy-plugins/vpn/server"
)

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
