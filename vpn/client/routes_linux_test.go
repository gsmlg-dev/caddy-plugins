//go:build linux

package client

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEndpointRouteConflictRollsBackOnlyOwnedRoutes(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	log := filepath.Join(dir, "changes")
	t.Setenv("ROUTE_LOG", log)
	// No real routing privileges or host network changes. The final endpoint
	// already has a host route via a tunnel, so it cannot be safely published.
	script := `#!/bin/sh
case "$*" in
  "-j -4 route get "*) echo '[{"dev":"eth0","gateway":"192.0.2.1"}]' ;;
  "-j -4 route show exact 203.0.113.1/32") echo '[{"dev":"eth0"}]' ;;
  "-j -4 route show exact 203.0.113.2/32") echo '[]' ;;
  "-j -4 route show exact 203.0.113.3/32") echo '[{"dev":"tun0"}]' ;;
  "-4 route add "*|"-4 route del "*) echo "$*" >> "$ROUTE_LOG" ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(dir, "ip"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	endpoints := []netip.Addr{netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("203.0.113.2"), netip.MustParseAddr("203.0.113.3")}
	if _, _, err := pinEndpointRoutes(t.Context(), endpoints, ""); err == nil || !strings.Contains(err.Error(), "does not use eth0") {
		t.Fatalf("conflicting host route accepted: %v", err)
	}
	got, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	const want = "-4 route add 203.0.113.2/32 via 192.0.2.1 dev eth0\n-4 route del 203.0.113.2/32 via 192.0.2.1 dev eth0\n"
	if string(got) != want {
		t.Fatalf("unexpected route changes: %s", got)
	}
}
