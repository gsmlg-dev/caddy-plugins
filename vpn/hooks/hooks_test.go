package hooks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSerialNotificationsReserveDisconnectAndIsolateEnvironment(t *testing.T) {
	t.Setenv("VPN_TOKEN", "must-not-leak")
	dir := t.TempDir()
	path := filepath.Join(dir, "record events")
	if err := os.WriteFile(path, []byte(`#!/bin/sh
printf '%s %s %s %s %s %s\n' "$VPN_EVENT" "$VPN_SESSION_ID" "$VPN_DISCONNECT_REASON" "$VPN_CLIENT_IP" "$VPN_TOKEN" "$HOME" >> "$0.log"
`), 0700); err != nil {
		t.Fatal(err)
	}
	d := New()
	for _, id := range []string{"one", "two"} {
		s, err := d.Reserve("alice", path, path)
		if err != nil {
			t.Fatal(err)
		}
		s.Ready(Info{SessionID: id, ClientIP: "10.0.0.2"})
		s.Ready(Info{SessionID: "duplicate"})
		s.End("replaced")
		s.End("duplicate")
	}
	failed, err := d.Reserve("alice", path, path)
	if err != nil {
		t.Fatal(err)
	}
	failed.End("local_close")
	d.Close()
	got, err := os.ReadFile(path + ".log")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "connect one  10.0.0.2  \ndisconnect one replaced 10.0.0.2  \nconnect two  10.0.0.2  \ndisconnect two replaced 10.0.0.2  \n" {
		t.Fatalf("wrong event sequence or inherited environment: %q", got)
	}
}

func TestBoundedNotifications(t *testing.T) {
	d := New()
	d.timeout = 100 * time.Millisecond
	path := filepath.Join(t.TempDir(), "slow")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nwhile true; do :; done\n"), 0700); err != nil {
		t.Fatal(err)
	}
	var pending []*Session
	for range maxSessions {
		s, err := d.Reserve("alice", path, "/does/not/exist")
		if err != nil {
			t.Fatal(err)
		}
		pending = append(pending, s)
	}
	if _, err := d.Reserve("bob", path, path); err == nil {
		t.Fatal("saturated dispatcher accepted a new session")
	}
	pending[0].Ready(Info{SessionID: "slow"})
	for _, s := range pending {
		s.End("shutdown")
	}
	start := time.Now()
	d.Close()
	if elapsed := time.Since(start); elapsed > time.Second || elapsed < 90*time.Millisecond {
		t.Fatalf("hook timeout elapsed %v", elapsed)
	}
	for _, bad := range []string{"cmd", "./hook", "/path\x00arg"} {
		if err := Validate(bad, ""); err == nil || !strings.Contains(err.Error(), "absolute") {
			t.Errorf("accepted %q: %v", bad, err)
		}
	}
}

func TestIndependentNamesCanRunConcurrentlyAndFailuresDoNotBlock(t *testing.T) {
	d := New()
	d.timeout = 2 * time.Second
	script := filepath.Join(t.TempDir(), "notify")
	if err := os.WriteFile(script, []byte(`#!/bin/sh
if [ "$VPN_CLIENT_ID" = one ] && [ "$VPN_EVENT" = connect ]; then
    while [ ! -f "$0.second" ]; do :; done
    echo ready > "$0.first"
    exit 3
fi
if [ "$VPN_CLIENT_ID" = two ]; then
    echo ready > "$0.second"
else
    echo "$VPN_EVENT" > "$0.end"
fi
`), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two"} {
		s, err := d.Reserve(name, script, script)
		if err != nil {
			t.Fatal(err)
		}
		s.Ready(Info{ClientID: name, SessionID: name})
		s.End("shutdown")
	}
	d.Close()
	if _, err := os.Stat(script + ".first"); err != nil {
		t.Fatal("cross-identity dispatch blocked", err)
	}
	if got, err := os.ReadFile(script + ".end"); err != nil || string(got) != "disconnect\n" {
		t.Fatal("failed connect prevented disconnect", err)
	}
}
