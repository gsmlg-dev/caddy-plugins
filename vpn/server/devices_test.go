package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func managedTestEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := New(testConfig(), &tls.Config{MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func openManagedAssociation(t *testing.T, e *Engine, capabilities ...string) *association {
	t.Helper()
	open := protocol.Open{Version: 1, Mode: "ip", Token: testConfig().Identities["alice"].Token, MTU: 1280, Capabilities: capabilities}
	i, err := e.authorize(open, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := e.openAssociation(context.Background(), i, open, 1280)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func TestManagedDeviceFollowsServerInsteadOfAssociation(t *testing.T) {
	e := managedTestEngine(t)
	var opened, closed atomic.Int64
	var peer device.PacketConn
	e.BackendFactory = func(_ context.Context, name string, cfg device.Config) (device.PacketConn, error) {
		if name != "alice" || cfg.MTU != 1280 {
			t.Fatalf("unexpected device %q %+v", name, cfg)
		}
		a, b := device.Pipe(8)
		peer = b
		t.Cleanup(func() { _ = b.Close() })
		opened.Add(1)
		return &trackedPacketBackend{PacketConn: a, onClose: func() { closed.Add(1) }}, nil
	}
	if err := e.StartDevices(); err != nil {
		t.Fatal(err)
	}
	if opened.Load() != 1 || closed.Load() != 0 {
		t.Fatal("server did not open a device before client authentication")
	}
	if err := e.StartDevices(); err != nil || opened.Load() != 1 {
		t.Fatal("repeated activation reopened the device", err)
	}
	first := openManagedAssociation(t, e)
	if err := first.Close(); err != nil || closed.Load() != 0 {
		t.Fatal("disconnect closed the server's device", err)
	}
	second := openManagedAssociation(t, e)
	packet := ipv4Packet([4]byte{10, 77, 0, 2}, [4]byte{10, 1, 1, 1}, 53)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := second.Write(ctx, packet); err != nil {
		t.Fatal(err)
	}
	if got, err := peer.ReadPacket(ctx); err != nil || !reflect.DeepEqual(got, packet) {
		t.Fatal("replacement cannot write to the retained device", err)
	}
	third := openManagedAssociation(t, e)
	if _, err := second.Read(ctx); err == nil || !second.closed.Load() {
		t.Fatal("takeover left the old association usable")
	}
	if err := second.Close(); err != nil || closed.Load() != 0 {
		t.Fatal("stale association cleanup closed retained device", err)
	}
	if err := third.Write(ctx, packet); err != nil {
		t.Fatal("old cleanup detached the new association", err)
	}
	if _, err := peer.ReadPacket(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.StopDevices(); err != nil || closed.Load() != 1 || !third.closed.Load() {
		t.Fatal("service stop did not release active device and association", err)
	}
	if err := e.StopDevices(); err != nil || closed.Load() != 1 {
		t.Fatal("repeated stop closed the device twice", err)
	}
	if err := e.StartDevices(); err != nil || opened.Load() != 2 {
		t.Fatal("service activation could not recreate the device", err)
	}
	if err := e.Close(); err != nil || closed.Load() != 2 {
		t.Fatal("engine shutdown leaked a device", err)
	}
	if err := e.StartDevices(); err == nil {
		t.Fatal("closed engine reopened devices")
	}
}

func TestManagedDeviceDoesNotReplayOldAssociationQueue(t *testing.T) {
	e := managedTestEngine(t)
	var peer device.PacketConn
	e.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
		a, b := device.Pipe(8)
		peer = b
		t.Cleanup(func() { _ = b.Close() })
		return a, nil
	}
	if err := e.StartDevices(); err != nil {
		t.Fatal(err)
	}
	first := openManagedAssociation(t, e)
	old := ipv4Packet([4]byte{10, 1, 1, 1}, [4]byte{10, 77, 0, 2}, 1001)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := peer.WritePacket(ctx, old); err != nil {
		t.Fatal(err)
	}
	session := first.backend.(*deviceSession)
	for len(session.packets) == 0 && ctx.Err() == nil {
		time.Sleep(time.Millisecond)
	}
	if len(session.packets) == 0 {
		t.Fatal("old association never received the queued packet")
	}
	second := openManagedAssociation(t, e)
	fresh := ipv4Packet([4]byte{10, 1, 1, 1}, [4]byte{10, 77, 0, 2}, 1002)
	if err := peer.WritePacket(ctx, fresh); err != nil {
		t.Fatal(err)
	}
	if got, err := second.Read(ctx); err != nil || !reflect.DeepEqual(got, fresh) {
		t.Fatal("new association inherited an old packet", err)
	}
	if _, err := first.Read(ctx); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("old receive queue remained readable", err)
	}
}

func TestManagedDevicesRollbackFailedStartup(t *testing.T) {
	e := managedTestEngine(t)
	cfg := testConfig()
	bob := cfg.Identities["alice"]
	bob.Token = strings.Repeat("b", 32)
	bob.Addresses = []string{"10.77.0.3/32"}
	cfg.Identities["bob"] = bob
	if err := e.Configure(cfg, &tls.Config{}); err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int64
	e.BackendFactory = func(_ context.Context, name string, _ device.Config) (device.PacketConn, error) {
		if name == "bob" {
			return nil, errors.New("test device failure")
		}
		a, b := device.Pipe(1)
		t.Cleanup(func() { _ = b.Close() })
		return &trackedPacketBackend{PacketConn: a, onClose: func() { closed.Add(1) }}, nil
	}
	if err := e.StartDevices(); err == nil || !strings.Contains(err.Error(), "test device failure") {
		t.Fatal("device failure was hidden", err)
	}
	if closed.Load() != 1 || e.devices != nil {
		t.Fatal("startup rollback leaked the previously opened device")
	}
	if err := e.Configure(testConfig(), &tls.Config{}); err != nil {
		t.Fatal(err)
	}
	if err := e.StartDevices(); err != nil {
		t.Fatal("failed startup prevented retry", err)
	}
}

func TestManagedDevicesRejectConfigurationChangesWhileRunning(t *testing.T) {
	e := managedTestEngine(t)
	var opened atomic.Int64
	e.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
		a, b := device.Pipe(1)
		t.Cleanup(func() { _ = b.Close() })
		opened.Add(1)
		return a, nil
	}
	if err := e.StartDevices(); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	person := cfg.Identities["alice"]
	person.Token = strings.Repeat("c", 32)
	person.AllowedCIDRs = []string{"10.1.0.0/16"}
	cfg.Identities["alice"] = person
	if err := e.Configure(cfg, &tls.Config{}); err != nil || opened.Load() != 1 {
		t.Fatal("policy reload reopened or rejected an unchanged device", err)
	}
	activeConfig := e.config.Load()
	changed := testConfig()
	person = changed.Identities["alice"]
	person.Device.Name = "replacement"
	changed.Identities["alice"] = person
	if err := e.Configure(changed, &tls.Config{}); err == nil || !strings.Contains(err.Error(), "restarting") {
		t.Fatal("running device configuration was silently ignored", err)
	}
	if e.config.Load() != activeConfig {
		t.Fatal("rejected configuration changed the active policy")
	}
	if err := e.StopDevices(); err != nil {
		t.Fatal(err)
	}
	if err := e.Configure(changed, &tls.Config{}); err != nil {
		t.Fatal("stopped server could not change its device", err)
	}
	if err := e.StartDevices(); err != nil || opened.Load() != 2 {
		t.Fatal("restart did not open the replacement device", err)
	}
}
