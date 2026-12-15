package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
	"github.com/gsmlg-dev/caddy-plugins/vpn/dhcp"
	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
)

func packetLifecycleRequest(body io.Reader) *http.Request {
	r := httptest.NewRequest(http.MethodConnect, protocol.IPPath, body)
	r.Host = "vpn.test"
	r.ProtoMajor, r.ProtoMinor = 2, 0
	r.TLS = &tls.ConnectionState{ServerName: "vpn.test"}
	r.Header.Set(":protocol", "connect-ip")
	r.Header.Set("Capsule-Protocol", "?1")
	r.Header.Set("Authorization", "Bearer "+testConfig().Identities["alice"].Token)
	return r
}

func TestManagedHTTPAssociationRetirementPreservesDevice(t *testing.T) {
	for _, phase := range []string{"headers", "configuration", "data"} {
		for _, reason := range []string{"lease_expired", "replaced"} {
			t.Run(phase+"/"+reason, func(t *testing.T) {
				engine, err := New(leaseConfig(), &tls.Config{})
				if err != nil {
					t.Fatal(err)
				}
				a, peer := device.Pipe(4)
				var opened, closed, acquired, released atomic.Int32
				engine.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
					opened.Add(1)
					return &trackedPacketBackend{PacketConn: a, onClose: func() { closed.Add(1) }}, nil
				}
				leaseDone := make(chan struct{})
				invalidate := sync.OnceFunc(func() { close(leaseDone) })
				engine.requestLease = func(context.Context, dhcp.Config, string, string) (*binding, error) {
					acquired.Add(1)
					return &binding{
						ip: netip.MustParseAddr("10.77.0.17"), done: leaseDone,
						valid: func() bool {
							select {
							case <-leaseDone:
								return false
							default:
								return true
							}
						},
						closeLease: func() error { released.Add(1); invalidate(); return nil },
					}, nil
				}
				engine.addReturnRoute = func(context.Context, string, netip.Addr, bool) (func() error, error) {
					return func() error { return nil }, nil
				}
				reader, writer := io.Pipe()
				response := newBlockedResponse(phase == "headers")
				response.block.Store(phase == "configuration")
				t.Cleanup(func() {
					_ = writer.Close()
					_ = response.SetWriteDeadline(time.Now())
					_ = peer.Close()
					_ = engine.Close()
				})
				if err := engine.StartDevices(); err != nil {
					t.Fatal(err)
				}
				served := make(chan struct{})
				go func() { defer close(served); engine.ServeHTTP(response, packetLifecycleRequest(reader)) }()
				waitPacketHTTP(t, response.headerWritten, "HTTP association status")
				if response.status != http.StatusOK {
					t.Fatalf("status=%d, want 200", response.status)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				if phase == "data" {
					waitPacketHTTP(t, response.configured, "leased IP configuration")
					response.block.Store(true)
					packet := ipv4Packet([4]byte{10, 1, 1, 1}, [4]byte{10, 77, 0, 17}, 53)
					if err := peer.WritePacket(ctx, packet); err != nil {
						t.Fatal(err)
					}
				}
				waitPacketHTTP(t, response.writing, "blocked HTTP response")
				if reason == "lease_expired" {
					invalidate()
				} else {
					replacement := openManagedAssociation(t, engine)
					waitPacketHTTP(t, served, "old handler retirement after takeover")
					if replacement.reply.Addresses[0] != "10.77.0.17/32" {
						t.Fatal("takeover did not reuse the live lease", replacement.reply)
					}
					outgoing := ipv4Packet([4]byte{10, 77, 0, 17}, [4]byte{10, 1, 1, 1}, 53)
					if err := replacement.Write(ctx, outgoing); err != nil {
						t.Fatal("old HTTP cleanup detached replacement:", err)
					}
					if got, err := peer.ReadPacket(ctx); err != nil || !bytes.Equal(got, outgoing) {
						t.Fatal("replacement cannot write to retained TUN", err)
					}
					incoming := ipv4Packet([4]byte{10, 1, 1, 1}, [4]byte{10, 77, 0, 17}, 54)
					if err := peer.WritePacket(ctx, incoming); err != nil {
						t.Fatal(err)
					}
					if got, err := replacement.Read(ctx); err != nil || !bytes.Equal(got, incoming) {
						t.Fatal("replacement cannot read from retained TUN", err)
					}
				}
				waitPacketHTTP(t, served, "HTTP association retirement")
				if opened.Load() != 1 || closed.Load() != 0 || acquired.Load() != 1 {
					t.Fatalf("retirement changed owned resources: opened=%d closed=%d leases=%d", opened.Load(), closed.Load(), acquired.Load())
				}
				if err := engine.Close(); err != nil {
					t.Fatal(err)
				}
				if closed.Load() != 1 || released.Load() != 1 {
					t.Fatalf("shutdown did not release resources once: devices=%d leases=%d", closed.Load(), released.Load())
				}
			})
		}
	}
}

type observedPacketRead struct {
	device.PacketConn
	started chan struct{}
	once    sync.Once
}

func (b *observedPacketRead) ReadPacket(ctx context.Context) ([]byte, error) {
	b.once.Do(func() { close(b.started) })
	return b.PacketConn.ReadPacket(ctx)
}

func TestHTTPSessionHooksFollowConfigurationDelivery(t *testing.T) {
	for _, configured := range []bool{false, true} {
		name := "blocked_configuration"
		if configured {
			name = "delivered_configuration"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "record")
			if err := os.WriteFile(path, []byte("#!/bin/sh\necho \"$VPN_EVENT/$VPN_SESSION_ID/$VPN_PROTOCOL/$VPN_DISCONNECT_REASON\" >> \"$0.log\"\n"), 0700); err != nil {
				t.Fatal(err)
			}
			cfg := testConfig()
			person := cfg.Identities["alice"]
			person.OnConnect, person.OnDisconnect = path, path
			cfg.Identities["alice"] = person
			engine, err := New(cfg, &tls.Config{})
			if err != nil {
				t.Fatal(err)
			}
			a, peer := device.Pipe(1)
			reading := make(chan struct{})
			engine.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
				return &observedPacketRead{PacketConn: a, started: reading}, nil
			}
			reader, writer := io.Pipe()
			response := newBlockedResponse(false)
			response.block.Store(!configured)
			t.Cleanup(func() {
				_ = writer.Close()
				_ = response.SetWriteDeadline(time.Now())
				_ = peer.Close()
				_ = engine.Close()
			})
			served := make(chan struct{})
			go func() { defer close(served); engine.ServeHTTP(response, packetLifecycleRequest(reader)) }()
			if configured {
				waitPacketHTTP(t, reading, "packet loop after hook readiness")
			} else {
				waitPacketHTTP(t, response.writing, "blocked initial IP configuration")
			}
			if response.status != http.StatusOK {
				t.Fatalf("status=%d, want 200", response.status)
			}
			_ = writer.Close()
			waitPacketHTTP(t, served, "HTTP packet handler exit")
			if err := engine.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(path + ".log")
			if !configured {
				if !os.IsNotExist(err) {
					t.Fatalf("failed configuration emitted hook events %q: %v", got, err)
				}
				return
			}
			reply, decodeErr := protocol.DecodeConfig(response.headers.Get(protocol.ConfigHeader))
			want := "connect/" + reply.SessionID + "/h2/\ndisconnect/" + reply.SessionID + "/h2/peer_close\n"
			if decodeErr != nil || err != nil || string(got) != want {
				t.Fatalf("hook events=%q, want=%q, decode=%v read=%v", got, want, decodeErr, err)
			}
		})
	}
}

func TestHTTPAssociationRetirementInterruptsBlockedConfigurationError(t *testing.T) {
	cfg := testConfig()
	person := cfg.Identities["alice"]
	person.DNS = make([]string, protocol.MaxConfigSize/8)
	for n := range person.DNS {
		person.DNS[n] = "1.1.1.1"
	}
	cfg.Identities["alice"] = person
	engine, err := New(cfg, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	a, peer := device.Pipe(1)
	created := make(chan struct{})
	engine.BackendFactory = func(context.Context, string, device.Config) (device.PacketConn, error) {
		close(created)
		return a, nil
	}
	reader, writer := io.Pipe()
	response := newBlockedResponse(false)
	response.block.Store(true)
	t.Cleanup(func() {
		_ = writer.Close()
		_ = response.SetWriteDeadline(time.Now())
		_ = peer.Close()
		_ = engine.Close()
	})
	served := make(chan struct{})
	go func() { defer close(served); engine.ServeHTTP(response, packetLifecycleRequest(reader)) }()
	waitPacketHTTP(t, created, "packet backend creation")
	waitPacketHTTP(t, response.writing, "blocked configuration error response")
	if response.status != http.StatusInternalServerError {
		t.Fatalf("status=%d, want configuration failure 500", response.status)
	}
	engine.mu.Lock()
	active := engine.ipSessions["alice"]
	engine.mu.Unlock()
	if active == nil {
		t.Fatal("missing association during error output")
	}
	if err := active.end("lease_expired"); err != nil {
		t.Fatal(err)
	}
	waitPacketHTTP(t, served, "retired association's error response cleanup")
}
