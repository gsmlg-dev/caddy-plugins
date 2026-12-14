package device

import (
	"context"
	"testing"
	"time"
)

func TestPipeOwnsPacketsAndCloseUnblocks(t *testing.T) {
	a, b := Pipe(1)
	defer a.Close()
	defer b.Close()
	p := []byte{0x45, 1, 2}
	if err := a.WritePacket(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	p[1] = 9
	got, err := b.ReadPacket(context.Background())
	if err != nil || got[1] != 1 {
		t.Fatalf("packet ownership: %v %v", got, err)
	}
	done := make(chan error, 1)
	go func() { _, err := b.ReadPacket(context.Background()); done <- err }()
	a.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected closed error")
		}
	case <-time.After(time.Second):
		t.Fatal("blocked reader")
	}
}
func TestConfigurationValidation(t *testing.T) {
	for _, c := range []Config{{Name: "bad/name"}, {MTU: 1200, Addresses: []string{"fd00::2/64"}}, {Routes: []string{"default;cmd"}}, {DNS: []string{"example.com"}}} {
		if c.Validate() == nil {
			t.Fatalf("accepted invalid config: %+v", c)
		}
	}
}
