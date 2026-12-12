package handler

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestEgressDeniesRestrictedAddresses(t *testing.T) {
	d := newEgressDialer([]int{80})
	d.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		t.Fatalf("dialed restricted address %s", address)
		return nil, nil
	}
	for _, host := range []string{
		"0.1.2.3", "10.0.0.1", "100.64.1.2", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "192.168.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::192.168.1.1", "::ffff:10.0.0.1", "::ffff:100.64.1.2",
		"::ffff:0:127.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::1", "2001::1",
		"2002:7f00:1::", "fc00::1", "fd00::1", "fe80::1", "fe80::1%eth0", "fec0::1", "ff02::1",
	} {
		t.Run(host, func(t *testing.T) {
			_, err := d.dialContext(t.Context(), "tcp", net.JoinHostPort(host, "80"))
			if !errors.Is(err, errDestinationDenied) {
				t.Fatalf("want destination denied, got %v", err)
			}
		})
	}
}

func TestEgressRejectsInvalidTargetsBeforeDNS(t *testing.T) {
	d := newEgressDialer([]int{80, 443})
	d.lookup = func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("unexpected DNS lookup")
		return nil, nil
	}
	for _, target := range []string{
		"example.test", ":80", "example.test:", "example.test:22", "example.test:0",
		"example.test:+80", "example.test:65536", "example.test:http", "[2001:db8::1%eth0]:80",
	} {
		if _, err := d.dialContext(t.Context(), "tcp", target); !errors.Is(err, errDestinationDenied) {
			t.Errorf("%s: want destination denied, got %v", target, err)
		}
	}
}

func TestEgressPinsPermittedDNSAnswersAndTriesNextAddress(t *testing.T) {
	d := newEgressDialer([]int{8443})
	lookups := 0
	d.lookup = func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		lookups++
		if _, ok := ctx.Deadline(); !ok || host != "example.test" || network != "ip" {
			t.Fatalf("unexpected lookup %s %s (deadline set: %v)", network, host, ok)
		}
		return []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("2606:4700:4700::1111"),
			netip.MustParseAddr("::ffff:169.254.169.254"),
			netip.MustParseAddr("::ffff:1.1.1.1"),
		}, nil
	}
	var attempts []string
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	d.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if _, ok := ctx.Deadline(); !ok || network != "tcp" {
			t.Fatal("expected a bounded TCP dial")
		}
		attempts = append(attempts, address)
		if len(attempts) == 1 {
			return nil, errors.New("unreachable")
		}
		return left, nil
	}
	got, err := d.dialContext(t.Context(), "tcp", "example.test:8443")
	if err != nil || got != left {
		t.Fatalf("expected second connection to succeed, got %v", err)
	}
	want := []string{"[2606:4700:4700::1111]:8443", "1.1.1.1:8443"}
	if lookups != 1 || !slices.Equal(attempts, want) {
		t.Fatalf("got %d lookups and attempts %v, want one lookup and %v", lookups, attempts, want)
	}
}

func TestEgressDistinguishesDenialsFromNetworkErrors(t *testing.T) {
	d := newEgressDialer([]int{443})
	lookupErr := errors.New("DNS unavailable")
	dialErr := errors.New("connection refused")
	d.dial = func(context.Context, string, string) (net.Conn, error) { return nil, dialErr }
	for _, tc := range []struct {
		name string
		ips  []netip.Addr
		err  error
		want error
	}{
		{"DNS failure", nil, lookupErr, lookupErr},
		{"private answers", []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil, errDestinationDenied},
		{"connection failure", []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil, dialErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d.lookup = func(context.Context, string, string) ([]netip.Addr, error) { return tc.ips, tc.err }
			if _, err := d.dialContext(t.Context(), "tcp", "example.test:443"); !errors.Is(err, tc.want) {
				t.Errorf("got %v, want %v", err, tc.want)
			}
		})
	}
}
