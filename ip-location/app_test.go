package ip_location

import (
	"bytes"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/caddyserver/caddy/v2"
)

func TestAppRefreshesSharedReaderAndStopsInFlightDownload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const interval = time.Hour
		path := filepath.Join(t.TempDir(), "managed.mmdb")
		app := &App{MMDB: path, UpdateInterval: caddy.Duration(interval)}
		original := fixtureMMDB(t)
		// Both names have the same encoded length in the synthetic MMDB.
		updated := bytes.Replace(original, []byte("Example City"), []byte("Updated City"), 1)
		first, second := gzipData(t, original), gzipData(t, updated)
		var calls atomic.Int32
		app.client.Transport = downloadTransport(func(req *http.Request) (*http.Response, error) {
			switch calls.Add(1) {
			case 1:
				resp := downloadResponse(http.StatusOK, first)
				resp.Header = http.Header{"Etag": {`"first"`}}
				return resp, nil
			case 2:
				return downloadResponse(http.StatusNotModified, nil), nil
			case 3:
				return downloadResponse(http.StatusOK, []byte("incomplete archive")), nil
			case 4:
				resp := downloadResponse(http.StatusOK, second)
				resp.Header = http.Header{"Etag": {`"second"`}}
				return resp, nil
			default:
				<-req.Context().Done()
				return nil, req.Context().Err()
			}
		})
		if err := app.Provision(caddy.Context{Context: t.Context()}); err != nil {
			t.Fatal(err)
		}
		defer app.Cleanup()
		if err := app.Start(); err != nil {
			t.Fatal(err)
		}
		ip := netip.MustParseAddr("192.0.2.1")
		check := func(wantCalls int32, wantCity string, wantFile []byte) {
			t.Helper()
			synctest.Wait()
			if got := calls.Load(); got != wantCalls {
				t.Fatalf("HTTP requests = %d, want %d", got, wantCalls)
			}
			loc, err := app.db.lookup(ip)
			if err != nil || loc.City.Names.English != wantCity {
				t.Fatalf("city = %q, err = %v", loc.City.Names.English, err)
			}
			if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, wantFile) {
				t.Fatalf("cache differs from serving edition, err = %v", err)
			}
		}
		time.Sleep(interval / 2)
		check(1, "Example City", original)
		time.Sleep(interval / 2)
		check(2, "Example City", original)
		time.Sleep(interval)
		check(3, "Example City", original)
		time.Sleep(interval)
		check(4, "Updated City", updated)
		time.Sleep(interval)
		check(5, "Updated City", updated) // requests can still use the DB during a download
		if err := app.Stop(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * interval)
		check(5, "Updated City", updated)
	})
}

func TestAppChecksStaleCacheAtStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "cached.mmdb")
		if err := os.WriteFile(path, fixtureMMDB(t), 0600); err != nil {
			t.Fatal(err)
		}
		stale := time.Now().Add(-48 * time.Hour)
		if err := os.Chtimes(path, stale, stale); err != nil {
			t.Fatal(err)
		}
		app := &App{MMDB: path}
		var checks atomic.Int32
		app.client.Transport = downloadTransport(func(*http.Request) (*http.Response, error) {
			checks.Add(1)
			return downloadResponse(http.StatusServiceUnavailable, nil), nil
		})
		if err := app.Provision(caddy.Context{Context: t.Context()}); err != nil {
			t.Fatal(err)
		}
		defer app.Cleanup()
		if got := checks.Load(); app.UpdateInterval != caddy.Duration(24*time.Hour) || got != 0 {
			t.Fatalf("interval = %s, requests before Start = %d", time.Duration(app.UpdateInterval), got)
		}
		if err := app.Start(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if got := checks.Load(); got != 1 {
			t.Fatalf("checks for stale cache at Start = %d, want 1", got)
		}
	})
}
