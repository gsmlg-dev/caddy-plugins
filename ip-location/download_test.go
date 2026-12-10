package ip_location

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
)

type downloadTransport func(*http.Request) (*http.Response, error)

func (f downloadTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func fixtureMMDB(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/locations.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func gzipData(t *testing.T, data []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func downloadResponse(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode:    status,
		Header:        make(http.Header),
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
}

func TestProvisionDownloadsOnceAndReopensCachedDatabase(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	data := fixtureMMDB(t)
	archive := gzipData(t, data)
	transport := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = transport })
	calls := 0
	http.DefaultTransport = downloadTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls != 1 {
			return nil, fmt.Errorf("unexpected additional request to %s", r.URL)
		}
		return downloadResponse(http.StatusOK, archive), nil
	})
	ctx := caddy.Context{Context: t.Context()}
	cache := filepath.Join(caddy.AppDataDir(), "ip-location", "dbip-city-lite.mmdb")
	// The implicit cache and an explicit path to it should both work offline after provisioning.
	for _, path := range []string{"", "", cache} {
		app := App{MMDB: path}
		if err := app.Provision(ctx); err != nil {
			t.Fatal(err)
		}
		record, err := app.db.lookup(netip.MustParseAddr("192.0.2.1"))
		if err != nil || record.Country.ISOCode != "US" {
			t.Errorf("cached lookup country = %q, err = %v", record.Country.ISOCode, err)
		}
		if err := app.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	if cached, err := os.ReadFile(cache); err != nil || !bytes.Equal(cached, data) {
		t.Errorf("unexpected cached database at %s, err = %v", cache, err)
	}
	if calls != 1 {
		t.Errorf("download requests = %d, want 1", calls)
	}
}

func TestDownloadDBIPFallsBackOneCalendarMonthOn404(t *testing.T) {
	archive := gzipData(t, fixtureMMDB(t))
	for _, tc := range []struct {
		now               time.Time
		current, previous string
	}{
		{time.Date(2027, 2, 1, 0, 0, 0, 0, time.FixedZone("UTC+8", 8*3600)), "2027-01", "2026-12"},
		{time.Date(2027, 3, 31, 12, 0, 0, 0, time.UTC), "2027-03", "2027-02"},
	} {
		t.Run(tc.current, func(t *testing.T) {
			const prefix = "https://download.db-ip.com/free/dbip-city-lite-"
			want := []string{prefix + tc.current + ".mmdb.gz", prefix + tc.previous + ".mmdb.gz"}
			var urls []string
			client := &http.Client{Transport: downloadTransport(func(r *http.Request) (*http.Response, error) {
				urls = append(urls, r.URL.String())
				if r.Method != http.MethodGet {
					t.Errorf("download method = %q", r.Method)
				}
				if len(urls) == 1 {
					return downloadResponse(http.StatusNotFound, nil), nil
				}
				return downloadResponse(http.StatusOK, archive), nil
			})}
			path := filepath.Join(t.TempDir(), "city.mmdb")
			db, _, err := fetchDBIP(t.Context(), path, client, tc.now, dbipVersion{})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if !slices.Equal(urls, want) {
				t.Errorf("release URLs = %v, want %v", urls, want)
			}
		})
	}
}

func TestFailedDownloadLeavesCacheDirectoryEmpty(t *testing.T) {
	archive := gzipData(t, fixtureMMDB(t))
	for _, tc := range []struct {
		name   string
		status int
		body   []byte
		length int64
	}{
		{"server error", http.StatusServiceUnavailable, nil, 0},
		{"invalid gzip", http.StatusOK, []byte("not gzip"), -1},
		{"truncated gzip", http.StatusOK, archive[:len(archive)-1], -1},
		{"invalid MMDB", http.StatusOK, gzipData(t, []byte("not MMDB")), -1},
		{"oversized archive", http.StatusOK, archive, maxDBIPArchiveSize + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			calls := 0
			client := &http.Client{Transport: downloadTransport(func(*http.Request) (*http.Response, error) {
				calls++
				resp := downloadResponse(tc.status, tc.body)
				resp.ContentLength = tc.length
				return resp, nil
			})}
			if _, _, err := fetchDBIP(t.Context(), filepath.Join(dir, "city.mmdb"), client, time.Now(), dbipVersion{}); err == nil {
				t.Error("invalid download succeeded")
			}
			if calls != 1 {
				t.Errorf("download requests = %d, want 1", calls)
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 0 {
				t.Errorf("cache after failed download = %v, err = %v", files, err)
			}
		})
	}
}

func TestDownloadDoesNotReplaceConcurrentPublisher(t *testing.T) {
	data := fixtureMMDB(t)
	archive := gzipData(t, data)
	for _, mode := range []string{"initial", "refresh"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			dest := filepath.Join(dir, "city.mmdb")
			if mode == "refresh" {
				if err := os.WriteFile(dest, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			var winner os.FileInfo
			client := &http.Client{Transport: downloadTransport(func(*http.Request) (*http.Response, error) {
				// An overlapping configuration installs a complete MMDB during our request.
				tmp := filepath.Join(dir, "concurrent.mmdb")
				if err := os.WriteFile(tmp, data, 0600); err != nil {
					return nil, err
				}
				if err := os.Rename(tmp, dest); err != nil {
					return nil, err
				}
				var err error
				winner, err = os.Stat(dest)
				return downloadResponse(http.StatusOK, archive), err
			})}
			db, version, err := fetchDBIP(t.Context(), dest, client, time.Now(), dbipVersion{})
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			published, err := os.Stat(dest)
			if err != nil || winner == nil || !os.SameFile(winner, published) || version != (dbipVersion{}) {
				t.Errorf("concurrent publisher was replaced or assigned our HTTP validators: version=%+v err=%v", version, err)
			}
		})
	}
}

func TestRefreshUsesValidatorsOnlyForTheirRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "city.mmdb")
	if err := os.WriteFile(path, fixtureMMDB(t), 0600); err != nil {
		t.Fatal(err)
	}
	cached := dbipVersion{month: "2026-11", etag: `"nov"`, lastModified: "Sun, 01 Nov 2026 02:04:00 GMT"}
	for _, month := range []time.Month{time.November, time.December} {
		t.Run(month.String(), func(t *testing.T) {
			now := time.Date(2026, month, 14, 12, 0, 0, 0, time.UTC)
			client := &http.Client{Transport: downloadTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/free/dbip-city-lite-"+now.Format("2006-01")+".mmdb.gz" {
					return nil, fmt.Errorf("unexpected release: %s", r.URL)
				}
				if month == time.December {
					if r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
						t.Error("sent November validators on December release")
					}
					return downloadResponse(http.StatusNotFound, nil), nil
				}
				if r.Header.Get("If-None-Match") != cached.etag || r.Header.Get("If-Modified-Since") != cached.lastModified {
					t.Errorf("incorrect validators: %v", r.Header)
				}
				return downloadResponse(http.StatusNotModified, nil), nil
			})}
			db, version, err := fetchDBIP(t.Context(), path, client, now, cached)
			if err != nil || db != nil || version != cached {
				t.Fatalf("unchanged cache: db=%p version=%+v err=%v", db, version, err)
			}
		})
	}
}

func TestRefreshAtomicallyReplacesOldCache(t *testing.T) {
	path := filepath.Join(t.TempDir(), "city.mmdb")
	before := fixtureMMDB(t)
	after := bytes.Replace(before, []byte("Example City"), []byte("Updated City"), 1)
	if bytes.Equal(before, after) {
		t.Fatal("fixture lacks expected city")
	}
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	old, err := openManagedMMDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	resp := downloadResponse(http.StatusOK, gzipData(t, after))
	resp.Header.Set("ETag", `"updated"`)
	resp.Header.Set("Last-Modified", "Tue, 01 Dec 2026 02:00:00 GMT")
	client := &http.Client{Transport: downloadTransport(func(*http.Request) (*http.Response, error) { return resp, nil })}
	db, version, err := fetchDBIP(t.Context(), path, client, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC), dbipVersion{})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if version.month != "2026-12" || version.etag != resp.Header.Get("ETag") || version.lastModified != resp.Header.Get("Last-Modified") {
		t.Errorf("unexpected version %+v", version)
	}
	var oldRecord, newRecord location
	ip := netip.MustParseAddr("192.0.2.1")
	if err := old.Lookup(ip).Decode(&oldRecord); err != nil {
		t.Fatal(err)
	}
	if err := db.Lookup(ip).Decode(&newRecord); err != nil {
		t.Fatal(err)
	}
	if oldRecord.City.Names.English != "Example City" || newRecord.City.Names.English != "Updated City" {
		t.Fatalf("city: old=%q new=%q", oldRecord.City.Names.English, newRecord.City.Names.English)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, after) {
		t.Errorf("published file differs, err=%v", err)
	}
}

func TestFailedRefreshPreservesCachedDatabase(t *testing.T) {
	data := fixtureMMDB(t)
	for _, kind := range []string{"cancelled", "corrupt", "unsolicited 304"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "city.mmdb")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := &http.Client{Transport: downloadTransport(func(*http.Request) (*http.Response, error) {
				if kind == "cancelled" {
					cancel()
					return downloadResponse(http.StatusOK, gzipData(t, data)), nil
				}
				if kind == "corrupt" {
					return downloadResponse(http.StatusOK, gzipData(t, []byte("invalid"))), nil
				}
				return downloadResponse(http.StatusNotModified, nil), nil
			})}
			db, _, err := fetchDBIP(ctx, path, client, time.Now(), dbipVersion{})
			if err == nil || db != nil || (kind == "cancelled" && !errors.Is(err, context.Canceled)) {
				t.Errorf("failed refresh: db=%p err=%v", db, err)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
				t.Fatalf("old cache changed: %v", err)
			}
		})
	}
}
