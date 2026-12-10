package ip_location

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	maxDBIPArchiveSize  = 256 << 20
	maxDBIPDatabaseSize = 512 << 20
)

type dbipVersion struct {
	month        string
	etag         string
	lastModified string
}

func fetchDBIP(ctx context.Context, path string, client *http.Client, now time.Time, cached dbipVersion) (*maxminddb.Reader, dbipVersion, error) {
	before, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, cached, err
	}
	now = now.UTC()
	current := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for date := current; ; date = date.AddDate(0, -1, 0) {
		month := date.Format("2006-01")
		url := "https://download.db-ip.com/free/dbip-city-lite-" + month + ".mmdb.gz"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, cached, err
		}
		req.Header.Set("Accept-Encoding", "identity")
		conditional := before != nil && cached.month == month && (cached.etag != "" || cached.lastModified != "")
		if conditional {
			if cached.etag != "" {
				req.Header.Set("If-None-Match", cached.etag)
			}
			if cached.lastModified != "" {
				req.Header.Set("If-Modified-Since", cached.lastModified)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, cached, err
		}
		// At a month boundary the latest release may not be published yet.
		if resp.StatusCode == http.StatusNotFound && date == current {
			resp.Body.Close()
			if before == nil {
				continue // bootstrap from the previous month
			}
			if cached.month == "" {
				// Provisioning may have raced another publisher. Adopt its file.
				db, err := openManagedMMDB(path)
				return db, cached, err
			}
			return nil, cached, nil
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotModified && conditional {
			return nil, cached, nil
		}
		if resp.StatusCode != http.StatusOK {
			return nil, cached, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
		}
		version := dbipVersion{month: month, etag: resp.Header.Get("ETag"), lastModified: resp.Header.Get("Last-Modified")}
		return installDBIP(ctx, path, before, resp, version)
	}
}

func installDBIP(ctx context.Context, path string, before os.FileInfo, resp *http.Response, version dbipVersion) (*maxminddb.Reader, dbipVersion, error) {
	if resp.ContentLength > maxDBIPArchiveSize {
		return nil, dbipVersion{}, errors.New("DB-IP archive exceeds size limit")
	}
	archive := &io.LimitedReader{R: resp.Body, N: maxDBIPArchiveSize + 1}
	unpacked, err := gzip.NewReader(archive)
	if err != nil {
		return nil, dbipVersion{}, err
	}
	defer unpacked.Close()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, dbipVersion{}, err
	}
	tmp, err := os.CreateTemp(dir, ".dbip-city-lite-*.mmdb")
	if err != nil {
		return nil, dbipVersion{}, err
	}
	defer os.Remove(tmp.Name())
	n, copyErr := io.Copy(tmp, io.LimitReader(unpacked, maxDBIPDatabaseSize+1))
	closeErr := tmp.Close()
	if copyErr != nil {
		return nil, dbipVersion{}, copyErr
	}
	if closeErr != nil {
		return nil, dbipVersion{}, closeErr
	}
	if archive.N == 0 || n > maxDBIPDatabaseSize {
		return nil, dbipVersion{}, errors.New("DB-IP download exceeds size limit")
	}

	db, err := openManagedMMDB(tmp.Name())
	if err != nil {
		return nil, dbipVersion{}, fmt.Errorf("open downloaded MMDB: %w", err)
	}
	// Two Caddy configs can overlap during reload. Only serialize publication;
	// lookups and downloads for other configs continue while an archive streams.
	publishMu.Lock()
	defer publishMu.Unlock()
	err = ctx.Err()
	if err == nil {
		err = publishDBIP(tmp.Name(), path, before)
	}
	if err == nil {
		return db, version, nil
	}
	if closeErr := db.Close(); closeErr != nil {
		return nil, dbipVersion{}, errors.Join(err, closeErr)
	}
	if errors.Is(err, os.ErrExist) {
		// Another updater won. Its validators cannot be inferred from our response.
		winner, err := openManagedMMDB(path)
		return winner, dbipVersion{}, err
	}
	return nil, dbipVersion{}, err
}

var publishMu sync.Mutex

func publishDBIP(tmp, path string, before os.FileInfo) error {
	if before == nil {
		return os.Link(tmp, path)
	}
	current, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if current != nil && !os.SameFile(before, current) {
		return os.ErrExist
	}
	return os.Rename(tmp, path)
}

func openManagedMMDB(path string) (*maxminddb.Reader, error) {
	if runtime.GOOS == "windows" {
		// An active Windows file mapping would prevent replacing the cache.
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return maxminddb.OpenBytes(data)
	}
	return maxminddb.Open(path)
}
