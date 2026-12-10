package ip_location

import (
	"errors"
	"net/netip"
	"sync"

	"github.com/oschwald/maxminddb-golang/v2"
)

// A lookup holds a read lock until decoding finishes. Replacing the reader can
// then safely unmap the old file while other sites start using the new edition.
type database struct {
	mu     sync.RWMutex
	reader *maxminddb.Reader
}

func (db *database) lookup(ip netip.Addr) (location, error) {
	db.mu.RLock()
	defer db.mu.RUnlock()
	if db.reader == nil {
		return location{}, errors.New("database is closed")
	}
	if ip.Is6() && db.reader.Metadata.IPVersion == 4 {
		return location{}, nil
	}
	var record location
	if err := db.reader.Lookup(ip).Decode(&record); err != nil {
		return location{}, err
	}
	return record, nil
}

func (db *database) swap(reader *maxminddb.Reader) error {
	db.mu.Lock()
	old := db.reader
	db.reader = reader
	db.mu.Unlock()
	if old != nil {
		return old.Close()
	}
	return nil
}

func (db *database) close() error { return db.swap(nil) }
