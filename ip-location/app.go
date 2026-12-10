package ip_location

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(new(App))
}

// App maintains the DB-IP City Lite database shared by this configuration's sites.
type App struct {
	// MMDB is the destination file. By default it lives in Caddy's data directory.
	MMDB string `json:"mmdb,omitempty"`
	// UpdateInterval is the time between release checks. The default is 24 hours.
	UpdateInterval caddy.Duration `json:"update_interval,omitempty"`

	db         database
	version    dbipVersion
	client     http.Client
	ctx        caddy.Context
	logger     *zap.Logger
	firstCheck time.Time
	cancel     context.CancelFunc
	done       chan struct{}
}

func (*App) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "ip_location",
		New: func() caddy.Module { return new(App) },
	}
}

func (a *App) Provision(ctx caddy.Context) error {
	if a.UpdateInterval < 0 {
		return errors.New("ip_location: update_interval must be positive")
	}
	if a.UpdateInterval == 0 {
		a.UpdateInterval = caddy.Duration(24 * time.Hour)
	}
	if a.MMDB == "" {
		a.MMDB = filepath.Join(caddy.AppDataDir(), "ip-location", "dbip-city-lite.mmdb")
	}

	a.ctx = ctx
	a.logger = ctx.Logger()
	a.client.Timeout = 5 * time.Minute
	info, err := os.Stat(a.MMDB)
	if errors.Is(err, os.ErrNotExist) {
		if err := a.refresh(ctx); err != nil {
			return fmt.Errorf("ip_location: initialize %q: %w", a.MMDB, err)
		}
		a.firstCheck = time.Now().Add(time.Duration(a.UpdateInterval))
		return nil
	}
	if err != nil {
		return fmt.Errorf("ip_location: stat cache: %w", err)
	}
	reader, err := openManagedMMDB(a.MMDB)
	if err != nil {
		return fmt.Errorf("ip_location: open %q: %w", a.MMDB, err)
	}
	a.firstCheck = info.ModTime().Add(time.Duration(a.UpdateInterval))
	return a.db.swap(reader)
}

func (a *App) refresh(ctx context.Context) error {
	reader, version, err := fetchDBIP(ctx, a.MMDB, &a.client, time.Now(), a.version)
	if err != nil {
		return err
	}
	a.version = version
	if reader == nil {
		return nil // the cached release is still current
	}
	return a.db.swap(reader)
}

func (a *App) Start() error {
	ctx, cancel := context.WithCancel(a.ctx)
	a.cancel = cancel
	a.done = make(chan struct{})
	go func() {
		defer close(a.done)
		interval := time.Duration(a.UpdateInterval)
		timer := time.NewTimer(min(interval, time.Until(a.firstCheck)))
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if err := a.refresh(ctx); err != nil && ctx.Err() == nil {
					a.logger.Warn("DB-IP City Lite update failed", zap.String("path", a.MMDB), zap.Error(err))
				}
				timer.Reset(interval)
			}
		}
	}()
	return nil
}

func (a *App) Stop() error {
	if a.cancel != nil {
		a.cancel()
		<-a.done
	}
	return nil
}

func (a *App) Cleanup() error {
	return errors.Join(a.Stop(), a.db.close())
}

var (
	_ caddy.App          = (*App)(nil)
	_ caddy.Provisioner  = (*App)(nil)
	_ caddy.CleanerUpper = (*App)(nil)
)
