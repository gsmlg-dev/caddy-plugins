package vpn

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/gsmlg-dev/caddy-plugins/vpn/client"
	"go.uber.org/zap"
)

// A named client's lifetime spans overlapping Caddy configurations. Start
// never waits for DNS, a VPN handshake, device setup or a retry timer.
func (r *clientRuntime) start(logger *zap.Logger) {
	r.once.Do(func() {
		go r.run(logger.With(zap.String("client", r.name)))
	})
}

func (r *clientRuntime) run(logger *zap.Logger) {
	defer close(r.done)
	c := r.first
	r.first = nil
	delay := time.Second
	for {
		if r.ctx.Err() != nil {
			_ = c.Close()
			return
		}
		c.KeepPrimaryAlive = true
		err := c.Start(r.ctx)
		if err == nil {
			logger.Info("VPN client ready")
			delay = time.Second
			err = c.Wait(r.ctx)
		}
		// Start is single-use. Finish releasing this generation's listeners,
		// TUN, routes and hooks before trying to acquire any of them again.
		_ = c.Close()
		if r.ctx.Err() != nil {
			return
		}
		if errors.Is(err, client.ErrTerminalOpen) {
			// Remote errors can contain arbitrary peer-supplied text.
			logger.Error("VPN client stopped after certificate failure, rejected or unconfirmed Open")
			return
		}
		logger.Warn("VPN client unavailable, retrying", zap.Error(err), zap.Duration("retry_in", delay))
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(2*delay, 30*time.Second)

		// Each attempt starts with the original hostnames, not addresses
		// pinned before a failed attempt changed the routing table.
		var cfg client.Config
		if err = json.Unmarshal(r.config, &cfg); err == nil {
			c, err = client.New(cfg)
		}
		if err != nil {
			logger.Error("VPN client configuration no longer valid", zap.Error(err))
			return
		}
	}
}
