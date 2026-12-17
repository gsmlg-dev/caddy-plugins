//go:build linux || freebsd

package device

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

type tun struct {
	file     *os.File
	name     string
	once     sync.Once
	mu       sync.Mutex
	closed   bool
	undo     [][]string
	cancel   context.CancelFunc
	closeErr error
}

// Open creates an exclusively owned non-persistent TUN. With Configure enabled,
// only newly added interface-scoped resources are removed on Close. It does not
// enable forwarding or add NAT/firewall rules on behalf of the operator.
func Open(ctx context.Context, cfg Config) (PacketConn, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t, err := openTUN(ctx, cfg.Name)
	if err != nil {
		return nil, err
	}
	if cfg.Configure {
		if err = t.apply(ctx, cfg); err != nil {
			return nil, errors.Join(err, t.Close())
		}
	}
	watchCtx, cancel := context.WithCancel(ctx)
	t.cancel = cancel
	go func() { <-watchCtx.Done(); _ = t.Close() }()
	return t, nil
}

func (t *tun) reset(ctx context.Context) error {
	var failures []error
	var remaining [][]string
	for i := len(t.undo) - 1; i >= 0; i-- {
		if err := t.command(ctx, t.undo[i]...); err != nil {
			failures = append(failures, err)
			remaining = append(remaining, t.undo[i])
		}
	}
	slices.Reverse(remaining)
	t.undo = remaining
	return errors.Join(failures...)
}

func (t *tun) Reconfigure(ctx context.Context, old, next Config) (err error) {
	t.mu.Lock()
	fatal := false
	defer func() {
		t.mu.Unlock()
		if fatal {
			err = errors.Join(err, t.Close())
		}
	}()
	if t.closed {
		return os.ErrClosed
	}
	// A failed replacement must not strand a partial address, route or DNS
	// snapshot. Rollback also runs when the handshake context was cancelled.
	err = t.reset(ctx)
	if err == nil {
		err = t.apply(ctx, next)
	}
	if err == nil {
		return nil
	}
	rollback, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rollbackErr := t.reset(rollback)
	if rollbackErr == nil {
		rollbackErr = t.apply(rollback, old)
	}
	if rollbackErr != nil {
		// A partially restored interface cannot carry another session. Mark it
		// closed under the lock, then release it before Close takes the lock.
		t.closed = true
		fatal = true
		return errors.Join(err, fmt.Errorf("restore TUN configuration: %w", rollbackErr))
	}
	return err
}

func (t *tun) Name() string { return t.name }

func (t *tun) command(ctx context.Context, args ...string) error {
	out, err := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (t *tun) add(ctx context.Context, do, undo []string) error {
	if err := t.command(ctx, do...); err != nil {
		return err
	}
	t.undo = append(t.undo, undo)
	return nil
}

func (t *tun) Close() error {
	t.once.Do(func() {
		if t.cancel != nil {
			t.cancel()
		}
		t.mu.Lock()
		defer t.mu.Unlock()
		t.closed = true
		t.closeErr = t.release()
	})
	return t.closeErr
}
