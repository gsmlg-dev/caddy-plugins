package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"

	"github.com/gsmlg-dev/caddy-plugins/vpn/device"
)

// StartDevices opens each IP identity's device for the server's lifetime.
// Call this during service activation, after setting BackendFactory and before
// serving clients. New and configuration validation never open devices.
// Library users which omit this call retain association-owned devices.
func (e *Engine) StartDevices() error {
	e.deviceLifecycle.Lock()
	defer e.deviceLifecycle.Unlock()
	e.deviceMu.Lock()
	defer e.deviceMu.Unlock()
	select {
	case <-e.done:
		return io.ErrClosedPipe
	default:
	}
	if e.devices != nil {
		return nil
	}
	e.mu.Lock()
	active := len(e.ipSessions) != 0
	e.mu.Unlock()
	if active {
		return errors.New("cannot start managed VPN devices with active IP associations")
	}
	configs := ipDeviceConfigs(e.config.Load())
	opened := make(map[string]*ownedDevice, len(configs))
	for _, name := range slices.Sorted(maps.Keys(configs)) {
		ctx, cancel := context.WithCancel(context.Background())
		backend, err := e.BackendFactory(ctx, name, configs[name])
		if err != nil || backend == nil {
			cancel()
			if backend != nil {
				err = errors.Join(err, backend.Close())
			}
			if err == nil {
				err = errors.New("backend returned no packet interface")
			}
			for _, d := range opened {
				err = errors.Join(err, d.close())
			}
			return fmt.Errorf("starting VPN device for %s: %w", name, err)
		}
		d := &ownedDevice{backend: backend, ctx: ctx, cancel: cancel, done: make(chan struct{})}
		opened[name] = d
		go d.readPackets()
	}
	e.devices = opened
	e.devicesManaged = true
	return nil
}

// StopDevices closes server-owned devices and wakes their current associations.
// It is safe to repeat. StartDevices can open them again until Engine.Close.
func (e *Engine) StopDevices() error {
	e.deviceLifecycle.Lock()
	defer e.deviceLifecycle.Unlock()
	e.deviceMu.Lock()
	devices, managed := e.devices, e.devicesManaged
	e.devices = nil
	e.deviceMu.Unlock()
	if managed {
		e.endSessions("shutdown")
	}
	e.stopLeases()
	var failures []error
	for _, d := range devices {
		failures = append(failures, d.close())
	}
	return errors.Join(failures...)
}

func ipDeviceConfigs(c *configuration) map[string]device.Config {
	configs := make(map[string]device.Config)
	for _, i := range c.identities {
		if i.modes["ip"] {
			cfg := i.config.Device
			cfg.MTU = c.config.MTU
			configs[i.name] = cfg
		}
	}
	return configs
}

// ownedDevice continuously drains the TUN, including while no client is
// attached. Each association gets a separate receive queue so buffered packets
// from an old association cannot be read by its replacement.
type ownedDevice struct {
	backend device.PacketConn
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	mu      sync.Mutex
	current *deviceSession
	readErr error
	once    sync.Once
	err     error
}

func (d *ownedDevice) readPackets() {
	defer close(d.done)
	for {
		packet, err := d.backend.ReadPacket(d.ctx)
		d.mu.Lock()
		if err != nil {
			d.readErr = err
			if d.current != nil {
				d.current.cancel()
			}
			d.mu.Unlock()
			return
		}
		if session := d.current; session != nil {
			select {
			case session.packets <- append([]byte(nil), packet...):
			default:
			}
		}
		d.mu.Unlock()
	}
}

func (d *ownedDevice) attach() (device.PacketConn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.readErr != nil {
		return nil, d.readErr
	}
	if err := d.ctx.Err(); err != nil {
		return nil, err
	}
	if d.current != nil {
		return nil, errors.New("IP device already has an association")
	}
	ctx, cancel := context.WithCancel(d.ctx)
	s := &deviceSession{owner: d, ctx: ctx, cancel: cancel, packets: make(chan []byte, 64)}
	d.current = s
	return s, nil
}

func (d *ownedDevice) close() error {
	d.once.Do(func() {
		d.cancel()
		d.err = d.backend.Close()
		<-d.done
	})
	return d.err
}

type deviceSession struct {
	owner   *ownedDevice
	ctx     context.Context
	cancel  context.CancelFunc
	packets chan []byte
}

func (s *deviceSession) ReadPacket(ctx context.Context) ([]byte, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, io.ErrClosedPipe
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.ctx.Done():
		return nil, io.ErrClosedPipe
	case packet := <-s.packets:
		if s.ctx.Err() != nil {
			return nil, io.ErrClosedPipe
		}
		return packet, nil
	}
}

func (s *deviceSession) WritePacket(ctx context.Context, packet []byte) error {
	writeCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	defer cancel()
	s.owner.mu.Lock()
	active := s.owner.current == s && s.ctx.Err() == nil
	s.owner.mu.Unlock()
	if !active {
		return io.ErrClosedPipe
	}
	return s.owner.backend.WritePacket(writeCtx, packet)
}

func (s *deviceSession) Close() error {
	s.cancel()
	s.owner.mu.Lock()
	if s.owner.current == s {
		s.owner.current = nil
	}
	s.owner.mu.Unlock()
	return nil
}

func (s *deviceSession) Name() string { return device.InterfaceName(s.owner.backend, "") }
