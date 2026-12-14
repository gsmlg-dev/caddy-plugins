package client

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// tcpResponse decodes the negotiated HTTP response only. The upload is raw
// TCP data and remains writable after the zero-length frame signals EOF.
type tcpResponse struct {
	io.ReadCloser
	cancel     context.CancelFunc
	mu         sync.Mutex
	remaining  int
	eof        bool
	uploadDone atomic.Bool
	oneFIN     atomic.Bool
}

func (r *tcpResponse) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.remaining == 0 {
		var size [2]byte
		if _, err := io.ReadFull(r.ReadCloser, size[:]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		r.remaining = int(binary.BigEndian.Uint16(size[:]))
		if r.remaining == 0 {
			r.eof = true
			if err := r.finish(); err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
	}
	n, err := r.ReadCloser.Read(p[:min(len(p), r.remaining)])
	r.remaining -= n
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (r *tcpResponse) sentFIN() error {
	if r.uploadDone.Swap(true) {
		return nil
	}
	return r.finish()
}

// The second FIN must wait for the server to finish reading the upload.
// Otherwise an immediate Close by a local proxy can discard queued HTTP DATA.
// A concurrent Close or cancellation still interrupts this wait.
func (r *tcpResponse) finish() error {
	if !r.oneFIN.Swap(true) {
		return nil
	}
	timer := time.AfterFunc(10*time.Second, r.cancel)
	defer timer.Stop()
	var b [1]byte
	n, err := io.ReadFull(r.ReadCloser, b[:])
	if n != 0 {
		return errors.New("unexpected TCP response data after FIN")
	}
	if err == io.EOF {
		return nil
	}
	return err
}
