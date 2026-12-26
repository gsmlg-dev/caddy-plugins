package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/gsmlg-dev/caddy-plugins/vpn/protocol"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// On Go 1.27, x/net's ClientConn delegates to net/http, whose generic
// request validation rejects :protocol before HTTP/2 sees it. Use the
// public framing API for just one Extended CONNECT on an already verified
// TLS connection. Only stream 1 exists. There is no pool, redirect or retry.
const (
	h2Window      = 65535
	h2FrameSize   = 16384
	h2HeaderLimit = 32 << 10
)

type packetH2 struct {
	conn       net.Conn
	maxHeaders uint32
	fr         *http2.Framer
	writeMu    sync.Mutex    // serialize DATA with control frames, never held while waiting for credit
	upload     chan struct{} // serialize whole capsules, including mDNS, across frame boundaries

	mu      sync.Mutex
	changed *sync.Cond
	err     error

	connWindow    int64
	streamWindow  int64
	initialWindow int64
	in            bytes.Buffer
	uncredited    int // received bytes, including padding, not yet acknowledged
}

func newPacketH2(ctx context.Context, conn net.Conn) (h2Client, error) {
	c := &packetH2{
		conn: conn, maxHeaders: h2HeaderLimit, fr: http2.NewFramer(conn, conn),
		upload:     make(chan struct{}, 1),
		connWindow: h2Window, streamWindow: h2Window, initialWindow: h2Window,
	}
	c.changed = sync.NewCond(&c.mu)
	c.fr.SetMaxReadFrameSize(h2FrameSize)
	c.fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	c.fr.MaxHeaderListSize = h2HeaderLimit
	// A missing SETTINGS frame is still a transport failure. Stop the
	// dial callback before the authenticated stream takes ownership.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	err := c.negotiate()
	if !stop() || ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (c *packetH2) negotiate() error {
	if _, err := io.WriteString(c.conn, http2.ClientPreface); err != nil {
		return err
	}
	if err := c.fr.WriteSettings(http2.Setting{ID: http2.SettingEnablePush, Val: 0},
		http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: h2HeaderLimit}); err != nil {
		return err
	}
	first, err := c.fr.ReadFrame()
	if err != nil {
		return err
	}
	settings, ok := first.(*http2.SettingsFrame)
	if !ok || settings.IsAck() {
		return errors.New("missing initial HTTP/2 SETTINGS")
	}
	if enabled, _ := settings.Value(http2.SettingEnableConnectProtocol); enabled != 1 {
		return errors.New("peer lacks HTTP/2 Extended CONNECT")
	}
	if n, ok := settings.Value(http2.SettingMaxConcurrentStreams); ok && n == 0 {
		return errors.New("peer permits no HTTP/2 streams")
	}
	if limit, ok := settings.Value(http2.SettingMaxHeaderListSize); ok {
		c.maxHeaders = min(c.maxHeaders, limit)
	}
	return c.settings(settings)
}

func (c *packetH2) open(req *http.Request) (*http.Response, io.WriteCloser, error) {
	// Send credentials only after SETTINGS_ENABLE_CONNECT_PROTOCOL.
	if err := c.sendConnect(req); err != nil {
		return nil, nil, err
	}
	for {
		frame, err := c.nextFrame()
		if err != nil {
			return nil, nil, err
		}
		h, ok := frame.(*http2.MetaHeadersFrame)
		if !ok || h.Truncated || len(h.PseudoFields()) != 1 {
			return nil, nil, errors.New("invalid HTTP/2 CONNECT response headers")
		}
		status := h.PseudoValue("status")
		code, err := strconv.Atoi(status)
		if err != nil || len(status) != 3 || code < 100 || code > 599 || code == 101 {
			return nil, nil, errors.New("invalid HTTP/2 CONNECT status")
		}
		if code < 200 {
			if h.StreamEnded() {
				return nil, nil, io.ErrUnexpectedEOF
			}
			continue
		}
		resp := &http.Response{StatusCode: code, Status: status + " " + http.StatusText(code), Header: make(http.Header), Body: c}
		for _, field := range h.RegularFields() {
			resp.Header.Add(field.Name, field.Value)
		}
		if code == http.StatusOK {
			if h.StreamEnded() {
				return nil, nil, io.ErrUnexpectedEOF
			}
			go c.receive()
		}
		return resp, c, nil
	}
}

func (c *packetH2) sendConnect(req *http.Request) error {
	if !httpguts.ValidHostHeader(req.Host) {
		return errors.New("invalid HTTP/2 CONNECT authority")
	}
	fields := []hpack.HeaderField{
		{Name: ":method", Value: http.MethodConnect},
		{Name: ":protocol", Value: req.Proto},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: req.Host},
		{Name: ":path", Value: req.URL.RequestURI()},
	}
	for name, values := range req.Header {
		if !httpguts.ValidHeaderFieldName(name) {
			return errors.New("invalid HTTP/2 CONNECT header name")
		}
		name = strings.ToLower(name)
		for _, value := range values {
			fields = append(fields, hpack.HeaderField{Name: name, Value: value, Sensitive: name == "authorization"})
		}
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	// No dynamic table is needed for a single request.
	enc.SetMaxDynamicTableSize(0)
	var size uint32
	for _, field := range fields {
		if !httpguts.ValidHeaderFieldValue(field.Value) {
			return errors.New("invalid HTTP/2 CONNECT header value")
		}
		size += field.Size()
		if err := enc.WriteField(field); err != nil {
			return err
		}
	}
	if size > c.maxHeaders || block.Len() > h2FrameSize {
		return errors.New("HTTP/2 CONNECT headers too large")
	}
	return c.fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, EndHeaders: true, BlockFragment: block.Bytes()})
}

func (c *packetH2) settings(f *http2.SettingsFrame) error {
	if f.IsAck() {
		return nil
	}
	if f.HasDuplicates() {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	err := f.ForeachSetting(func(s http2.Setting) error {
		if err := s.Valid(); err != nil {
			return err
		}
		switch s.ID {
		case http2.SettingEnableConnectProtocol:
			// RFC 8441 section 3 forbids withdrawing a prior advertisement.
			if s.Val != 1 {
				return http2.ConnectionError(http2.ErrCodeProtocol)
			}
		case http2.SettingInitialWindowSize:
			c.mu.Lock()
			defer c.mu.Unlock()
			c.streamWindow += int64(s.Val) - c.initialWindow
			c.initialWindow = int64(s.Val)
			if c.streamWindow > 1<<31-1 {
				return http2.ConnectionError(http2.ErrCodeFlowControl)
			}
			c.changed.Broadcast()
		}
		return nil
	})
	if err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.fr.WriteSettingsAck()
}

// nextFrame consumes connection control frames even when the upload window
// is zero. A GOAWAY that includes our stream still allows it to finish.
func (c *packetH2) nextFrame() (http2.Frame, error) {
	for {
		frame, err := c.fr.ReadFrame()
		if err != nil {
			return nil, err
		}
		id := frame.Header().StreamID
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			err = c.settings(f)
		case *http2.PingFrame:
			if !f.IsAck() {
				c.writeMu.Lock()
				err = c.fr.WritePing(true, f.Data)
				c.writeMu.Unlock()
			}
		case *http2.WindowUpdateFrame:
			if id > 1 {
				return nil, http2.ConnectionError(http2.ErrCodeProtocol)
			}
			c.mu.Lock()
			window := &c.connWindow
			if id == 1 {
				window = &c.streamWindow
			}
			*window += int64(f.Increment)
			if *window > 1<<31-1 {
				err = http2.ConnectionError(http2.ErrCodeFlowControl)
			}
			c.changed.Broadcast()
			c.mu.Unlock()
		case *http2.GoAwayFrame:
			if f.LastStreamID < 1 || f.ErrCode != http2.ErrCodeNo {
				return nil, fmt.Errorf("HTTP/2 GOAWAY: %s", f.ErrCode)
			}
		case *http2.RSTStreamFrame:
			return nil, http2.StreamError{StreamID: id, Code: f.ErrCode}
		case *http2.DataFrame, *http2.MetaHeadersFrame:
			if id != 1 {
				return nil, http2.ConnectionError(http2.ErrCodeProtocol)
			}
			return frame, nil
		case *http2.PushPromiseFrame:
			return nil, http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if err != nil {
			return nil, err
		}
	}
}

func (c *packetH2) receive() {
	for {
		frame, err := c.nextFrame()
		if err != nil {
			c.finish(err)
			return
		}
		f, ok := frame.(*http2.DataFrame)
		if !ok {
			c.finish(errors.New("unexpected HTTP/2 CONNECT trailers"))
			return
		}
		c.mu.Lock()
		c.uncredited += int(f.Length)
		if c.uncredited > h2Window {
			c.mu.Unlock()
			c.finish(http2.ConnectionError(http2.ErrCodeFlowControl))
			return
		}
		c.in.Write(f.Data())
		c.changed.Broadcast()
		credit := c.takeCredit()
		c.mu.Unlock()
		if f.StreamEnded() {
			c.finish(io.EOF)
			return
		}
		if err := c.grant(credit); err != nil {
			c.finish(err)
			return
		}
	}
}

// The receive buffer is bounded by one connection window. Return credit
// only for consumed data and padding. Both windows cover the same stream.
func (c *packetH2) takeCredit() uint32 {
	n := c.uncredited - c.in.Len()
	if n < h2FrameSize || c.err != nil {
		return 0
	}
	c.uncredited -= n
	return uint32(n)
}

func (c *packetH2) grant(n uint32) error {
	if n == 0 {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.fr.WriteWindowUpdate(0, n); err != nil {
		return err
	}
	return c.fr.WriteWindowUpdate(1, n)
}

func (c *packetH2) Read(p []byte) (int, error) {
	c.mu.Lock()
	for c.in.Len() == 0 && c.err == nil {
		c.changed.Wait()
	}
	if c.in.Len() == 0 {
		err := c.err
		c.mu.Unlock()
		return 0, err
	}
	n, _ := c.in.Read(p)
	credit := c.takeCredit()
	c.mu.Unlock()
	return n, c.grant(credit)
}

// A capsule can span multiple writes and DATA frames. Until the first
// frame starts, cancellation can discard just this capsule. From then on
// the stream might contain an incomplete prefix and must be retired.
type h2Upload struct {
	conn    *packetH2
	ctx     context.Context
	started bool // guarded by conn.mu
}

func (c *packetH2) writeCapsule(ctx context.Context, kind uint64, payload []byte) error {
	select {
	case c.upload <- struct{}{}:
		defer func() { <-c.upload }()
	case <-ctx.Done():
		return ctx.Err()
	}

	w := &h2Upload{conn: c, ctx: ctx}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		c.mu.Lock()
		started := w.started
		c.changed.Broadcast()
		c.mu.Unlock()
		if started {
			// Also interrupt a blocked socket write.
			_ = c.finish(ctx.Err())
		}
	})
	err := protocol.WriteCapsule(w, kind, payload)
	if !stop() {
		<-done
		return ctx.Err()
	}
	if err != nil {
		_ = c.finish(err)
	}
	return err
}

func (c *packetH2) Write(p []byte) (int, error) {
	// Initial configuration is serialized before the session is published.
	return (&h2Upload{conn: c, ctx: context.Background()}).Write(p)
}

func (w *h2Upload) Write(p []byte) (int, error) {
	c := w.conn
	written := 0
	for len(p) > 0 {
		c.mu.Lock()
		for (c.connWindow <= 0 || c.streamWindow <= 0) && c.err == nil && w.ctx.Err() == nil {
			c.changed.Wait()
		}
		if err := w.ctx.Err(); err != nil {
			c.mu.Unlock()
			return written, err
		}
		if c.err != nil {
			err := c.err
			c.mu.Unlock()
			return written, err
		}
		n := min(int64(len(p)), h2FrameSize, c.connWindow, c.streamWindow)
		w.started = true
		c.connWindow -= n
		c.streamWindow -= n
		c.mu.Unlock()
		c.writeMu.Lock()
		err := c.fr.WriteData(1, false, p[:n])
		c.writeMu.Unlock()
		if err != nil {
			return written, err
		}
		p = p[n:]
		written += int(n)
	}
	return written, nil
}

func (c *packetH2) finish(err error) error {
	c.mu.Lock()
	if c.err != nil {
		c.mu.Unlock()
		return nil
	}
	c.err = err
	c.changed.Broadcast()
	c.mu.Unlock()
	return c.conn.Close()
}

func (c *packetH2) Close() error { return c.finish(net.ErrClosed) }
