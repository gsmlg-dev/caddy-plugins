package handler

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/internal/proxywire"
	"github.com/quic-go/quic-go/http3"
)

// serveConnect owns the authorized TCP connection. After acknowledging CONNECT,
// failures abort the tunnel without writing another HTTP response.
func serveConnect(w http.ResponseWriter, r *http.Request, upstream net.Conn) error {
	defer upstream.Close()
	controller := http.NewResponseController(w)
	var fromClient io.Reader = r.Body
	var client io.Closer = r.Body
	var toClient io.Writer
	var chunks io.WriteCloser
	var activity chan struct{}
	if r.ProtoMajor == 1 {
		conn, buffered, err := proxywire.Hijack(w)
		if err != nil {
			return caddyhttp.Error(http.StatusInternalServerError, err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Time{})
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return nil
		}
		fromClient, toClient, client = conn, conn, conn
		// A client can send the first bytes of the tunnel with its headers.
		if n := buffered.Reader.Buffered(); n > 0 {
			fromClient = io.MultiReader(io.LimitReader(buffered.Reader, int64(n)), conn)
		}
	} else {
		var dst io.Writer = w
		w.Header().Del(proxywire.TunnelFraming)
		if r.ProtoMajor == 2 && proxywire.UsesChunks(r.Header) {
			w.Header().Set(proxywire.TunnelFraming, proxywire.Chunked)
			chunks = httputil.NewChunkedWriter(w)
			dst = chunks
		} else {
			activity = make(chan struct{}, 1)
			fromClient = uploadReader{r.Body, activity}
		}
		toClient = proxywire.FlushWriter{Writer: dst, Controller: controller}
		w.WriteHeader(http.StatusOK)
		if err := controller.Flush(); err != nil {
			return nil
		}
	}

	stop := context.AfterFunc(r.Context(), func() {
		_ = upstream.Close()
		if conn, ok := client.(net.Conn); ok {
			_ = conn.Close()
		}
	})
	defer stop()

	uploaded := make(chan struct{})
	go func() {
		defer close(uploaded)
		_, err := io.Copy(upstream, fromClient)
		// A client FIN can be the signal for the origin to send its reply.
		if err != nil || !closeTunnelWrite(upstream) {
			_ = upstream.Close()
		}
	}()
	_, err := io.Copy(toClient, upstream)
	if err == nil {
		switch {
		case chunks != nil:
			// The zero chunk is the TCP FIN. Keep the H2 response open until
			// the upload finishes, so net/http doesn't reset the request body.
			if err = chunks.Close(); err == nil {
				err = controller.Flush()
			}
		case r.ProtoMajor == 3:
			// quic-go cancels the request context on our own send FIN. Disarm
			// the cancellation hook first so the receive direction stays open.
			if stream := http3Stream(w); stream != nil && stop() {
				err = stream.HTTPStream().Close()
				if err == nil {
					// After FIN the request context can no longer interrupt
					// a stalled TCP write if the QUIC peer disconnects.
					drainUpload(activity, uploaded, client, upstream, time.Minute)
				}
			} else {
				_ = client.Close()
				_ = upstream.Close()
			}
		case r.ProtoMajor == 2:
			// Unextended H2 clients cannot receive FIN before we return.
			// Allow in-flight data without deadlocking a peer waiting for EOF.
			drainUpload(activity, uploaded, client, upstream, time.Second)
		case !closeTunnelWrite(toClient):
			_ = client.Close()
			_ = upstream.Close()
		}
	}
	if err != nil {
		if conn, ok := client.(net.Conn); ok {
			proxywire.Reset(conn)
		} else {
			_ = client.Close()
		}
		_ = upstream.Close()
	}
	<-uploaded
	if err != nil && r.ProtoMajor >= 2 && r.Context().Err() == nil {
		// Returning normally would translate a TCP reset to a successful EOF.
		panic(http.ErrAbortHandler)
	}
	return nil
}

func http3Stream(w http.ResponseWriter) http3.HTTPStreamer {
	for {
		if s, ok := w.(http3.HTTPStreamer); ok {
			return s
		}
		wrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		w = wrapper.Unwrap()
	}
}

func closeTunnelWrite(dst io.Writer) bool {
	w, ok := dst.(interface{ CloseWrite() error })
	return ok && w.CloseWrite() == nil
}

type uploadReader struct {
	io.Reader
	activity chan<- struct{}
}

func (r uploadReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		select {
		case r.activity <- struct{}{}:
		default:
		}
	}
	return n, err
}

// Bound inactivity only after the origin has finished sending.
func drainUpload(activity, uploaded <-chan struct{}, client, upstream io.Closer, idle time.Duration) {
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-uploaded:
			return
		case <-activity:
			timer.Reset(idle)
		case <-timer.C:
			_ = client.Close()
			_ = upstream.Close()
			return
		}
	}
}
