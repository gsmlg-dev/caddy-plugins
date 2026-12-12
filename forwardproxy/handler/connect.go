package handler

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// serveConnect owns the authorized TCP connection. After acknowledging CONNECT,
// failures end the tunnel without writing another HTTP response.
func serveConnect(w http.ResponseWriter, r *http.Request, upstream net.Conn) error {
	defer upstream.Close()
	controller := http.NewResponseController(w)
	var fromClient io.Reader = r.Body
	var toClient io.Writer = tunnelWriter{w, controller}
	var client io.Closer = r.Body
	if r.ProtoMajor == 1 {
		conn, buffered, err := controller.Hijack()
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
		w.WriteHeader(http.StatusOK)
		if err := controller.Flush(); err != nil {
			return nil
		}
	}

	stop := context.AfterFunc(r.Context(), func() {
		_ = upstream.Close()
		if conn, ok := toClient.(net.Conn); ok {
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
	// An HTTP/2 or HTTP/3 response ends when the handler returns. Interrupt
	// any pending upload first so it cannot outlive the request.
	if err != nil || !closeTunnelWrite(toClient) {
		_ = client.Close()
		_ = upstream.Close()
	}
	<-uploaded
	return nil
}

func closeTunnelWrite(dst io.Writer) bool {
	w, ok := dst.(interface{ CloseWrite() error })
	return ok && w.CloseWrite() == nil
}

// A small response (e.g. a TLS record) must reach the client before either
// peer waits for more bytes.
type tunnelWriter struct {
	w          http.ResponseWriter
	controller *http.ResponseController
}

func (w tunnelWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err == nil {
		err = w.controller.Flush()
	}
	return n, err
}
