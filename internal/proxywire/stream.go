package proxywire

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Go's H2 server cannot finish a response while still accepting an upload.
// Peers can opt into chunk framing inside the CONNECT response to signal FIN
// independently. This is not the HTTP Transfer-Encoding header.
const TunnelFraming = "Proxy-Tunnel-Framing"
const Chunked = "chunked"

func UsesChunks(h http.Header) bool {
	values := h.Values(TunnelFraming)
	return len(values) == 1 && values[0] == Chunked
}

// FlushWriter delivers even a single TLS record or SSE event before the
// sender waits for a reply.
type FlushWriter struct {
	Writer     io.Writer
	Controller *http.ResponseController
}

func (w FlushWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil {
		err = w.Controller.Flush()
	}
	return n, err
}

// Hijack skips Caddy's access-log recorder for CONNECT. Its hijackedConn
// hides TCP/TLS CloseWrite, which would turn a FIN into a full close.
func Hijack(w http.ResponseWriter) (net.Conn, *bufio.ReadWriter, error) {
	if recorder, ok := w.(interface {
		caddyhttp.ResponseRecorder
		Unwrap() http.ResponseWriter
	}); ok {
		w = recorder.Unwrap()
	}
	return http.NewResponseController(w).Hijack()
}

// Reset signals a failed tunnel to an HTTP/1 client instead of a clean EOF.
func Reset(conn net.Conn) {
	if c, ok := conn.(*tls.Conn); ok {
		conn = c.NetConn()
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
}
