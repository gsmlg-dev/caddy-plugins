package client

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHTTPForwardDeliversStreamingHeadersAndEventsBeforeEOF(t *testing.T) {
	for _, ct := range []string{"text/event-stream; charset=utf-8", "application/x-ndjson"} {
		t.Run(ct, func(t *testing.T) {
			emit := make(chan string)
			stopped := make(chan struct{})
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(stopped)
				w.Header().Set("Content-Type", ct)
				if ct == "text/event-stream; charset=utf-8" {
					// SSE needs immediate delivery even with a declared length.
					w.Header().Set("Content-Length", "4096")
				}
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				for {
					select {
					case <-r.Context().Done():
						return
					case event := <-emit:
						if _, err := io.WriteString(w, event); err != nil {
							return
						}
						w.(http.Flusher).Flush()
					}
				}
			}))
			defer upstream.Close()
			proxy := startLocalProxy(t, "http", &localProxyDialer{})
			conn, err := net.Dial("tcp", proxy)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = fmt.Fprintf(conn, "GET %s/stream HTTP/1.1\r\nHost: ignored.test\r\n\r\n", upstream.URL); err != nil {
				t.Fatal(err)
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("headers before first event: %v", err)
			}
			if response.StatusCode != 200 || response.Header.Get("Content-Type") != ct {
				t.Fatalf("unexpected stream response: %v", response)
			}
			for _, event := range []string{"data: one\n\n", "data: two\n\n"} {
				select {
				case emit <- event:
				case <-stopped:
					t.Fatal("upstream closed before event")
				case <-time.After(2 * time.Second):
					t.Fatal("upstream did not accept next event")
				}
				got := make([]byte, len(event))
				if _, err := io.ReadFull(response.Body, got); err != nil || string(got) != event {
					t.Fatalf("event before upstream EOF: got %q, %v", got, err)
				}
			}
			_ = conn.Close()
			_ = response.Body.Close()
			select {
			case <-stopped:
			case <-time.After(2 * time.Second):
				t.Fatal("downstream close did not cancel upstream")
			}
		})
	}
}
