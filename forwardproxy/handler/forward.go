package handler

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gsmlg-dev/caddy-plugins/internal/proxywire"
)

// HTTP/1 proxies receive an absolute URI. HTTP/2 and HTTP/3 expose the
// destination in :authority (Request.Host), separate from the TLS SNI.
func destination(r *http.Request) (*url.URL, error) {
	authority := r.URL.Host
	if authority == "" {
		authority = r.Host
	}
	target, err := url.Parse("http://" + authority)
	if err != nil || target.Hostname() == "" || target.Host != authority ||
		strings.HasSuffix(authority, ":") || r.URL.User != nil || r.URL.Opaque != "" || r.URL.Fragment != "" {
		return nil, caddyhttp.Error(http.StatusBadRequest, errors.New("invalid proxy destination"))
	}
	return target, nil
}

func (s *Handler) connect(w http.ResponseWriter, r *http.Request) error {
	target, err := destination(r)
	if err != nil {
		return err
	}
	if target.Port() == "" || r.URL.Scheme != "" || r.URL.Path != "" || r.URL.RawQuery != "" {
		return caddyhttp.Error(http.StatusBadRequest, errors.New("CONNECT requires a host and port"))
	}
	conn, err := s.egress.dialContext(r.Context(), "tcp", target.Host)
	if err != nil {
		return destinationError(err)
	}
	return serveConnect(w, r, conn)
}

func (s *Handler) forwardHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	target, err := destination(r)
	if err != nil {
		return err
	}
	if strings.EqualFold(strings.TrimSuffix(target.Hostname(), "."), s.sni) {
		// Caddy's request placeholders read the original header map, even if
		// the next handler is given a cloned request.
		r.Header.Del("Proxy-Authorization")
		r.Header.Del(proxywire.TargetScheme)
		r.Header.Del(proxywire.TunnelFraming)
		return next.ServeHTTP(w, r)
	}
	// Go and quic-go parse :path into URL and discard :scheme. TLS only
	// describes the connection to this proxy. Never infer a plaintext
	// destination from a missing scheme.
	schemes := r.Header.Values(proxywire.TargetScheme)
	if len(schemes) > 0 && (len(schemes) != 1 || schemes[0] != "http") {
		return caddyhttp.Error(http.StatusBadRequest, errors.New("invalid proxy target scheme"))
	}
	scheme := r.URL.Scheme
	if scheme == "" && r.ProtoMajor >= 2 && len(schemes) == 1 {
		scheme = schemes[0]
	}
	if scheme != "http" {
		return caddyhttp.Error(http.StatusBadRequest, errors.New("explicit HTTP target required, use CONNECT for HTTPS"))
	}

	// Reuse the standard HTTP streaming and hop-by-hop header handling.
	// Only the destination changes per request. The transport and its
	// connection pool live for the lifetime of this Caddy handler.
	hideVia := s.HideVia == nil || *s.HideVia
	var forwardErr error
	proxy := httputil.ReverseProxy{
		Transport: s.transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.Header.Del(proxywire.TargetScheme)
			p.Out.Header.Del(proxywire.TunnelFraming)
			p.Out.URL.Scheme = target.Scheme
			p.Out.URL.Host = target.Host
			p.Out.Host = target.Host
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			p.Out.RequestURI = ""
			s.setClientIP(p)
			if hideVia {
				p.Out.Header.Del("Via")
				p.Out.Trailer.Del("Via")
			} else {
				p.Out.Header.Add("Via", fmt.Sprintf("%d.%d caddy", p.In.ProtoMajor, p.In.ProtoMinor))
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			w.Header().Del("Server")
			if hideVia {
				resp.Header.Del("Via")
			} else {
				resp.Header.Add("Via", fmt.Sprintf("%d.%d caddy", resp.ProtoMajor, resp.ProtoMinor))
			}
			return nil
		},
		ErrorHandler: func(_ http.ResponseWriter, _ *http.Request, err error) {
			forwardErr = destinationError(err)
		},
	}
	proxy.ServeHTTP(w, r)
	return forwardErr
}

func (s *Handler) setClientIP(p *httputil.ProxyRequest) {
	// Never trust client-provided addresses, including in request trailers.
	for _, key := range []string{
		"Forwarded", "X-Forwarded-For", "X-Original-Forwarded-For", "X-Real-IP",
		"Client-IP", "X-Client-IP", "CF-Connecting-IP", "CF-Connecting-IPv6", "True-Client-IP",
	} {
		p.Out.Header.Del(key)
		p.Out.Trailer.Del(key)
	}
	if s.HideIP == nil || *s.HideIP {
		return
	}
	peer, err := netip.ParseAddrPort(p.In.RemoteAddr)
	if err != nil {
		return
	}
	ip := peer.Addr().Unmap().WithZone("")
	node := ip.String()
	p.Out.Header.Set("X-Forwarded-For", node)
	if ip.Is6() {
		node = "[" + node + "]"
	}
	p.Out.Header.Set("Forwarded", `for="`+node+`"`)
}

func destinationError(err error) error {
	if errors.Is(err, errDestinationDenied) {
		return caddyhttp.Error(http.StatusForbidden, errDestinationDenied)
	}
	return caddyhttp.Error(http.StatusBadGateway, err)
}
