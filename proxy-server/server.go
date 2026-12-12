package proxyserver

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/forwardproxy"
	"golang.org/x/net/idna"
)

func init() {
	caddy.RegisterModule(Server{})
	httpcaddyfile.RegisterHandlerDirective("proxy_server", func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		s := new(Server)
		return s, s.UnmarshalCaddyfile(h.Dispenser)
	})
	httpcaddyfile.RegisterDirectiveOrder("proxy_server", httpcaddyfile.Before, "respond")
}

// Account configures a proxy Basic authentication identity. Caddy placeholders
// are expanded when the server is provisioned.
type Account struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// Server accepts forward proxy requests on one TLS server name. The request
// authority contains the destination, including for HTTP/3 CONNECT.
type Server struct {
	Domain   string    `json:"domain"`
	Accounts []Account `json:"accounts,omitempty"`
	Username string    `json:"username,omitempty"`
	Password string    `json:"password,omitempty"`
	Ports    []int     `json:"ports,omitempty"`

	sni         string
	credentials [][sha256.Size]byte
	forward     *forwardproxy.Handler
}

func (Server) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.proxy_server", New: func() caddy.Module { return new(Server) }}
}

func (s *Server) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if !d.AllArgs(&s.Domain) {
		return d.Err("proxy_server requires its TLS domain name")
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "basic_auth":
			var a Account
			if !d.AllArgs(&a.Username, &a.Password) || a.Username == "" || a.Password == "" {
				return d.Err("basic_auth requires a username and password")
			}
			s.Accounts = append(s.Accounts, a)
		case "ports":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			for _, arg := range args {
				port, err := strconv.Atoi(arg)
				if err != nil || port < 1 || port > 65535 {
					return d.Err("ports must be between 1 and 65535")
				}
				s.Ports = append(s.Ports, port)
			}
		default:
			return d.Errf("unknown proxy_server option %q", d.Val())
		}
	}
	if len(s.Accounts) == 0 {
		return d.Err("proxy_server requires basic_auth")
	}
	return nil
}

func (s *Server) Provision(ctx caddy.Context) error {
	domain, err := idna.Lookup.ToASCII(strings.TrimSuffix(s.Domain, "."))
	if err != nil || domain == "" || net.ParseIP(domain) != nil || strings.Contains(domain, "..") || strings.HasPrefix(domain, ".") {
		return errors.New("proxy_server requires a single DNS name for TLS SNI")
	}
	s.sni = domain
	accounts := s.Accounts
	if s.Username != "" || s.Password != "" {
		accounts = append([]Account{{Username: s.Username, Password: s.Password}}, accounts...)
	}
	if len(accounts) == 0 {
		return errors.New("proxy_server requires at least one account")
	}
	names := make(map[string]bool, len(accounts))
	s.credentials = make([][sha256.Size]byte, 0, len(accounts))
	for _, a := range accounts {
		user, pass, err := resolveCredentials(a.Username, a.Password)
		if err != nil {
			return err
		}
		if names[user] {
			return errors.New("duplicate proxy_server username")
		}
		names[user] = true
		s.credentials = append(s.credentials, sha256.Sum256(forwardproxy.EncodeAuthCredentials(user, pass)))
	}

	ports := s.Ports
	if len(ports) == 0 {
		ports = []int{80, 443}
	}
	for _, port := range ports {
		if port < 1 || port > 65535 {
			return errors.New("ports must be between 1 and 65535")
		}
	}
	s.forward = &forwardproxy.Handler{
		Hosts:        caddyhttp.MatchHost{domain},
		AllowedPorts: ports,
		// forwardproxy already checks each resolved address and excludes
		// loopback, RFC 1918 networks, and IPv6 link-local addresses.
		ACL: []forwardproxy.ACLRule{{Subjects: []string{
			"0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
			"::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16", "fc00::/7", "ff00::/8",
		}}},
	}
	return s.forward.Provision(ctx)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if r.TLS == nil || !strings.EqualFold(r.TLS.ServerName, s.sni) {
		return next.ServeHTTP(w, r)
	}
	scheme, token, _ := strings.Cut(r.Header.Get("Proxy-Authorization"), " ")
	digest := sha256.Sum256([]byte(token))
	matched := 0
	for _, credential := range s.credentials {
		matched |= subtle.ConstantTimeCompare(digest[:], credential[:])
	}
	if !strings.EqualFold(scheme, "Basic") || matched != 1 {
		w.Header().Set("Proxy-Authenticate", `Basic realm="Caddy forward proxy"`)
		return caddyhttp.Error(http.StatusProxyAuthRequired, errors.New("proxy authentication required"))
	}

	// forwardproxy normalizes requests in place. Preserve the original
	// protocol and headers for Caddy's request logging.
	out := r.Clone(r.Context())
	out.Header.Del("Proxy-Authorization")
	if r.Method != http.MethodConnect {
		if out.URL.Host == "" {
			out.URL.Host = r.Host
		}
		if out.URL.Scheme == "" {
			out.URL.Scheme = "http"
		}
		// Its transport uses ProxyFromEnvironment. Dialing an environmental
		// proxy would apply egress ACLs to that intermediary instead of the origin.
		via, err := http.ProxyFromEnvironment(out)
		if err != nil || via != nil {
			return caddyhttp.Error(http.StatusBadGateway, errors.New("forward HTTP requires direct egress to enforce destination rules"))
		}
	}
	return s.forward.ServeHTTP(w, out, next)
}

var (
	_ caddy.Provisioner           = (*Server)(nil)
	_ caddyfile.Unmarshaler       = (*Server)(nil)
	_ caddyhttp.MiddlewareHandler = (*Server)(nil)
)
