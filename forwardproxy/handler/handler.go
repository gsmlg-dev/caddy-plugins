// Package handler implements the forwarding shared by the forward_proxy and
// proxy_server directives. Importing it registers neither directive.
package handler

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"golang.org/x/net/idna"
)

// Account configures a proxy Basic authentication identity. Caddy placeholders
// are expanded when the server is provisioned.
type Account struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// SecretHubAuth delegates proxy credential verification to the registered
// SecretHub HTTP authentication module. The authentication mode is always proxy.
type SecretHubAuth struct {
	Socket  string         `json:"socket"`
	Realm   string         `json:"realm,omitempty"`
	Timeout caddy.Duration `json:"timeout,omitempty"`
}

// Handler accepts forward proxy requests on one TLS server name. The request
// authority contains the destination, including for HTTP/3 CONNECT.
type Handler struct {
	Domain        string         `json:"domain"`
	Accounts      []Account      `json:"accounts,omitempty"`
	Username      string         `json:"username,omitempty"`
	Password      string         `json:"password,omitempty"`
	Ports         []int          `json:"ports,omitempty"`
	Protocols     []string       `json:"protocols,omitempty"`
	SecretHubAuth *SecretHubAuth `json:"secrethub_auth,omitempty"`

	// Both default to true. Only an explicit false opts into disclosure.
	HideVia *bool `json:"hide_via,omitempty"`
	HideIP  *bool `json:"hide_ip,omitempty"`

	sni           string
	versions      map[int]bool
	credentials   [][sha256.Size]byte
	egress        *egressDialer
	transport     *http.Transport
	authenticator caddyhttp.MiddlewareHandler
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.forward_proxy", New: func() caddy.Module { return new(Handler) }}
}

func (s *Handler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if !d.AllArgs(&s.Domain) {
		return d.Err("forward proxy requires its TLS domain name")
	}
	for nesting := d.Nesting(); d.NextBlock(nesting); {
		switch d.Val() {
		case "basic_auth":
			var a Account
			if !d.AllArgs(&a.Username, &a.Password) || a.Username == "" || a.Password == "" {
				return d.Err("basic_auth requires a username and password")
			}
			s.Accounts = append(s.Accounts, a)
		case "secrethub_auth":
			if s.SecretHubAuth != nil {
				return d.Err("secrethub_auth can only be specified once")
			}
			if d.NextArg() {
				return d.ArgErr()
			}
			auth := new(SecretHubAuth)
			seen := make(map[string]bool)
			for nesting := d.Nesting(); d.NextBlock(nesting); {
				key := d.Val()
				if seen[key] {
					return d.Err("duplicate secrethub_auth option")
				}
				seen[key] = true
				var value string
				if !d.AllArgs(&value) || d.NextBlock(d.Nesting()) {
					return d.ArgErr()
				}
				switch key {
				case "socket":
					auth.Socket = value
				case "realm":
					auth.Realm = value
				case "timeout":
					duration, err := time.ParseDuration(value)
					if err != nil || duration < time.Millisecond || duration > 30*time.Second {
						return d.Err("secrethub_auth timeout must be between 1ms and 30s")
					}
					auth.Timeout = caddy.Duration(duration)
				default:
					return d.Errf("unknown secrethub_auth option %q", key)
				}
			}
			if auth.Socket == "" {
				return d.Err("secrethub_auth requires a socket")
			}
			s.SecretHubAuth = auth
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
		case "protocols":
			if s.Protocols != nil {
				return d.Err("protocols can only be specified once")
			}
			s.Protocols = d.RemainingArgs()
			if _, err := proxyHTTPVersions(s.Protocols); err != nil {
				return d.Err(err.Error())
			}
		case "hide_via", "hide_ip":
			name := d.Val()
			setting := &s.HideVia
			if name == "hide_ip" {
				setting = &s.HideIP
			}
			if *setting != nil {
				return d.Errf("%s can only be specified once", name)
			}
			switch args := d.RemainingArgs(); {
			case len(args) == 0, len(args) == 1 && args[0] == "true":
				*setting = new(true)
			case len(args) == 1 && args[0] == "false":
				*setting = new(false)
			default:
				return d.Errf("%s expects true or false", name)
			}
		default:
			return d.Errf("unknown forward proxy option %q", d.Val())
		}
	}
	if s.SecretHubAuth != nil && len(s.Accounts) > 0 {
		return d.Err("secrethub_auth cannot be combined with basic_auth")
	}
	if s.SecretHubAuth == nil && len(s.Accounts) == 0 {
		return d.Err("forward proxy requires basic_auth or secrethub_auth")
	}
	return nil
}

func proxyHTTPVersions(protocols []string) (map[int]bool, error) {
	if len(protocols) == 0 {
		return nil, errors.New("protocols requires at least one of h1, h2, h3")
	}
	major := map[string]int{"h1": 1, "h2": 2, "h3": 3}
	versions := make(map[int]bool, len(protocols))
	for _, protocol := range protocols {
		version, ok := major[protocol]
		if !ok {
			return nil, fmt.Errorf("unknown proxy protocol %q (expected h1, h2, or h3)", protocol)
		}
		if versions[version] {
			return nil, fmt.Errorf("duplicate proxy protocol %q", protocol)
		}
		versions[version] = true
	}
	return versions, nil
}

// ResolveCredentials expands Caddy placeholders for proxy Basic authentication.
func ResolveCredentials(username, password string) (string, string, error) {
	repl := caddy.NewReplacer()
	user, userErr := repl.ReplaceOrErr(username, true, true)
	pass, passErr := repl.ReplaceOrErr(password, true, true)
	if userErr != nil || passErr != nil || user == "" || pass == "" || strings.Contains(user, ":") {
		return "", "", errors.New("basic_auth requires a nonempty username without a colon and a nonempty password")
	}
	return user, pass, nil
}

func (s *Handler) Provision(ctx caddy.Context) error {
	domain, err := idna.Lookup.ToASCII(strings.TrimSuffix(s.Domain, "."))
	if err != nil || domain == "" || net.ParseIP(domain) != nil || strings.Contains(domain, "..") || strings.HasPrefix(domain, ".") {
		return errors.New("forward proxy requires a single DNS name for TLS SNI")
	}
	s.sni = domain
	protocols := s.Protocols
	if protocols == nil {
		protocols = []string{"h3", "h2"}
	}
	s.versions, err = proxyHTTPVersions(protocols)
	if err != nil {
		return err
	}
	accounts := s.Accounts
	if s.Username != "" || s.Password != "" {
		accounts = append([]Account{{Username: s.Username, Password: s.Password}}, accounts...)
	}
	if s.SecretHubAuth != nil {
		if len(accounts) != 0 {
			return errors.New("secrethub_auth cannot be combined with static accounts")
		}
		// The module ID and mode are fixed. Configuration cannot choose an
		// arbitrary middleware or turn proxy verification into origin auth.
		config, err := json.Marshal(struct {
			Mode string `json:"mode"`
			*SecretHubAuth
		}{Mode: "proxy", SecretHubAuth: s.SecretHubAuth})
		if err != nil {
			return err
		}
		module, err := ctx.LoadModuleByID("http.handlers.secrethub_http_auth", config)
		if err != nil {
			return fmt.Errorf("loading SecretHub proxy authentication: %w", err)
		}
		var ok bool
		s.authenticator, ok = module.(caddyhttp.MiddlewareHandler)
		if !ok {
			return errors.New("SecretHub authentication module must implement an HTTP middleware")
		}
	} else if len(accounts) == 0 {
		return errors.New("forward proxy requires static accounts or secrethub_auth")
	}
	names := make(map[string]bool, len(accounts))
	s.credentials = make([][sha256.Size]byte, 0, len(accounts))
	for _, a := range accounts {
		user, pass, err := ResolveCredentials(a.Username, a.Password)
		if err != nil {
			return err
		}
		if names[user] {
			return errors.New("duplicate proxy username")
		}
		names[user] = true
		encoded := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		s.credentials = append(s.credentials, sha256.Sum256([]byte(encoded)))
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
	s.egress = newEgressDialer(ports)
	// Both HTTP requests and CONNECT use the same destination policy. No
	// environment proxy can interpose a second, unchecked destination dial.
	s.transport = &http.Transport{
		DialContext:           s.egress.dialContext,
		DisableCompression:    true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       60 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return nil
}

func (s *Handler) Cleanup() error {
	if s.transport != nil {
		s.transport.CloseIdleConnections()
	}
	return nil
}

func (s *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if r.TLS == nil || !strings.EqualFold(r.TLS.ServerName, s.sni) {
		return next.ServeHTTP(w, r)
	}
	if !s.versions[r.ProtoMajor] {
		return caddyhttp.Error(http.StatusHTTPVersionNotSupported, errors.New("HTTP version is disabled for this proxy"))
	}
	if s.SecretHubAuth != nil {
		if s.authenticator == nil {
			return caddyhttp.Error(http.StatusServiceUnavailable, errors.New("SecretHub proxy authentication unavailable"))
		}
		return s.authenticator.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, authorized *http.Request) error {
			return s.serveAuthenticated(w, authorized, next)
		}))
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

	return s.serveAuthenticated(w, r, next)
}

func (s *Handler) serveAuthenticated(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if r.Method == http.MethodConnect {
		return s.connect(w, r)
	}
	return s.forwardHTTP(w, r, next)
}

var (
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddyfile.Unmarshaler       = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
