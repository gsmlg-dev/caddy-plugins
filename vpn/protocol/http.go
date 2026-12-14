package protocol

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	IPPath             = "/.well-known/masque/ip/*/*/"
	TCPMethod          = "POST"
	TCPContentType     = "application/octet-stream"
	TCPFramingHeader   = "X-VPN-TCP-Framing"
	TCPFramingLength16 = "length16"
)

func UDPPath(target string) (string, error) { return BuildTargetPath("udp", target) }
func TCPPath(target string) (string, error) { return BuildTargetPath("tcp", target) }

func BuildTargetPath(mode, target string) (string, error) {
	host, port, err := ParseTarget(target)
	if err != nil {
		return "", err
	}
	prefix := "/.well-known/masque/udp/"
	if mode == "tcp" {
		prefix = "/.well-known/gsmlg/tcp/"
	} else if mode != "udp" {
		return "", fmt.Errorf("%w: invalid path mode", ErrMalformed)
	}
	// QueryEscape percent-encodes IPv6 colons, unlike PathEscape. Targets
	// cannot contain spaces or '+', so this matches URI-template expansion.
	host = strings.ReplaceAll(url.QueryEscape(host), "+", "%20")
	return prefix + host + "/" + strconv.Itoa(int(port)) + "/", nil
}

// ParseTargetPath accepts the canonical paths and the user's shorter aliases.
// Pass URL.EscapedPath(), not URL.Path, to preserve encoded segment boundaries.
func ParseTargetPath(path string) (mode, target string, err error) {
	if path == IPPath {
		return "ip", "", nil
	}
	var remainder string
	for _, route := range []struct{ prefix, mode string }{
		{"/.well-known/masque/udp/", "udp"},
		{"/.well-known/gsmlg/tcp/", "tcp"},
		{"/.well-known/udp/", "udp"},
		{"/.well-known/tcp/", "tcp"},
	} {
		if strings.HasPrefix(path, route.prefix) {
			mode, remainder = route.mode, strings.TrimPrefix(path, route.prefix)
			break
		}
	}
	if mode == "" {
		return "", "", fmt.Errorf("%w: unknown tunnel path", ErrMalformed)
	}
	parts := strings.Split(strings.TrimSuffix(remainder, "/"), "/")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("%w: invalid target path", ErrMalformed)
	}
	host, err := url.PathUnescape(parts[0])
	if err != nil {
		return "", "", err
	}
	target = net.JoinHostPort(host, parts[1])
	if _, _, err := ParseTarget(target); err != nil {
		return "", "", err
	}
	return mode, target, nil
}
