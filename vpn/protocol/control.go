// Package protocol contains the language-independent gsmlg-vpn/1 wire codecs.
// It performs no network I/O other than reads and writes explicitly supplied by
// callers, and does not depend on Caddy or a QUIC implementation.
package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	ALPN                  = "gsmlg-vpn/1"
	Version               = 1
	MaxControlSize        = 65536
	MaxPacketSize         = 65535
	MaxConfigSize         = 8192
	ConfigHeader          = "X-VPN-Config"
	DHCPOptionsCapability = "dhcp-options-v1"
	DHCPOptionsHeader     = "X-VPN-DHCP-Options"
	// NativeAuthenticationFailed closes a rejected QUIC connection before
	// any application reply. This denial is terminal for transport fallback.
	NativeAuthenticationFailed = 4
)

var (
	ErrFrameTooLarge = errors.New("VPN frame exceeds size limit")
	ErrMalformed     = errors.New("malformed VPN message")
)

// Open starts one association. UDP context IDs are assigned by the server, so
// ContextID MUST be zero in requests. An IP association uses context zero.
// A successful TCP reply is followed by the raw TCP byte stream.
type Open struct {
	Version      int      `json:"version"`
	Token        string   `json:"token,omitempty"`
	Mode         string   `json:"mode"`
	Target       string   `json:"target,omitempty"`
	ContextID    uint64   `json:"context_id,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

// Reply is also the JSON content of the optional HTTP X-VPN-Config header.
// HTTP CONNECT-IP address and route capsules remain the authoritative network
// configuration; this header carries the native profile's metadata.
type Reply struct {
	Version      int      `json:"version"`
	Status       string   `json:"status"`
	Code         string   `json:"code,omitempty"`
	Message      string   `json:"message,omitempty"`
	SessionID    string   `json:"session_id,omitempty"`
	ContextID    uint64   `json:"context_id,omitempty"`
	MTU          int      `json:"mtu,omitempty"`
	Addresses    []string `json:"addresses,omitempty"`
	Routes       []string `json:"routes,omitempty"`
	DNS          []string `json:"dns,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

func (o Open) Validate() error {
	if o.Version != Version {
		return fmt.Errorf("unsupported VPN version %d", o.Version)
	}
	if o.ContextID != 0 {
		return fmt.Errorf("%w: context IDs are server-assigned", ErrMalformed)
	}
	if len(o.Token) > 8192 || len(o.Capabilities) > 32 {
		return ErrFrameTooLarge
	}
	if o.MTU != 0 && (o.MTU < 576 || o.MTU > MaxPacketSize) {
		return fmt.Errorf("%w: invalid MTU", ErrMalformed)
	}
	switch o.Mode {
	case "ip":
		if o.Target != "" {
			return fmt.Errorf("%w: IP mode has no per-flow target", ErrMalformed)
		}
	case "tcp", "udp":
		if _, _, err := ParseTarget(o.Target); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: unsupported mode %q", ErrMalformed, o.Mode)
	}
	return nil
}

func (r Reply) Validate() error {
	if r.Version != Version {
		return fmt.Errorf("unsupported VPN version %d", r.Version)
	}
	if r.Status != "ok" && r.Status != "error" {
		return fmt.Errorf("%w: invalid reply status", ErrMalformed)
	}
	if r.ContextID > MaxVarint || (r.MTU != 0 && (r.MTU < 576 || r.MTU > MaxPacketSize)) {
		return fmt.Errorf("%w: invalid reply context or MTU", ErrMalformed)
	}
	if r.Status == "error" {
		if r.Code == "" || len(r.Code) > 64 {
			return fmt.Errorf("%w: error reply needs a bounded code", ErrMalformed)
		}
		return nil
	}
	if len(r.Addresses) > 256 || len(r.Routes) > 256 || len(r.DNS) > 16 || len(r.Capabilities) > 32 {
		return ErrFrameTooLarge
	}
	for _, value := range append(append([]string(nil), r.Addresses...), r.Routes...) {
		if _, err := netip.ParsePrefix(value); err != nil {
			return fmt.Errorf("%w: invalid prefix %q", ErrMalformed, value)
		}
	}
	for _, value := range r.DNS {
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("%w: invalid DNS address %q", ErrMalformed, value)
		}
	}
	return nil
}

type RemoteError struct {
	Code    string
	Message string
}

func (e *RemoteError) Error() string {
	return "VPN " + e.Code + ": " + e.Message
}

// ValidateReply verifies both the schema and request/reply association.
func ValidateReply(o Open, r Reply) error {
	return validateReply(o, r, false)
}

// ValidateHTTPReply applies request-scoped MASQUE context zero semantics.
// Native UDP associations have connection-scoped, server-assigned nonzero IDs.
func ValidateHTTPReply(o Open, r Reply) error {
	return validateReply(o, r, true)
}

func validateReply(o Open, r Reply, httpProfile bool) error {
	if err := o.Validate(); err != nil {
		return err
	}
	if err := r.Validate(); err != nil {
		return err
	}
	if r.Status == "error" {
		return &RemoteError{Code: r.Code, Message: r.Message}
	}
	if (httpProfile && r.ContextID != 0) || (!httpProfile && ((o.Mode == "udp" && r.ContextID == 0) || (o.Mode != "udp" && r.ContextID != 0))) {
		return fmt.Errorf("%w: reply context does not match mode", ErrMalformed)
	}
	if o.Mode == "ip" {
		if r.MTU == 0 || (o.MTU != 0 && r.MTU > o.MTU) {
			return fmt.Errorf("%w: IP reply did not negotiate an MTU", ErrMalformed)
		}
		for _, value := range r.Addresses {
			prefix, _ := netip.ParsePrefix(value)
			if prefix.Addr().Is6() && r.MTU < 1280 {
				return fmt.Errorf("%w: IPv6 requires an IP tunnel MTU of at least 1280", ErrMalformed)
			}
		}
	}
	return nil
}

// CanonicalDNSName returns an exact, lower-case ASCII name for VPN SNI and
// DNS SAN comparisons. Invalid names, IP literals and wildcards return "".
func CanonicalDNSName(raw string) string {
	name := strings.TrimSuffix(raw, ".")
	if _, err := netip.ParseAddr(name); err == nil || len(name) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, ch := range label {
			if ch != '-' && !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') {
				return ""
			}
		}
	}
	return strings.ToLower(name)
}

// ParseTarget never resolves names; callers must apply destination policy after
// resolution and before opening a socket. IPv6 literals require brackets.
func ParseTarget(target string) (string, uint16, error) {
	if len(target) > 1024 || strings.ContainsAny(target, "\r\n\t /?#@") {
		return "", 0, fmt.Errorf("%w: invalid target", ErrMalformed)
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || strings.Contains(host, "%") {
		return "", 0, fmt.Errorf("%w: target must be host:port", ErrMalformed)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("%w: invalid target port", ErrMalformed)
	}
	return host, uint16(n), nil
}

// WriteControl writes one bounded, big-endian length-prefixed JSON object.
func WriteControl(w io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > MaxControlSize {
		return ErrFrameTooLarge
	}
	if err := validateJSON(data); err != nil {
		return err
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	if err := writeAll(w, size[:]); err != nil {
		return err
	}
	return writeAll(w, data)
}

// ReadControl consumes exactly one frame. In particular it does not buffer bytes
// from the TCP payload following an Open or Reply on the same QUIC stream.
func ReadControl(r io.Reader, value any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > MaxControlSize {
		return ErrFrameTooLarge
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	if err := validateJSON(data); err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func EncodeConfig(reply Reply) (string, error) {
	if err := reply.Validate(); err != nil {
		return "", err
	}
	data, err := json.Marshal(reply)
	if err != nil {
		return "", err
	}
	if len(data) > MaxConfigSize {
		return "", ErrFrameTooLarge
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func DecodeConfig(value string) (Reply, error) {
	var reply Reply
	if len(value) > base64.RawURLEncoding.EncodedLen(MaxConfigSize) {
		return reply, ErrFrameTooLarge
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil {
		return reply, err
	}
	if err := validateJSON(data); err != nil {
		return reply, err
	}
	if err := json.Unmarshal(data, &reply); err != nil {
		return reply, err
	}
	return reply, reply.Validate()
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// Reject duplicate object keys rather than giving Go and Rust different
// interpretations of security-sensitive fields. Unknown keys are permitted.
func validateJSON(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("%w: JSON is not UTF-8", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	token, err := dec.Token()
	if err != nil || token != json.Delim('{') {
		return fmt.Errorf("%w: control must be a JSON object", ErrMalformed)
	}
	if err := scanJSONObject(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing JSON data", ErrMalformed)
	}
	return nil
}

func scanJSONObject(dec *json.Decoder, depth int) error {
	if depth > 32 {
		return fmt.Errorf("%w: JSON nesting limit", ErrMalformed)
	}
	seen := make(map[string]struct{})
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return ErrMalformed
		}
		if depth == 0 {
			for _, character := range key {
				if (character < 'a' || character > 'z') && character != '_' {
					return fmt.Errorf("%w: control field names must be lowercase snake_case", ErrMalformed)
				}
			}
		}
		if _, exists := seen[key]; exists {
			return fmt.Errorf("%w: duplicate JSON key %q", ErrMalformed, key)
		}
		seen[key] = struct{}{}
		if err := scanJSONValue(dec, depth+1); err != nil {
			return err
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') {
		return ErrMalformed
	}
	return nil
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > 32 {
		return ErrMalformed
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		return scanJSONObject(dec, depth)
	case json.Delim('['):
		for dec.More() {
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return ErrMalformed
		}
	}
	return nil
}
