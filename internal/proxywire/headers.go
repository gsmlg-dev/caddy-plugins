// Package proxywire defines the relay-to-forward-proxy protocol shared by both plugins.
package proxywire

// TargetScheme carries the HTTP destination scheme when the server's H2/H3
// request parser discards :scheme. It must never reach the origin.
const TargetScheme = "Proxy-Target-Scheme"
