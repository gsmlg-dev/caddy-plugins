// Package rules compiles an immutable, first-match routing policy. It performs
// no DNS, network, filesystem, process discovery or outbound selection I/O.
package rules

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

type Rule struct {
	Type     string `json:"type"`
	Value    string `json:"value,omitempty"`
	Outbound string `json:"outbound,omitempty"`
}

type Metadata struct {
	Domain  string     `json:"domain,omitempty"`
	SrcIP   netip.Addr `json:"src_ip,omitempty"`
	DstIP   netip.Addr `json:"dst_ip,omitempty"`
	SrcPort uint16     `json:"src_port,omitempty"`
	DstPort uint16     `json:"dst_port,omitempty"`
	Network string     `json:"network,omitempty"`
	Inbound string     `json:"inbound,omitempty"`
}

type Decision struct {
	Outbound  string `json:"outbound"`
	RuleIndex int    `json:"rule_index"`
	RuleType  string `json:"rule_type"`
	RuleValue string `json:"rule_value,omitempty"`
}

type compiledRule struct {
	typeName string
	value    string
	outbound string
	match    func(Metadata) bool
}

// Engine is safe for concurrent reads. Compile copies every configuration value
// and closes over compiled predicates, never the caller's mutable maps/slices.
type Engine struct {
	rules           []compiledRule
	defaultOutbound string
}

const maxRules = 10000
const maxSetDepth = 32

// Compile accepts matcher-only rules inside rule sets. A RULE-SET rule's own
// outbound is the action for any member match. Set members never override it.
// Missing sets, recursive sets and unknown matchers are configuration errors.
func Compile(config []Rule, sets map[string][]Rule, defaultOutbound string) (*Engine, error) {
	if len(config) > maxRules || len(sets) > maxRules {
		return nil, fmt.Errorf("routing configuration exceeds limit")
	}
	fallback, err := normalizeOutbound(defaultOutbound)
	if err != nil {
		return nil, fmt.Errorf("default outbound: %w", err)
	}
	compiler := ruleCompiler{sets: sets, compiledSets: make(map[string][]compiledRule), setDepth: make(map[string]int), visiting: make(map[string]bool)}
	engine := &Engine{defaultOutbound: fallback}
	// Validate even unreferenced sets: a later hot reload must not activate a
	// latent bad policy merely by referring to a previously ignored set.
	for name := range sets {
		if _, err := compiler.compileSet(name, 0); err != nil {
			return nil, err
		}
	}
	for i, rule := range config {
		compiled, err := compiler.compileRule(rule, false, 0)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		engine.rules = append(engine.rules, compiled)
	}
	return engine, nil
}

func (e *Engine) Match(metadata Metadata) Decision {
	metadata.Domain = normalizeDomain(metadata.Domain)
	metadata.Network = strings.ToLower(strings.TrimSpace(metadata.Network))
	metadata.SrcIP = metadata.SrcIP.Unmap()
	metadata.DstIP = metadata.DstIP.Unmap()
	for i, rule := range e.rules {
		if rule.match(metadata) {
			return Decision{Outbound: rule.outbound, RuleIndex: i, RuleType: rule.typeName, RuleValue: rule.value}
		}
	}
	return Decision{Outbound: e.defaultOutbound, RuleIndex: -1, RuleType: "DEFAULT"}
}

type ruleCompiler struct {
	sets         map[string][]Rule
	compiledSets map[string][]compiledRule
	setDepth     map[string]int
	visiting     map[string]bool
	count        int
}

func (c *ruleCompiler) compileSet(name string, depth int) ([]compiledRule, error) {
	if depth > maxSetDepth {
		return nil, fmt.Errorf("rule-set nesting exceeds %d", maxSetDepth)
	}
	if c.visiting[name] {
		return nil, fmt.Errorf("recursive rule-set %q", name)
	}
	if result, ok := c.compiledSets[name]; ok {
		if depth+c.setDepth[name] > maxSetDepth {
			return nil, fmt.Errorf("rule-set nesting exceeds %d", maxSetDepth)
		}
		return result, nil
	}
	config, ok := c.sets[name]
	if !ok || name == "" {
		return nil, fmt.Errorf("unknown rule-set %q", name)
	}
	c.visiting[name] = true
	result := make([]compiledRule, 0, len(config))
	height := 1
	for i, rule := range config {
		compiled, err := c.compileRule(rule, true, depth)
		if err != nil {
			return nil, fmt.Errorf("rule-set %q member %d: %w", name, i, err)
		}
		result = append(result, compiled)
		if compiled.typeName == "RULE-SET" && c.setDepth[compiled.value]+1 > height {
			height = c.setDepth[compiled.value] + 1
		}
	}
	if depth+height > maxSetDepth {
		return nil, fmt.Errorf("rule-set nesting exceeds %d", maxSetDepth)
	}
	c.visiting[name] = false
	c.compiledSets[name] = result
	c.setDepth[name] = height
	return result, nil
}

func (c *ruleCompiler) compileRule(rule Rule, inSet bool, depth int) (compiledRule, error) {
	c.count++
	if c.count > maxRules {
		return compiledRule{}, fmt.Errorf("routing configuration exceeds %d matchers", maxRules)
	}
	kind := strings.ToUpper(strings.TrimSpace(rule.Type))
	value := strings.TrimSpace(rule.Value)
	result := compiledRule{typeName: kind, value: value}
	if inSet {
		if rule.Outbound != "" {
			return result, fmt.Errorf("rule-set members must not contain outbound actions")
		}
	} else {
		outbound, err := normalizeOutbound(rule.Outbound)
		if err != nil {
			return result, err
		}
		result.outbound = outbound
	}
	switch kind {
	case "DOMAIN", "DOMAIN-SUFFIX":
		domain := normalizeDomain(value)
		if domain == "" {
			return result, fmt.Errorf("invalid domain %q (use ASCII/punycode)", value)
		}
		result.value = domain
		result.match = func(m Metadata) bool {
			return m.Domain == domain || (kind == "DOMAIN-SUFFIX" && strings.HasSuffix(m.Domain, "."+domain))
		}
	case "DOMAIN-KEYWORD":
		keyword := strings.ToLower(value)
		if keyword == "" || strings.IndexFunc(keyword, func(r rune) bool { return r > 127 || unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return result, fmt.Errorf("invalid domain keyword")
		}
		result.value = keyword
		result.match = func(m Metadata) bool { return m.Domain != "" && strings.Contains(m.Domain, keyword) }
	case "IP-CIDR", "SRC-IP-CIDR":
		prefix, err := netip.ParsePrefix(value)
		if err != nil || prefix.Addr().Zone() != "" {
			return result, fmt.Errorf("invalid IP prefix %q", value)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return result, fmt.Errorf("ambiguous IPv4-mapped prefix %q", value)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		result.value = prefix.String()
		result.match = func(m Metadata) bool {
			if kind == "SRC-IP-CIDR" {
				return m.SrcIP.IsValid() && prefix.Contains(m.SrcIP)
			}
			return m.DstIP.IsValid() && prefix.Contains(m.DstIP)
		}
	case "NETWORK":
		network := strings.ToLower(value)
		switch network {
		case "tcp", "udp", "icmp", "icmpv6":
		default:
			return result, fmt.Errorf("unsupported inner network %q", value)
		}
		result.value = network
		result.match = func(m Metadata) bool { return m.Network == network }
	case "INBOUND":
		if value == "" || len(value) > 128 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return result, fmt.Errorf("invalid inbound name")
		}
		result.match = func(m Metadata) bool { return m.Inbound == value }
	case "DST-PORT":
		ranges, err := parsePorts(value)
		if err != nil {
			return result, err
		}
		result.match = func(m Metadata) bool {
			if m.Network != "tcp" && m.Network != "udp" {
				return false
			}
			for _, ports := range ranges {
				if m.DstPort >= ports[0] && m.DstPort <= ports[1] {
					return true
				}
			}
			return false
		}
	case "RULE-SET":
		members, err := c.compileSet(value, depth+1)
		if err != nil {
			return result, err
		}
		result.match = func(m Metadata) bool {
			for _, member := range members {
				if member.match(m) {
					return true
				}
			}
			return false
		}
	case "MATCH":
		if value != "" {
			return result, fmt.Errorf("MATCH must not contain a value")
		}
		result.match = func(Metadata) bool { return true }
	default:
		return result, fmt.Errorf("unknown rule type %q", rule.Type)
	}
	return result, nil
}

func normalizeOutbound(value string) (string, error) {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 256 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("invalid outbound %q", value)
	}
	if strings.EqualFold(value, "direct") {
		return "direct", nil
	}
	if strings.EqualFold(value, "reject") {
		return "reject", nil
	}
	return value, nil
}

func normalizeDomain(value string) string {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if domain == "" || len(domain) > 253 {
		return ""
	}
	if _, err := netip.ParseAddr(domain); err == nil {
		return ""
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, r := range label {
			if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-') {
				return ""
			}
		}
	}
	return domain
}

func parsePorts(value string) ([][2]uint16, error) {
	if len(value) == 0 || len(value) > 1024 {
		return nil, fmt.Errorf("invalid destination port list")
	}
	var result [][2]uint16
	for _, segment := range strings.Split(value, ",") {
		parts := strings.Split(strings.TrimSpace(segment), "-")
		if len(parts) > 2 || len(parts) == 0 {
			return nil, fmt.Errorf("invalid port range %q", segment)
		}
		first, err := strconv.ParseUint(parts[0], 10, 16)
		if err != nil || first == 0 {
			return nil, fmt.Errorf("invalid port %q", parts[0])
		}
		last := first
		if len(parts) == 2 {
			last, err = strconv.ParseUint(parts[1], 10, 16)
			if err != nil || last < first {
				return nil, fmt.Errorf("invalid port range %q", segment)
			}
		}
		result = append(result, [2]uint16{uint16(first), uint16(last)})
	}
	return result, nil
}
