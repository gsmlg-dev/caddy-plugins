package proxy

import (
	"net"
	"net/netip"
	"strings"
)

const (
	RuleAll     = "all"
	RuleNoProxy = "noproxy"
	RuleCustom  = "custom"
	RuleGFWList = "gfwlist"
	RuleDefault = "default"
)

// Matcher decides whether a destination host should use the upstream proxy.
// Returning true routes traffic through upstream; false sends it direct.
type Matcher interface {
	ShouldProxy(host string) (bool, error)
}

// DetailedMatcher is an optional extension of Matcher that also reports which
// rule set determined the routing decision (e.g. noproxy, custom, gfwlist, default).
type DetailedMatcher interface {
	Matcher
	MatchRoute(host string) (useUpstream bool, rule string, err error)
}

// DomainMatcher evaluates hosts and IP addresses using PAC precedence:
// 1. noProxy CIDRs/domains always return false (DIRECT)
// 2. custom CIDRs/domains return true (upstream proxy)
// 3. gfwlist CIDRs/domains return true (upstream proxy)
// 4. all other hosts return false (DIRECT)
type DomainMatcher struct {
	noProxy      map[string]struct{}
	custom       map[string]struct{}
	gfwlist      map[string]struct{}
	noProxyCIDRs []netip.Prefix
	customCIDRs  []netip.Prefix
	gfwlistCIDRs []netip.Prefix
}

// NewDomainMatcher builds a domain matcher from PAC domain lists.
func NewDomainMatcher(noProxyDomains, customDomains, gfwlistDomains []string) *DomainMatcher {
	return NewRuleMatcher(noProxyDomains, customDomains, gfwlistDomains, nil, nil, nil)
}

// NewRuleMatcher builds a matcher from both domain/TLD lists and IP/CIDR prefixes.
func NewRuleMatcher(
	noProxyDomains, customDomains, gfwlistDomains []string,
	noProxyCIDRs, customCIDRs, gfwlistCIDRs []netip.Prefix,
) *DomainMatcher {
	noProxySet := make(map[string]struct{}, len(noProxyDomains))
	for _, d := range noProxyDomains {
		if norm := normalizeMatchDomain(d); norm != "" {
			noProxySet[norm] = struct{}{}
		}
	}

	customSet := make(map[string]struct{}, len(customDomains))
	for _, d := range customDomains {
		if norm := normalizeMatchDomain(d); norm != "" {
			customSet[norm] = struct{}{}
		}
	}

	gfwlistSet := make(map[string]struct{}, len(gfwlistDomains))
	for _, d := range gfwlistDomains {
		if norm := normalizeMatchDomain(d); norm != "" {
			gfwlistSet[norm] = struct{}{}
		}
	}

	return &DomainMatcher{
		noProxy:      noProxySet,
		custom:       customSet,
		gfwlist:      gfwlistSet,
		noProxyCIDRs: append([]netip.Prefix(nil), noProxyCIDRs...),
		customCIDRs:  append([]netip.Prefix(nil), customCIDRs...),
		gfwlistCIDRs: append([]netip.Prefix(nil), gfwlistCIDRs...),
	}
}

// Match returns true if host or IP matches the proxy rules (and is not excluded by noProxy).
func (m *DomainMatcher) Match(host string) bool {
	matched, _ := m.MatchWithRule(host)
	return matched
}

// MatchWithRule returns whether host should use the upstream proxy along with the matching rule source.
func (m *DomainMatcher) MatchWithRule(host string) (bool, string) {
	if m == nil {
		return false, RuleDefault
	}
	h := extractHost(host)
	if h == "" {
		return false, RuleDefault
	}

	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		if matchPrefixSlice(m.noProxyCIDRs, addr) {
			return false, RuleNoProxy
		}
		if matchPrefixSlice(m.customCIDRs, addr) {
			return true, RuleCustom
		}
		if matchPrefixSlice(m.gfwlistCIDRs, addr) {
			return true, RuleGFWList
		}
		return false, RuleDefault
	}

	if matchSuffixSet(m.noProxy, h) {
		return false, RuleNoProxy
	}
	if matchSuffixSet(m.custom, h) {
		return true, RuleCustom
	}
	if matchSuffixSet(m.gfwlist, h) {
		return true, RuleGFWList
	}
	return false, RuleDefault
}

func matchPrefixSlice(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func normalizeMatchDomain(d string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
}

func extractHost(hostport string) string {
	s := strings.TrimSpace(hostport)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func matchSuffixSet(set map[string]struct{}, host string) bool {
	if len(set) == 0 {
		return false
	}
	cur := host
	for {
		if _, ok := set[cur]; ok {
			return true
		}
		idx := strings.IndexByte(cur, '.')
		if idx < 0 {
			return false
		}
		cur = cur[idx+1:]
		if cur == "" {
			return false
		}
	}
}
