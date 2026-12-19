package pacgen

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

const DefaultProxy = "SOCKS5 127.0.0.1:1080; SOCKS 127.0.0.1:1080; DIRECT;"

var domainPattern = regexp.MustCompile(`(?i)[a-z0-9][a-z0-9.-]*\.[a-z0-9-]{2,}`)

// RuleSet holds parsed domain/TLD entries and IP/CIDR prefix entries.
type RuleSet struct {
	Domains []string
	CIDRs   []netip.Prefix
}

// DecodeMaybeBase64 decodes base64-encoded rule lists or returns plain text as-is.
func DecodeMaybeBase64(input []byte) ([]byte, error) {
	trimmed := strings.TrimSpace(string(input))
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		if strings.Contains(trimmed, "\n") || strings.Contains(trimmed, "||") {
			return []byte(trimmed), nil
		}
		return nil, err
	}
	return decoded, nil
}

// ParseDomains parses domain and TLD rules from raw text (excluding IP literals).
func ParseDomains(raw string) []string {
	return parseRules(raw, false).Domains
}

// ParseRules parses domains, TLDs, IP addresses, and CIDR prefixes from raw text.
func ParseRules(raw string) RuleSet {
	return parseRules(raw, true)
}

func parseRules(raw string, includeIPs bool) RuleSet {
	domainSet := make(map[string]struct{})
	cidrSet := make(map[netip.Prefix]struct{})
	s := bufio.NewScanner(strings.NewReader(raw))

	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "[") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "@@") {
			continue
		}
		if strings.HasPrefix(line, "/") && strings.HasSuffix(line, "/") {
			continue
		}

		if includeIPs {
			if p, ok := parseIPOrCIDR(line); ok {
				cidrSet[p] = struct{}{}
				continue
			}
		}

		// Support TLD/suffix entries like ".ai" — matches all domains under that TLD.
		if strings.HasPrefix(line, ".") {
			tld := strings.ToLower(strings.TrimLeft(line, "."))
			if tld != "" && !strings.Contains(tld, ".") && isValidLabel(tld) {
				domainSet[tld] = struct{}{}
				continue
			}
		}

		for _, d := range domainPattern.FindAllString(line, -1) {
			normalized, ok := normalizeDomain(d)
			if ok {
				domainSet[normalized] = struct{}{}
			}
		}
	}

	return RuleSet{
		Domains: SortedDomains(domainSet),
		CIDRs:   sortedPrefixes(cidrSet),
	}
}

func parseIPOrCIDR(line string) (netip.Prefix, bool) {
	token := strings.TrimSpace(line)
	if p, err := netip.ParsePrefix(token); err == nil {
		addr := p.Addr().Unmap()
		bits := p.Bits()
		if p.Addr().Is4In6() {
			bits -= 96
			if bits < 0 {
				bits = 0
			}
		}
		return netip.PrefixFrom(addr, bits).Masked(), true
	}

	unbracketed := strings.TrimSuffix(strings.TrimPrefix(token, "["), "]")
	if addr, err := netip.ParseAddr(unbracketed); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()).Masked(), true
	}

	return netip.Prefix{}, false
}

func sortedPrefixes(set map[netip.Prefix]struct{}) []netip.Prefix {
	if len(set) == 0 {
		return nil
	}
	out := make([]netip.Prefix, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if cmp := out[i].Addr().Compare(out[j].Addr()); cmp != 0 {
			return cmp < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out
}

func SortedDomains(set map[string]struct{}) []string {
	domains := make([]string, 0, len(set))
	for d := range set {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	return domains
}

func MergeDomainLists(lists ...[]string) []string {
	set := make(map[string]struct{})
	for _, domains := range lists {
		for _, d := range domains {
			if normalized, ok := normalizeDomain(d); ok {
				set[normalized] = struct{}{}
			}
		}
	}
	return SortedDomains(set)
}

// GeneratePAC generates a PAC JS from domain lists.
func GeneratePAC(noProxyDomains, customDomains, gfwlistDomains []string, proxy string) string {
	return GeneratePACWithRules(
		RuleSet{Domains: noProxyDomains},
		RuleSet{Domains: customDomains},
		RuleSet{Domains: gfwlistDomains},
		proxy,
	)
}

// GeneratePACWithRules generates a PAC JS supporting both domain/TLD rules and IP/CIDR rules.
func GeneratePACWithRules(noProxy, custom, gfwlist RuleSet, proxy string) string {
	if proxy == "" {
		proxy = DefaultProxy
	}

	noProxyV4, noProxyV6 := splitCIDRs(noProxy.CIDRs)
	customV4, customV6 := splitCIDRs(custom.CIDRs)
	gfwV4, gfwV6 := splitCIDRs(gfwlist.CIDRs)

	hasV4 := len(noProxyV4) > 0 || len(customV4) > 0 || len(gfwV4) > 0
	hasV6 := len(noProxyV6) > 0 || len(customV6) > 0 || len(gfwV6) > 0

	var b strings.Builder
	total := 250 +
		(len(noProxy.Domains)+len(custom.Domains)+len(gfwlist.Domains))*18 +
		(len(noProxy.CIDRs)+len(custom.CIDRs)+len(gfwlist.CIDRs))*32
	b.Grow(total)

	b.WriteString("var proxy = '")
	b.WriteString(proxy)
	b.WriteString("';\n")

	writeDomainArray(&b, "noProxyHosts", noProxy.Domains)
	writeDomainArray(&b, "customHosts", custom.Domains)

	b.WriteString("var hosts = [\n")
	for _, d := range gfwlist.Domains {
		fmt.Fprintf(&b, "            %q,\n", d)
	}
	b.WriteString("];\n")

	if hasV4 {
		writeCIDRv4Array(&b, "noProxyCIDRv4", noProxyV4)
		writeCIDRv4Array(&b, "customCIDRv4", customV4)
		writeCIDRv4Array(&b, "gfwCIDRv4", gfwV4)
		writeIPv4Helpers(&b)
	}

	if hasV6 {
		writeCIDRv6Array(&b, "noProxyCIDRv6", noProxyV6)
		writeCIDRv6Array(&b, "customCIDRv6", customV6)
		writeCIDRv6Array(&b, "gfwCIDRv6", gfwV6)
		writeIPv6Helpers(&b)
	}

	b.WriteString("\nfunction FindProxyForURL(url, host) {\n")
	b.WriteString("    var h = host.toLowerCase();\n")
	if hasV6 {
		b.WriteString("    if (h.charAt(0) === '[' && h.charAt(h.length - 1) === ']') { h = h.slice(1, -1); }\n")
	}
	if hasV4 {
		b.WriteString("    var ip4 = parseIPv4(h);\n")
	}
	if hasV6 {
		// TODO(upstream): gsmlg-ci/proxy-server#1 - adopt the generator fix for IPv6-only rule sets.
		b.WriteString("    var ip6 = (ip4 < 0) ? parseIPv6(h) : null;\n")
	}

	if len(noProxyV4) > 0 {
		b.WriteString("    if (ip4 >= 0 && matchCIDRv4(ip4, noProxyCIDRv4)) { return 'DIRECT'; }\n")
	}
	if len(noProxyV6) > 0 {
		b.WriteString("    if (ip6 && matchCIDRv6(ip6, noProxyCIDRv6)) { return 'DIRECT'; }\n")
	}
	if len(noProxy.Domains) > 0 {
		writeDomainLoop(&b, "noProxyHosts", "'DIRECT'")
	}

	if len(customV4) > 0 {
		b.WriteString("    if (ip4 >= 0 && matchCIDRv4(ip4, customCIDRv4)) { return proxy; }\n")
	}
	if len(customV6) > 0 {
		b.WriteString("    if (ip6 && matchCIDRv6(ip6, customCIDRv6)) { return proxy; }\n")
	}
	if len(custom.Domains) > 0 {
		writeDomainLoop(&b, "customHosts", "proxy")
	}

	if len(gfwV4) > 0 {
		b.WriteString("    if (ip4 >= 0 && matchCIDRv4(ip4, gfwCIDRv4)) { return proxy; }\n")
	}
	if len(gfwV6) > 0 {
		b.WriteString("    if (ip6 && matchCIDRv6(ip6, gfwCIDRv6)) { return proxy; }\n")
	}
	writeDomainLoop(&b, "hosts", "proxy")

	b.WriteString("    return 'DIRECT';\n")
	b.WriteString("}\n")

	return b.String()
}

// GenerateAutoProxyWithRules renders an AutoProxy rule list from noproxy, custom, and gfwlist rules.
func GenerateAutoProxyWithRules(noProxy, custom, gfwlist RuleSet) string {
	var b strings.Builder
	b.WriteString("[AutoProxy 0.2.9]\n")
	b.WriteString("! Generated by proxy-server\n")

	for _, d := range noProxy.Domains {
		b.WriteString("@@||")
		b.WriteString(d)
		b.WriteByte('\n')
	}

	seen := make(map[string]struct{}, len(custom.Domains)+len(gfwlist.Domains))
	writeDomains := func(domains []string) {
		for _, d := range domains {
			if _, ok := seen[d]; ok {
				continue
			}
			seen[d] = struct{}{}
			b.WriteString("||")
			b.WriteString(d)
			b.WriteByte('\n')
		}
	}
	writeDomains(custom.Domains)
	writeDomains(gfwlist.Domains)

	return b.String()
}

// GenerateYellowDogxyWithRules renders a YellowDogxy Conditions rule list from noproxy, custom, and gfwlist rules.
func GenerateYellowDogxyWithRules(noProxy, custom, gfwlist RuleSet) string {
	var b strings.Builder
	b.WriteString("[YellowDogxy Conditions]\n")
	b.WriteString("; Generated by proxy-server\n")

	for _, c := range noProxy.CIDRs {
		b.WriteString("!Ip: ")
		b.WriteString(c.String())
		b.WriteByte('\n')
	}
	for _, d := range noProxy.Domains {
		b.WriteString("!Suffix: ")
		b.WriteString(d)
		b.WriteByte('\n')
	}

	seenCIDR := make(map[netip.Prefix]struct{}, len(custom.CIDRs)+len(gfwlist.CIDRs))
	writeCIDRs := func(cidrs []netip.Prefix) {
		for _, c := range cidrs {
			if _, ok := seenCIDR[c]; ok {
				continue
			}
			seenCIDR[c] = struct{}{}
			b.WriteString("Ip: ")
			b.WriteString(c.String())
			b.WriteByte('\n')
		}
	}
	seenDomain := make(map[string]struct{}, len(custom.Domains)+len(gfwlist.Domains))
	writeDomains := func(domains []string) {
		for _, d := range domains {
			if _, ok := seenDomain[d]; ok {
				continue
			}
			seenDomain[d] = struct{}{}
			b.WriteString("Suffix: ")
			b.WriteString(d)
			b.WriteByte('\n')
		}
	}

	writeCIDRs(custom.CIDRs)
	writeDomains(custom.Domains)
	writeCIDRs(gfwlist.CIDRs)
	writeDomains(gfwlist.Domains)

	return b.String()
}

func splitCIDRs(prefixes []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range prefixes {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func writeDomainArray(b *strings.Builder, name string, domains []string) {
	if len(domains) == 0 {
		return
	}
	fmt.Fprintf(b, "var %s = [\n", name)
	for _, d := range domains {
		fmt.Fprintf(b, "            %q,\n", d)
	}
	b.WriteString("];\n")
}

func writeDomainLoop(b *strings.Builder, varName, result string) {
	fmt.Fprintf(b, "    for (var i = 0; i < %s.length; i++) {\n", varName)
	fmt.Fprintf(b, "        var d = %s[i];\n", varName)
	b.WriteString("        if (h === d || h.endsWith('.' + d)) {\n")
	fmt.Fprintf(b, "            return %s;\n", result)
	b.WriteString("        }\n")
	b.WriteString("    }\n")
}

func writeCIDRv4Array(b *strings.Builder, name string, cidrs []netip.Prefix) {
	if len(cidrs) == 0 {
		return
	}
	fmt.Fprintf(b, "var %s = [\n", name)
	for _, p := range cidrs {
		addrBytes := p.Addr().As4()
		netInt := binary.BigEndian.Uint32(addrBytes[:])
		var maskInt uint32
		if p.Bits() > 0 {
			maskInt = ^uint32(0) << (32 - p.Bits())
		}
		fmt.Fprintf(b, "    [%d, %d],\n", netInt&maskInt, maskInt)
	}
	b.WriteString("];\n")
}

func writeIPv4Helpers(b *strings.Builder) {
	b.WriteString(`
function parseIPv4(h) {
    var p = h.split('.');
    if (p.length !== 4) return -1;
    var n = 0;
    for (var i = 0; i < 4; i++) {
        if (!/^\d+$/.test(p[i])) return -1;
        var v = parseInt(p[i], 10);
        if (v < 0 || v > 255) return -1;
        n = (n * 256) + v;
    }
    return n;
}
function matchCIDRv4(ip, list) {
    for (var i = 0; i < list.length; i++) {
        if (((ip & list[i][1]) >>> 0) === list[i][0]) return true;
    }
    return false;
}
`)
}

func writeCIDRv6Array(b *strings.Builder, name string, cidrs []netip.Prefix) {
	if len(cidrs) == 0 {
		return
	}
	fmt.Fprintf(b, "var %s = [\n", name)
	for _, p := range cidrs {
		raw := p.Masked().Addr().As16()
		b.WriteString("    [[")
		for i, v := range raw {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(b, "%d", v)
		}
		fmt.Fprintf(b, "], %d],\n", p.Bits())
	}
	b.WriteString("];\n")
}

func writeIPv6Helpers(b *strings.Builder) {
	b.WriteString(`
function parseIPv6(h) {
    if (h.indexOf(':') === -1) return null;
    var zone = h.indexOf('%');
    if (zone !== -1) h = h.slice(0, zone);
    var parts = h.split('::');
    if (parts.length > 2) return null;
    var head = parts[0] ? parts[0].split(':') : [];
    var tail = (parts.length === 2 && parts[1]) ? parts[1].split(':') : [];
    var words = [];
    function pushGroup(arr, allowV4) {
        for (var i = 0; i < arr.length; i++) {
            var g = arr[i];
            if (allowV4 && i === arr.length - 1 && g.indexOf('.') !== -1) {
                var v4 = parseIPv4(g);
                if (v4 < 0) return false;
                words.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(g)) return false;
                words.push(parseInt(g, 16));
            }
        }
        return true;
    }
    if (!pushGroup(head, parts.length === 1)) return null;
    var headLen = words.length;
    var tailWords = [];
    var saved = words;
    words = tailWords;
    if (!pushGroup(tail, true)) return null;
    tailWords = words;
    words = saved;
    if (parts.length === 1) {
        if (headLen !== 8) return null;
    } else {
        var fill = 8 - (headLen + tailWords.length);
        if (fill < 1) return null;
        for (var i = 0; i < fill; i++) words.push(0);
        for (var i = 0; i < tailWords.length; i++) words.push(tailWords[i]);
    }
    var bytes = [];
    for (var i = 0; i < 8; i++) {
        bytes.push((words[i] >>> 8) & 0xff, words[i] & 0xff);
    }
    return bytes;
}
function matchCIDRv6(ip, list) {
    for (var i = 0; i < list.length; i++) {
        var net = list[i][0];
        var bits = list[i][1];
        var full = bits >> 3;
        var rem = bits & 7;
        var ok = true;
        for (var j = 0; j < full; j++) {
            if (ip[j] !== net[j]) { ok = false; break; }
        }
        if (ok && rem > 0) {
            var mask = (0xff << (8 - rem)) & 0xff;
            if ((ip[full] & mask) !== (net[full] & mask)) ok = false;
        }
        if (ok) return true;
    }
    return false;
}
`)
}

func isValidLabel(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") {
		return false
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func normalizeDomain(in string) (string, bool) {
	d := strings.Trim(strings.ToLower(in), ".")
	d = strings.TrimPrefix(d, "*.")
	if d == "" || strings.Contains(d, "*") || !strings.Contains(d, ".") {
		return "", false
	}
	if net.ParseIP(d) != nil {
		return "", false
	}
	if strings.Contains(d, "..") {
		return "", false
	}

	parts := strings.Split(d, ".")
	for _, p := range parts {
		if p == "" || strings.HasPrefix(p, "-") || strings.HasSuffix(p, "-") {
			return "", false
		}
		for _, c := range p {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false
			}
		}
	}

	return d, true
}
