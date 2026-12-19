package pacgen

import (
	"encoding/base64"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
)

func TestDecodeMaybeBase64(t *testing.T) {
	raw := "||example.com\n"
	encoded := base64.StdEncoding.EncodeToString([]byte(raw))

	decoded, err := DecodeMaybeBase64([]byte(encoded))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if string(decoded) != raw {
		t.Fatalf("decoded content mismatch\nwant: %q\n got: %q", raw, string(decoded))
	}
}

func TestParseDomains(t *testing.T) {
	raw := strings.Join([]string{
		"!comment",
		"[AutoProxy 0.2.9]",
		"@@||google.com",
		"||youtube.com",
		"|https://www.example.org/path",
		"plain-text with github.com and duplicate github.com",
		"/regex-rule/",
		"127.0.0.1",
	}, "\n")

	domains := ParseDomains(raw)
	got := strings.Join(domains, ",")
	want := "github.com,www.example.org,youtube.com"
	if got != want {
		t.Fatalf("domains mismatch\nwant: %s\n got: %s", want, got)
	}
}

func TestMergeDomainLists(t *testing.T) {
	merged := MergeDomainLists(
		[]string{"Example.com", "a.example.com"},
		[]string{"example.com", "github.com", "127.0.0.1"},
	)

	got := strings.Join(merged, ",")
	want := "a.example.com,example.com,github.com"
	if got != want {
		t.Fatalf("domains mismatch\nwant: %s\n got: %s", want, got)
	}
}

func TestGeneratePAC(t *testing.T) {
	pac := GeneratePAC(nil, nil, []string{"example.com"}, "PROXY 127.0.0.1:3128")

	checks := []string{
		"var proxy = 'PROXY 127.0.0.1:3128';",
		"\"example.com\",",
		"if (h === d || h.endsWith('.' + d))",
		"return 'DIRECT';",
	}

	for _, c := range checks {
		if !strings.Contains(pac, c) {
			t.Fatalf("generated PAC missing expected content: %q", c)
		}
	}
}

func TestGeneratePACWithCustom(t *testing.T) {
	custom := []string{"custom.example.com"}
	gfwlist := []string{"gfwlist.example.com"}

	pac := GeneratePAC(nil, custom, gfwlist, "PROXY 127.0.0.1:3128")

	checks := []string{
		"var customHosts = [",
		"\"custom.example.com\",",
		"\"gfwlist.example.com\",",
		"customHosts.length",
	}

	for _, c := range checks {
		if !strings.Contains(pac, c) {
			t.Fatalf("generated PAC missing expected content: %q", c)
		}
	}

	// Custom domains should appear before gfwlist domains in the file.
	customIdx := strings.Index(pac, "customHosts")
	gfwlistIdx := strings.Index(pac, "var hosts")
	if customIdx > gfwlistIdx {
		t.Fatal("customHosts should appear before hosts in generated PAC")
	}
}

func TestParseDomainsTLD(t *testing.T) {
	raw := strings.Join([]string{
		".ai",
		".dev",
		"example.com",
		".invalid!",
		".-bad",
	}, "\n")

	domains := ParseDomains(raw)
	got := strings.Join(domains, ",")
	want := "ai,dev,example.com"
	if got != want {
		t.Fatalf("domains mismatch\nwant: %s\n got: %s", want, got)
	}
}

func TestGeneratePACWithTLD(t *testing.T) {
	// "ai" as a TLD entry should match any .ai domain
	pac := GeneratePAC(nil, []string{"ai"}, nil, "PROXY 127.0.0.1:3128")

	// The endsWith check: h.endsWith('.' + d) where d="ai" → h.endsWith('.ai')
	if !strings.Contains(pac, `"ai"`) {
		t.Fatal("generated PAC should contain the TLD entry \"ai\"")
	}
	if !strings.Contains(pac, "h.endsWith('.' + d)") {
		t.Fatal("generated PAC should use endsWith matching")
	}
}

func TestGeneratePACWithNoProxy(t *testing.T) {
	noproxy := []string{"internal.example.com"}
	gfwlist := []string{"example.com"}

	pac := GeneratePAC(noproxy, nil, gfwlist, "PROXY 127.0.0.1:3128")

	checks := []string{
		"var noProxyHosts = [",
		"\"internal.example.com\",",
		"return 'DIRECT';",
		"\"example.com\",",
	}

	for _, c := range checks {
		if !strings.Contains(pac, c) {
			t.Fatalf("generated PAC missing expected content: %q", c)
		}
	}

	// noProxyHosts should appear before hosts in the generated PAC.
	noproxyIdx := strings.Index(pac, "noProxyHosts")
	hostsIdx := strings.Index(pac, "var hosts")
	if noproxyIdx > hostsIdx {
		t.Fatal("noProxyHosts should appear before hosts in generated PAC")
	}

	// The DIRECT return for noproxy should come before the proxy return.
	directIdx := strings.Index(pac, "return 'DIRECT';")
	proxyIdx := strings.Index(pac, "return proxy;")
	if directIdx > proxyIdx {
		t.Fatal("noproxy DIRECT return should appear before proxy return")
	}
}

func TestParseRules_IPAndCIDR(t *testing.T) {
	raw := strings.Join([]string{
		"# comment",
		"10.0.0.0/8",
		"192.168.0.0/16",
		"172.16.5.4",
		"fd00::/8",
		"::1",
		"example.com",
		".dev",
	}, "\n")

	rs := ParseRules(raw)
	if got := strings.Join(rs.Domains, ","); got != "dev,example.com" {
		t.Fatalf("Domains = %q, want dev,example.com", got)
	}

	wantCIDRs := []string{
		"10.0.0.0/8",
		"172.16.5.4/32",
		"192.168.0.0/16",
		"::1/128",
		"fd00::/8",
	}
	if len(rs.CIDRs) != len(wantCIDRs) {
		t.Fatalf("len(CIDRs) = %d, want %d (%v)", len(rs.CIDRs), len(wantCIDRs), rs.CIDRs)
	}
	for i, w := range wantCIDRs {
		if rs.CIDRs[i].String() != w {
			t.Errorf("CIDRs[%d] = %s, want %s", i, rs.CIDRs[i], w)
		}
	}
}

func TestGenerateRuleLists(t *testing.T) {
	direct := ParseRules(".cn\ninternal.local\n10.0.0.0/8\nfd00::/8")
	custom := ParseRules("openai.com\nshared.com\n1.1.1.1\n2001:db8::1")
	gfw := ParseRules("google.com\nshared.com\n1.1.1.1/32\n192.0.2.0/24")

	// The custom list comes first even when a gfwlist domain sorts earlier.
	const autoProxy = `[AutoProxy 0.2.9]
! Generated by proxy-server
@@||cn
@@||internal.local
||openai.com
||shared.com
||google.com
`
	if got := GenerateAutoProxyWithRules(direct, custom, gfw); got != autoProxy {
		t.Errorf("AutoProxy list = %q, want %q", got, autoProxy)
	}

	const yellowDogxy = `[YellowDogxy Conditions]
; Generated by proxy-server
!Ip: 10.0.0.0/8
!Ip: fd00::/8
!Suffix: cn
!Suffix: internal.local
Ip: 1.1.1.1/32
Ip: 2001:db8::1/128
Suffix: openai.com
Suffix: shared.com
Ip: 192.0.2.0/24
Suffix: google.com
`
	if got := GenerateYellowDogxyWithRules(direct, custom, gfw); got != yellowDogxy {
		t.Errorf("YellowDogxy list = %q, want %q", got, yellowDogxy)
	}
}

func TestGeneratePACWithRules_CIDR(t *testing.T) {
	noProxy := RuleSet{
		Domains: []string{"internal.example.com"},
		CIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.168.0.0/16"),
			netip.MustParsePrefix("fd00::/8"),
		},
	}
	custom := RuleSet{
		Domains: []string{"custom.example.com"},
		CIDRs: []netip.Prefix{
			netip.MustParsePrefix("1.1.1.1/32"),
			netip.MustParsePrefix("2001:4860:4860::/48"),
		},
	}
	gfw := RuleSet{
		Domains: []string{"example.com"},
	}

	pac := GeneratePACWithRules(noProxy, custom, gfw, "PROXY 127.0.0.1:3128")
	for _, want := range []string{"noProxyCIDRv4", "noProxyCIDRv6", "customCIDRv4", "customCIDRv6", "parseIPv4", "parseIPv6"} {
		if !strings.Contains(pac, want) {
			t.Fatalf("generated PAC missing %q", want)
		}
	}

	// Execute generated JS in node if available to verify runtime correctness.
	if _, err := exec.LookPath("node"); err == nil {
		script := pac + `
const assert = (cond, msg) => { if (!cond) throw new Error(msg); };
assert(FindProxyForURL("http://10.1.2.3/", "10.1.2.3") === "DIRECT", "10.0.0.0/8");
assert(FindProxyForURL("http://192.168.50.1/", "192.168.50.1") === "DIRECT", "192.168.0.0/16");
assert(FindProxyForURL("http://[fd12::1]/", "[fd12::1]") === "DIRECT", "fd00::/8");
assert(FindProxyForURL("https://1.1.1.1/", "1.1.1.1") === "PROXY 127.0.0.1:3128", "1.1.1.1/32");
assert(FindProxyForURL("https://[2001:4860:4860::8888]/", "[2001:4860:4860::8888]") === "PROXY 127.0.0.1:3128", "ipv6 custom");
assert(FindProxyForURL("https://8.8.8.8/", "8.8.8.8") === "DIRECT", "unmatched IP");
assert(FindProxyForURL("https://example.com/", "example.com") === "PROXY 127.0.0.1:3128", "gfw domain");
`
		out, err := exec.Command("node", "-e", script).CombinedOutput()
		if err != nil {
			t.Fatalf("PAC JS runtime check failed: %v\n%s", err, string(out))
		}
	}
}
