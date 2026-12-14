package main

import (
	"context"
	"net/netip"
	"slices"
	"testing"
)

func TestFakePeerIsNotAnExit(t *testing.T) {
	for _, raw := range []string{"198.18.0.1", "198.19.255.254", "240.0.0.1", "2001:2::7", "::ffff:198.18.0.2"} {
		if !syntheticIP(netip.MustParseAddr(raw)) {
			t.Fatal(raw)
		}
		if _, err := parsePublicAddress(raw); err == nil {
			t.Fatalf("accepted synthetic exit %s", raw)
		}
	}
	for _, raw := range []string{"198.17.255.255", "198.20.0.1", "239.1.1.1", "2001:db8::1", "127.0.0.1"} {
		if syntheticIP(netip.MustParseAddr(raw)) {
			t.Fatal(raw)
		}
	}
}

func TestSplitDNSSelection(t *testing.T) {
	a, b, c := netip.MustParseAddr("198.18.0.2"), netip.MustParseAddr("172.28.1.1"), netip.MustParseAddr("192.0.2.3")
	rules := []dnsScope{
		{servers: []netip.Addr{a}, fallback: true},
		{servers: []netip.Addr{b}, suffix: "corp.example"},
		{servers: []netip.Addr{c}, suffix: "api.corp.example"},
		{servers: []netip.Addr{a}, suffix: "api.corp.example"},
	}
	for _, tc := range []struct {
		host string
		want []netip.Addr
	}{
		{"chatgpt.com", []netip.Addr{a}}, {"notcorp.example", []netip.Addr{a}}, {"X.Corp.Example.", []netip.Addr{b}},
		{"api.corp.example", []netip.Addr{c, a}},
	} {
		if got := selectDNS(rules, []string{tc.host}); !slices.Equal(got, tc.want) {
			t.Fatalf("%s: %v", tc.host, got)
		}
	}
	root := append(rules, dnsScope{servers: []netip.Addr{c}, suffix: "."})
	if got := selectDNS(root, []string{"chatgpt.com", "corp.example"}); !slices.Equal(got, []netip.Addr{c, b}) {
		t.Fatal(got)
	}
	exact := append(root, dnsScope{servers: []netip.Addr{b}, suffix: "openai.com", exact: true})
	if got := selectDNS(exact, []string{"api.openai.com"}); !slices.Equal(got, []netip.Addr{c}) {
		t.Fatal(got)
	}
	if got := selectDNS(exact, []string{"openai.com"}); !slices.Equal(got, []netip.Addr{b}) {
		t.Fatal(got)
	}
	if got := selectDNS(rules[1:], []string{"chatgpt.com", "corp.example"}); len(got) != 0 {
		t.Fatal("missing route masked by a match", got)
	}
}

func TestDNSChecksDoNotReuseAnotherAppsProof(t *testing.T) {
	checks := watchChecks{}
	checks.reset(context.Background(), 1, config{BlockOutsideDNS: true}, []appTarget{{ID: "chatgpt"}, {ID: "claude-code"}})
	defer checks.cancel()
	if len(checks.proofs) != 3 {
		t.Fatal("merged unrelated DNS policies", len(checks.proofs))
	}
}

func TestDNSHostsFollowTargetAndActualProviders(t *testing.T) {
	hosts := dnsHosts(config{}, "codex-cli", automaticMode, true)
	if !slices.Equal(hosts, []string{"chatgpt.com", "api.openai.com", "api.ipify.org", "api6.ipify.org"}) {
		t.Fatal(hosts)
	}
	if got := dnsHosts(config{}, "claude-code", serviceTunnel, false); !slices.Equal(got, []string{"claude.ai", "api.anthropic.com"}) {
		t.Fatal(got)
	}
	if got := dnsHosts(config{DisabledSources: []string{"ipify"}}, "global", fullTunnel, false); !slices.Equal(got, []string{""}) {
		t.Fatal(got)
	}
	if got := dnsHosts(config{Rules: map[string]appConnectionRule{"app": {Host: "service.example"}}}, "app", directRoute, false); !slices.Equal(got, []string{"service.example", "api.ipify.org"}) {
		t.Fatal(got)
	}
	if got := selectDNS([]dnsScope{{fallback: true}}, nil); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestDNSRouteEvidenceDoesNotTrustSyntheticAddressesByRange(t *testing.T) {
	lookup := func(_ context.Context, ip netip.Addr) (string, error) {
		switch ip.String() {
		case "198.18.0.2":
			return "tun0", nil
		case "240.0.0.4":
			return "eth0", nil
		case "192.0.2.3":
			return "tun1", nil
		default:
			return "", noRoute
		}
	}
	for _, tc := range []struct{ ip, state string }{
		{"198.18.0.2", dnsTunnel}, {"240.0.0.4", dnsOutside}, {"192.0.2.3", dnsOutside}, {"127.0.0.1", dnsUnknown}, {"::1", dnsUnknown}, {"203.0.113.1", dnsUnknown},
	} {
		got := classifyDNS(t.Context(), "tun0", []netip.Addr{netip.MustParseAddr(tc.ip)}, lookup)
		if got.State != tc.state {
			t.Fatal(tc, got)
		}
	}
}
