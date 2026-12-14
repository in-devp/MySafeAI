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
