package main

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

var fakeRanges = [...]netip.Prefix{
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:2::/48"),
}

func syntheticIP(ip netip.Addr) bool {
	for _, prefix := range fakeRanges {
		if prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// A fallback is used only when there is no matching namespace. "." routes
// the root explicitly and wins over an ordinary default link.
type dnsScope struct {
	servers  []netip.Addr
	fallback bool
	suffix   string
	exact    bool
}

func (s dnsScope) priority(host string) int {
	if s.fallback {
		return 0
	}
	if s.suffix == "." {
		return 1
	}
	name := strings.ToLower(strings.Trim(s.suffix, "."))
	if name == "" || (host != name && (s.exact || !strings.HasSuffix(host, "."+name))) {
		return -1
	}
	score := 2 * len(name)
	if s.exact {
		score++
	}
	return score
}

func selectDNS(scopes []dnsScope, hosts []string) []netip.Addr {
	if len(hosts) == 0 {
		hosts = []string{""}
	}
	var result []netip.Addr
	for _, host := range hosts {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		best := -1
		for _, s := range scopes {
			best = max(best, s.priority(host))
		}
		if best < 0 {
			return nil
		}
		for _, s := range scopes {
			if s.priority(host) != best {
				continue
			}
			// Do not let a second, known route mask an unsupported namespace.
			if len(s.servers) == 0 {
				return nil
			}
			for _, ip := range s.servers {
				if !slices.Contains(result, ip) {
					result = append(result, ip)
				}
			}
		}
	}
	return result
}

func dnsHosts(c config, target string, mode connectionMode, v6 bool) []string {
	hosts := serviceHosts(target, c.Rules[target].Host)
	if mode == automaticMode || mode == fullTunnel || mode == directRoute {
		if len(hosts) == 0 {
			hosts = append(hosts, "")
		}
		for _, provider := range selectedAddressProviders(c, v6) {
			if u, err := url.Parse(provider.url); err == nil {
				if _, err := netip.ParseAddr(u.Hostname()); err != nil {
					hosts = append(hosts, u.Hostname())
				}
			}
		}
	}
	return hosts
}
