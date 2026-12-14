package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type connectionPath struct {
	mode        connectionMode
	adapter     string
	ipv6        bool
	network     string
	proxies     map[string]*url.URL
	hosts       []string
	key         string
	dnsVerified bool
}

func verify(ctx context.Context, c config) report {
	return verifyTarget(ctx, c, "global")
}

func verifyTarget(ctx context.Context, c config, target string) report {
	r := report{Adapter: c.Adapter, target: target}
	if err := c.validatePolicy(); err != nil {
		r.Reason = err.Error()
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, rule := c.forTarget(target)
	path, err := findConnectionPath(ctx, c, rule.Mode, target)
	if err != nil {
		r.DNSBlocked = errors.Is(err, errDNSUnconfirmed) || errors.Is(err, errDNSOutside)
		r.Reason = err.Error()
		return r
	}
	r.Adapter, r.IPv6, r.Mode, r.routeKey = path.adapter, path.ipv6, string(path.mode), path.key
	var countries map[string]string
	if path.mode == fullTunnel || path.mode == directRoute {
		r.Probes = sharedAddressProbes(ctx, c, path)
		r.IPs, err = verifiedAddresses(r.Probes, path.ipv6)
	} else {
		r.Probes, r.IPs, countries, err = probeServicePaths(ctx, path)
	}
	if err != nil {
		r.Reason = err.Error()
		return r
	}
	if path.network != "" && networkAllows(c, path.network, r.IPs) {
		r.Trusted, r.Reason, r.Mode = true, "trusted local network verified", "local"
	} else if path.network != "" && rule.Mode != automaticMode {
		r.Reason, r.IPs = "public IP does not match the trusted local network", nil
	} else if path.mode == directRoute {
		applyDirectPolicy(&r, c, path)
	} else {
		r.Trusted = allowedExit(ctx, c, path.adapter, r.IPs, countries)
		r.Reason = "verified IP is outside your allowlist"
		if r.Trusted {
			r.Reason = "trusted route verified"
		}
	}
	latest, err := findConnectionPath(ctx, c, rule.Mode, target)
	if err != nil || latest.key != path.key {
		r.Trusted, r.IPs, r.Reason = false, nil, "the connection changed during verification"
		r.DNSBlocked = false
	}
	return r
}

func applyDirectPolicy(r *report, c config, path connectionPath) {
	r.DNSBlocked = c.BlockOutsideDNS && !path.dnsVerified
	switch {
	case r.DNSBlocked:
		r.Reason = "system DNS route through the current network is unconfirmed"
	case !directExitAllowed(c, r.IPs):
		r.Reason = "direct IP requires approval"
	default:
		r.Trusted, r.Reason = true, "trusted direct route verified"
	}
}

func findConnectionPath(ctx context.Context, c config, mode connectionMode, target string) (connectionPath, error) {
	path := connectionPath{adapter: c.Adapter, mode: mode}
	var identity []string
	if len(c.TrustedNetworks) != 0 {
		fingerprint, adapter, err := localNetworkIdentity(ctx)
		if err == nil && slices.ContainsFunc(c.TrustedNetworks, func(n trustedNetwork) bool { return n.Fingerprint == fingerprint }) {
			path.adapter, path.network = adapter, fingerprint
			mode, path.mode = directRoute, directRoute
		}
	}
	if mode == automaticMode {
		mode, path.mode = fullTunnel, fullTunnel
		if iface := activeRouteInterface(ctx); iface != nil && !isTunnelAdapter(*iface) {
			mode, path.mode, path.adapter = directRoute, directRoute, iface.Name
		}
	}
	if mode == systemProxy && path.adapter == "" && c.BlockOutsideDNS {
		path.adapter = automaticAdapter(ctx)
	}
	if path.adapter == "" && mode != systemProxy {
		path.adapter = automaticAdapter(ctx)
		if path.adapter == "" {
			return path, errors.New("select your VPN adapter")
		}
	}
	if mode == fullTunnel || mode == directRoute {
		var err error
		path.ipv6, err = routes(ctx, path.adapter)
		if err != nil {
			return path, err
		}
	} else {
		hosts := serviceHosts(target, c.Rules[target].Host)
		if len(hosts) == 0 {
			return path, errors.New("no service routes are defined for this application")
		}
		path.proxies = make(map[string]*url.URL)
		path.hosts = hosts
		if mode == serviceTunnel {
			var err error
			path.ipv6, err = ipv6Tunnel(ctx, path.adapter)
			if err != nil {
				return path, err
			}
		}
		for _, host := range hosts {
			identity = append(identity, host)
			if mode == systemProxy {
				endpoint := serviceEndpoint(host)
				proxy, err := resolveSystemProxy(ctx, endpoint)
				if err != nil || proxy == nil {
					return path, fmt.Errorf("the system proxy is unconfirmed for %s", host)
				}
				path.proxies[host] = proxy
				identity = append(identity, proxy.String())
			} else {
				peers, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
				if err != nil || len(peers) == 0 {
					return path, fmt.Errorf("no route to %s", host)
				}
				for _, ip := range peers {
					if !usesAdapter(ctx, ip, path.adapter) {
						return path, fmt.Errorf("service %s has a route outside the selected adapter", host)
					}
					path.ipv6 = path.ipv6 || ip.Is6()
				}
			}
		}
	}
	if c.BlockOutsideDNS {
		hosts := dnsHosts(c, target, mode, path.ipv6)
		identity = append(identity, hosts...)
		dns := dnsRoutes(ctx, path.adapter, hosts)
		path.dnsVerified = dns.State == dnsTunnel
		if !path.dnsVerified && mode != directRoute {
			if dns.State == dnsOutside {
				return path, errDNSOutside
			}
			return path, errDNSUnconfirmed
		}
		identity = append(identity, dns.State, dns.fingerprint())
	}
	identity = append(identity, string(mode), path.adapter, fmt.Sprint(path.ipv6), path.network)
	bytes, _ := json.Marshal(identity)
	path.key = fmt.Sprintf("%x", sha256.Sum256(bytes))
	return path, nil
}

func automaticAdapter(ctx context.Context) string {
	if iface := activeRouteInterface(ctx); iface != nil && isTunnelAdapter(*iface) {
		return iface.Name
	}
	return ""
}

func activeRouteInterface(ctx context.Context) *net.Interface {
	name, err := routeFor(ctx, anchors4[0])
	if err != nil {
		return nil
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return nil
	}
	return iface
}

func isTunnelAdapter(iface net.Interface) bool {
	lower := strings.ToLower(iface.Name)
	for _, marker := range []string{"wintun", "wireguard", "tailscale", "openvpn", "tap-windows"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	for _, prefix := range []string{"tun", "utun", "tap", "wg", "ppp"} {
		if strings.HasPrefix(lower, prefix) && strings.TrimLeft(lower[len(prefix):], "0123456789") == "" && len(lower) > len(prefix) {
			return true
		}
	}
	return iface.Flags&net.FlagPointToPoint != 0
}

func directExitAllowed(c config, ips []string) bool {
	return len(ips) > 0 && !slices.ContainsFunc(ips, func(value string) bool {
		ip, err := netip.ParseAddr(value)
		return err != nil || !slices.ContainsFunc(c.DirectAllowed, func(allowed string) bool {
			candidate, err := netip.ParseAddr(allowed)
			return err == nil && candidate == ip
		})
	})
}

func serviceEndpoint(host string) *url.URL {
	return &url.URL{Scheme: "https", Host: host, Path: "/cdn-cgi/trace"}
}

func probeServicePaths(ctx context.Context, path connectionPath) ([]probe, []string, map[string]string, error) {
	var probes []probe
	var ips []string
	countries := make(map[string]string)
	for _, host := range path.hosts {
		adapter := path.adapter
		if path.mode == systemProxy {
			adapter = ""
		}
		var peer peerObservation
		body, err := fetchHTTPS(peer.observe(ctx, path.proxies[host]), serviceEndpoint(host).String(), "", adapter, path.proxies[host], 4096)
		if err != nil {
			return probes, nil, nil, fmt.Errorf("%s did not confirm its service route: %w", host, err)
		}
		trace := string(body)
		observedHost, _ := traceValue(trace, "h")
		address, _ := traceValue(trace, "ip")
		ip, err := parsePublicAddress(address)
		if observedHost != host || err != nil {
			return probes, nil, nil, fmt.Errorf("%s did not report a valid service exit IP", host)
		}
		address = ip.String()
		probes = append(probes, probe{Name: host, IP: address, FakeIP: peer.fake.Load()})
		if !slices.Contains(ips, address) {
			ips = append(ips, address)
		}
		country, _ := traceValue(trace, "loc")
		if previous := countries[address]; previous == "" || previous == country {
			countries[address] = country
		} else {
			countries[address] = "?"
		}
	}
	return probes, ips, countries, nil
}

func addressProbes(ctx context.Context, c config, adapter string, ipv6 bool, system bool) []probe {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	return probeAddresses(ctx, selectedAddressProviders(c, ipv6), adapter, system)
}

func selectedAddressProviders(c config, ipv6 bool) []provider {
	pending := make([]provider, 0, 2)
	families := []bool{false}
	if ipv6 {
		families = append(families, true)
	}
	for _, v6 := range families {
		var selected provider
		for _, source := range c.Sources {
			if p, err := source.provider(); err == nil && p.v6 == v6 {
				selected = p
				break
			}
		}
		if selected.url == "" {
			for _, p := range providers {
				if p.v6 == v6 && !slices.Contains(c.DisabledSources, p.name) {
					selected = p
					break
				}
			}
		}
		if selected.url != "" {
			pending = append(pending, selected)
		}
	}
	return pending
}

func probeAddresses(ctx context.Context, pending []provider, adapter string, system bool) []probe {
	type outcome struct {
		index int
		probe
	}
	results := make(chan outcome, len(pending))
	for index, p := range pending {
		go func() {
			endpoint, _ := url.Parse(p.url)
			item := probe{Name: p.name, ipv6: p.v6}
			var proxy *url.URL
			var err error
			if system {
				proxy, err = resolveSystemProxy(ctx, endpoint)
			}
			if err == nil {
				var ip netip.Addr
				var peer peerObservation
				ip, err = queryVia(peer.observe(ctx, proxy), p, adapter, proxy)
				if err == nil {
					item.IP = ip.String()
					item.FakeIP = peer.fake.Load()
					item.usedProxy = proxy != nil
				}
			}
			if err != nil {
				item.Err = "provider unavailable"
			}
			results <- outcome{index, item}
		}()
	}
	replies := make([]probe, len(pending))
	for range pending {
		item := <-results
		replies[item.index] = item.probe
	}
	return replies
}

func verifiedAddresses(probes []probe, ipv6 bool) ([]string, error) {
	var addresses []string
	families := []bool{false}
	if ipv6 {
		families = append(families, true)
	}
	for _, family := range families {
		var address string
		for _, p := range probes {
			if p.ipv6 != family || p.IP == "" {
				continue
			}
			if address != "" && p.IP != address {
				return nil, errors.New("IP providers disagree")
			}
			address = p.IP
		}
		if address == "" {
			if family {
				return nil, errors.New("the IP source did not confirm IPv6")
			}
			return nil, errors.New("the IP source did not confirm IPv4")
		}
		addresses = append(addresses, address)
	}
	return addresses, nil
}

func allowedExit(ctx context.Context, c config, adapter string, ips []string, countries map[string]string) bool {
	for _, address := range ips {
		ip := netip.MustParseAddr(address)
		if c.allows(ip) {
			continue
		}
		if len(c.Countries) == 0 {
			return false
		}
		country := countries[address]
		if country == "" && countries == nil {
			endpoint := &url.URL{Scheme: "https", Host: "api.country.is", Path: "/" + address}
			data, err := fetchHTTPS(ctx, endpoint.String(), "4", adapter, nil, 1024)
			var geo struct{ IP, Country string }
			if err == nil && json.Unmarshal(data, &geo) == nil && geo.IP == address {
				country = geo.Country
			}
		}
		if !slices.Contains(c.Countries, country) {
			return false
		}
	}
	return len(ips) != 0
}

func networkAllows(c config, fingerprint string, ips []string) bool {
	current := append([]string(nil), ips...)
	sort.Strings(current)
	for _, network := range c.TrustedNetworks {
		if network.Fingerprint != fingerprint {
			continue
		}
		allowed := append([]string(nil), network.Addresses...)
		sort.Strings(allowed)
		if slices.Equal(current, allowed) {
			return true
		}
	}
	return false
}

var errDNSOutside = errors.New("system DNS uses a different interface")
var errDNSUnconfirmed = errors.New("system DNS route through the VPN is unconfirmed")

// Only identical public-IP requests in one watcher tick share a result.
// DNS decisions, allowlists and subsequent route checks stay per application.
type probeBatchKey struct{}
type probeBatch struct {
	ctx      context.Context
	requests sync.Map
}
type probeRequest struct {
	adapter string
	ipv6    bool
}

func sharedAddressProbes(ctx context.Context, c config, path connectionPath) []probe {
	batch, _ := ctx.Value(probeBatchKey{}).(*probeBatch)
	if batch == nil {
		return addressProbes(ctx, c, path.adapter, path.ipv6, false)
	}
	key := probeRequest{path.adapter, path.ipv6}
	run, _ := batch.requests.LoadOrStore(key, sync.OnceValue(func() []probe {
		return addressProbes(batch.ctx, c, path.adapter, path.ipv6, false)
	}))
	return run.(func() []probe)()
}
