package main

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func systemNameServers(ctx context.Context, hosts []string) ([]netip.Addr, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_FRIENDLY_NAME
	var size uint32 = 15 * 1024
	for range 3 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		buffer := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buffer[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if errors.Is(err, windows.ERROR_NO_DATA) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		servers := adapterNameServers(first)
		runtime.KeepAlive(buffer)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return windowsNameServers(ctx, servers, hosts)
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}

func adapterNameServers(first *windows.IpAdapterAddresses) []netip.Addr {
	var servers []netip.Addr
	seen := make(map[netip.Addr]bool)
	for adapter := first; adapter != nil; adapter = adapter.Next {
		if adapter.OperStatus != windows.IfOperStatusUp || adapter.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		for node := adapter.FirstDnsServerAddress; node != nil; node = node.Next {
			if node.Address.Sockaddr == nil || node.Address.SockaddrLength <= 0 {
				continue
			}
			address, ok := netip.AddrFromSlice(node.Address.IP())
			if !ok {
				continue
			}
			if address.Is6() && address.IsLinkLocalUnicast() {
				sockaddr := (*windows.RawSockaddrInet6)(unsafe.Pointer(node.Address.Sockaddr))
				scope := sockaddr.Scope_id
				if scope == 0 {
					scope = adapter.Ipv6IfIndex
				}
				if scope != 0 {
					address = address.WithZone(strconv.FormatUint(uint64(scope), 10))
				}
			}
			address = address.Unmap()
			if !seen[address] {
				seen[address] = true
				servers = append(servers, address)
			}
		}
	}
	return servers
}

// MS-GPNRPT 2.2.2: group policy takes precedence over local NRPT rules.
// A DNS search suffix on an adapter is not proof of an exclusive DNS route.
func windowsNameServers(ctx context.Context, defaults []netip.Addr, hosts []string) ([]netip.Addr, error) {
	for _, path := range []string{
		"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig",
		"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig",
	} {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		keys, err := root.ReadSubKeyNames(-1)
		root.Close()
		if err != nil {
			return nil, err
		}
		if len(keys) == 0 {
			continue
		}
		scopes := []dnsScope{{fallback: true, servers: defaults}}
		for _, key := range keys {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			rules, err := readNRPT(path+"\\"+key, defaults)
			if err != nil {
				return nil, err
			}
			scopes = append(scopes, rules...)
		}
		return selectDNS(scopes, hosts), nil
	}
	return defaults, nil
}

func readNRPT(path string, defaults []netip.Addr) ([]dnsScope, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	names, _, err := key.GetStringsValue("Name")
	if err != nil {
		return nil, err
	}
	flags, _, err := key.GetIntegerValue("ConfigOptions")
	if err != nil {
		return nil, err
	}
	raw, _, err := key.GetStringValue("GenericDNSServers")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return nil, err
	}
	return nrptScopes(names, flags, raw, defaults), nil
}

func nrptScopes(names []string, flags uint64, raw string, defaults []netip.Addr) []dnsScope {
	servers := defaults
	switch {
	case flags&4 != 0:
		// DirectAccess can select other resolvers that we cannot attest.
		servers = nil
	case flags&8 != 0 && strings.TrimSpace(raw) != "":
		servers = nil
		for value := range strings.SplitSeq(raw, ";") {
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			ip, err := netip.ParseAddr(value)
			if err != nil {
				servers = nil
				break
			}
			servers = append(servers, ip.Unmap())
		}
	}
	var rules []dnsScope
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		rules = append(rules, dnsScope{servers: servers, suffix: name, exact: !strings.HasPrefix(name, ".")})
	}
	return rules
}
