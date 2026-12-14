package main

import (
	"net/netip"
	"slices"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestAdapterNameServers(t *testing.T) {
	dns4 := windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: [4]byte{192, 0, 2, 53}}
	address4 := windows.SocketAddress{
		Sockaddr:       (*syscall.RawSockaddrAny)(unsafe.Pointer(&dns4)),
		SockaddrLength: int32(unsafe.Sizeof(dns4)),
	}
	dns6 := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: netip.MustParseAddr("fe80::53").As16()}
	address6 := windows.SocketAddress{
		Sockaddr:       (*syscall.RawSockaddrAny)(unsafe.Pointer(&dns6)),
		SockaddrLength: int32(unsafe.Sizeof(dns6)),
	}
	excluded := windows.RawSockaddrInet4{Family: windows.AF_INET, Addr: [4]byte{198, 51, 100, 53}}
	excludedServer := windows.IpAdapterDnsServerAdapter{Address: windows.SocketAddress{
		Sockaddr:       (*syscall.RawSockaddrAny)(unsafe.Pointer(&excluded)),
		SockaddrLength: int32(unsafe.Sizeof(excluded)),
	}}
	v4 := windows.IpAdapterDnsServerAdapter{Address: address4}
	v6 := windows.IpAdapterDnsServerAdapter{Address: address6, Next: &v4}
	loopback := windows.IpAdapterAddresses{
		OperStatus: windows.IfOperStatusUp, IfType: windows.IF_TYPE_SOFTWARE_LOOPBACK, FirstDnsServerAddress: &excludedServer,
	}
	down := windows.IpAdapterAddresses{
		OperStatus: windows.IfOperStatusDown, FirstDnsServerAddress: &v6, Next: &loopback,
	}
	up := windows.IpAdapterAddresses{
		OperStatus: windows.IfOperStatusUp, Ipv6IfIndex: 7, FirstDnsServerAddress: &v6, Next: &down,
	}
	want := []netip.Addr{netip.MustParseAddr("fe80::53%7"), netip.MustParseAddr("192.0.2.53")}
	if got := adapterNameServers(&up); !slices.Equal(got, want) {
		t.Fatalf("servers = %v, want %v", got, want)
	}
}

func TestNRPTScopeAndExclusions(t *testing.T) {
	defaults := []netip.Addr{netip.MustParseAddr("192.0.2.53")}
	rules := nrptScopes([]string{"."}, 8, "198.18.0.2; 198.18.0.3", defaults)
	rules = append(rules, nrptScopes([]string{".corp.example", "api.openai.com"}, 8, "172.28.1.1", defaults)...)
	rules = append(rules, nrptScopes([]string{"exclude.corp.example"}, 0, "", defaults)...)
	rules = append(rules, nrptScopes([]string{"unsupported.corp.example"}, 4, "", defaults)...)
	if got := selectDNS(rules, []string{"chatgpt.com"}); len(got) != 2 || got[0].String() != "198.18.0.2" {
		t.Fatal(got)
	}
	if got := selectDNS(rules, []string{"api.openai.com", "x.corp.example"}); len(got) != 1 || got[0].String() != "172.28.1.1" {
		t.Fatal(got)
	}
	if got := selectDNS(rules, []string{"exclude.corp.example"}); !slices.Equal(got, defaults) {
		t.Fatal(got)
	}
	if got := selectDNS(rules, []string{"unsupported.corp.example"}); len(got) != 0 {
		t.Fatal(got)
	}
}
