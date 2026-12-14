import Testing
import NetworkDiagnostics

@Test func splitResolversFollowDomainBoundariesAndTheMostSpecificRule() {
    let dns = DNSConfiguration(output: """
    DNS configuration
    resolver #1
      nameserver[0] : 198.18.0.2
    resolver #2
      domain : Corp.Example.
      nameserver[0] : 172.28.1.1
    resolver #3
      domain : api.corp.example
      nameserver[0] : 192.0.2.3
    resolver #4
      domain : api.corp.example
      nameserver[0] : 192.0.2.4
    resolver #5
      search domain[0] : corp.example
      nameserver[0] : 198.18.0.2
    DNS configuration (for scoped queries)
    resolver #1
      nameserver[0] : 192.0.2.5
    """, exitCode: 0)
    #expect(dns.servers(for: []) == ["198.18.0.2"])
    #expect(dns.servers(for: ["chatgpt.com", "notcorp.example"]) == ["198.18.0.2"])
    #expect(dns.servers(for: ["corp.example", "www.CORP.example."]) == ["172.28.1.1"])
    #expect(dns.servers(for: ["x.api.corp.example"]) == ["192.0.2.3", "192.0.2.4"])
    let snapshot = NetworkSnapshot(ipv4: .tunnel("utun7"), ipv6: .missing, dns: dns,
        dnsPaths: ["198.18.0.2": .tunnel("utun7"), "172.28.1.1": .tunnel("utun9"),
                   "192.0.2.3": .other("en0"), "192.0.2.4": .tunnel("utun7")])
    #expect(snapshot.dnsRoute == .viaTunnel)
    #expect(snapshot.dnsRoute(for: ["chatgpt.com"], via: .tunnel("utun7")) == .viaTunnel)
    #expect(snapshot.dnsRoute(for: ["corp.example"], via: .tunnel("utun9")) == .viaTunnel)
    #expect(snapshot.dnsRoute(for: ["corp.example"], via: .tunnel("utun7")) == .outsideTunnel)
    #expect(snapshot.dnsRoute(for: ["api.corp.example"], via: .tunnel("utun7")) == .outsideTunnel)
}

@Test func fakePeersNeverBecomeVerifiedExitAddresses() {
    for ip in ["198.18.0.1", "198.19.255.254", "240.0.0.1", "2001:2::7", "::ffff:198.18.0.1"] {
        #expect(AddressEcho.isSynthetic(ip))
        #expect(BuiltInAddressSource.ipify.source.parse(ip) == nil)
    }
    for ip in ["198.17.255.255", "198.20.0.1", "239.1.1.1", "2001:db8::1", "127.0.0.1", "invalid"] {
        #expect(!AddressEcho.isSynthetic(ip))
    }
    #expect(BuiltInAddressSource.ipify.source.parse("203.0.113.8") == "203.0.113.8")
}

@Test func splitDNSReportsUnknownAndOutsidePathsSeparately() {
    let dns = DNSConfiguration(output: """
    DNS configuration
    resolver #1
      domain : company.example
      nameserver[0] : 240.0.0.2
    """, exitCode: 0)
    let route = DefaultRoute.tunnel("utun7")
    let snapshot = NetworkSnapshot(ipv4: route, ipv6: .missing, dns: dns,
                                   dnsPaths: ["240.0.0.2": .other("en0")])
    #expect(snapshot.dnsRoute == .unknown)
    #expect(snapshot.dnsRoute(for: ["company.example", "chatgpt.com"], via: route) == .outsideTunnel)
    let report = LeakCheckReport(snapshot: snapshot, proxy: .init(modes: []),
                                direct: [], system: [], ipv6: [], dns: .disabled, serviceHosts: ["company.example"])
    #expect(report.findings.first { $0.id == "dnsRoute" }?.level == .warning)
}
