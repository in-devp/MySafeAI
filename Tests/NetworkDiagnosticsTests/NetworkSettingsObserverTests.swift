import Testing
@testable import MySafeAI

@Test func peerIPv6EventsDoNotInvalidateAnUnchangedVPNRoute() {
    let peer = "State:/Network/Interface/llw0/IPv6"
    let airDrop = "State:/Network/Interface/awdl0/IPv6"
    let routes: Set<String> = ["utun6"]
    #expect(!NetworkSettingsObserver.requiresRecheck([peer, airDrop], routeInterfaces: routes))
    #expect(NetworkSettingsObserver.requiresRecheck([peer], routeInterfaces: ["llw0"]))
    #expect(NetworkSettingsObserver.requiresRecheck([peer], routeInterfaces: []))
    #expect(NetworkSettingsObserver.requiresRecheck([], routeInterfaces: routes))
    for change in ["State:/Network/Interface/en0/IPv6",
                   "State:/Network/Interface/llw0/Link",
                   "State:/Network/Global/IPv4",
                   "State:/Network/Service/example/DNS",
                   "Setup:/Network/Service/example/Proxies"] {
        #expect(NetworkSettingsObserver.requiresRecheck([peer, change], routeInterfaces: routes))
    }
}
