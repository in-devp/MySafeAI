import AppKit
import Testing
import NetworkDiagnostics
@testable import MySafeAI

private let checked = Date(timeIntervalSince1970: 1_800_000_000)

@Test func menuBarSettingsAreOptInAndPersistOnlyPreferences() throws {
    let name = "MenuBarAddressTests." + UUID().uuidString
    let defaults = try #require(UserDefaults(suiteName: name))
    defer { defaults.removePersistentDomain(forName: name) }
    #expect(MenuBarPreferences(defaults: defaults).enabled == false)
    #expect(MenuBarPreferences(defaults: defaults).family == .ipv4)
    defaults.set(true, forKey: MenuBarPreferences.enabledKey)
    defaults.set("IPv6", forKey: MenuBarPreferences.familyKey)
    let saved = MenuBarPreferences(defaults: defaults)
    #expect(saved.enabled)
    #expect(saved.family == .ipv6)
}

@Test func menuBarSwitchesBetweenExistingCustomSourceResults() throws {
    var sources = AddressSourceSettings()
    sources.enabledBuiltIns = []
    sources.add("https://check.example/ip")
    sources.add("https://[2001:db8::1]/ip")
    let selected = sources.selectedSources(includeIPv6: true)
    #expect(selected.count == 2)
    let addresses = selected.compactMap { $0.parse($0.isIPv6Only ? "2001:db8::42" : "203.0.113.42") }
    var state = MenuBarAddress()
    #expect(state[.ipv4].title == "IP ?")
    state.record(ConnectionProof(addresses: addresses, fakeIP: true), at: checked)
    #expect(state[.ipv4].title == "203.0.113.42")
    #expect(state[.ipv6].address == "2001:db8::42")
    state.invalidate()
    #expect(state[.ipv4].address == nil)
    #expect(state[.ipv6].title == "IP ?")
    #expect(state[.ipv6].lastSuccess == checked)
    let next = checked.addingTimeInterval(5)
    state.record(ConnectionProof(addresses: ["192.0.2.10"], direct: true), at: next)
    #expect(state[.ipv4].address == "192.0.2.10")
    #expect(state[.ipv4].lastSuccess == next)
    #expect(state[.ipv6].address == nil)
    #expect(state[.ipv6].lastSuccess == checked)
}

@Test func menuBarRejectsFailedPartialAndSyntheticResults() {
    var state = MenuBarAddress()
    for failure in [ConnectionProof(issue: .noResponse), ConnectionProof(issue: .disagreement),
                    ConnectionProof(issue: .unsafeIPv6, observedIPv4: "192.0.2.9"),
                    ConnectionProof(addresses: ["198.18.1.1"]), ConnectionProof(addresses: ["invalid"])] {
        state.record(ConnectionProof(addresses: ["203.0.113.2"]), at: checked)
        state.record(failure, at: checked.addingTimeInterval(5))
        #expect(state[.ipv4].title == "IP ?")
        #expect(state[.ipv4].address == nil)
        #expect(state[.ipv4].lastSuccess == checked)
    }
}

@MainActor
@Test func menuBarOnlyCopiesTheStillCurrentAddress() {
    let board = NSPasteboard.withUniqueName()
    defer { board.releaseGlobally() }
    board.setString("original", forType: .string)
    var state = MenuBarAddress()
    let initialLabel = state[.ipv4].timeLabel
    state.record(ConnectionProof(addresses: ["203.0.113.1"]), at: checked)
    let offered = state[.ipv4].address
    #expect(state[.ipv4].timeLabel != initialLabel)
    state.invalidate()
    state[.ipv4].copy(matching: offered, to: board)
    #expect(board.string(forType: .string) == "original")
    state.record(ConnectionProof(addresses: ["203.0.113.2"]))
    state[.ipv4].copy(matching: offered, to: board)
    #expect(board.string(forType: .string) == "original")
    state[.ipv4].copy(matching: "203.0.113.2", to: board)
    #expect(board.string(forType: .string) == "203.0.113.2")
}
