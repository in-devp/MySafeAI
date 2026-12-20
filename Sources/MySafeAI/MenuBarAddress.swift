import AppKit
import NetworkDiagnostics

enum MenuBarFamily: String, CaseIterable {
    case ipv4 = "IPv4"
    case ipv6 = "IPv6"
}

struct MenuBarPreferences: Equatable {
    static let enabledKey = "showExternalIPInMenuBar"
    static let familyKey = "menuBarAddressFamily"
    let enabled: Bool
    let family: MenuBarFamily

    init(defaults: UserDefaults = .standard) {
        enabled = defaults.bool(forKey: Self.enabledKey)
        family = defaults.string(forKey: Self.familyKey).flatMap(MenuBarFamily.init(rawValue:)) ?? .ipv4
    }
}

/// Only the generic route proof can supply a current IP. Never use approval
/// proposals, service-specific exits or the panel's last known address here.
struct MenuBarAddress {
    struct Reading {
        var address: String?
        var lastSuccess: Date?
        var title: String { address ?? "IP ?" }

        @MainActor func copy(matching offered: String?, to pasteboard: NSPasteboard) {
            guard let address, address == offered else { return }
            pasteboard.clearContents()
            pasteboard.setString(address, forType: .string)
        }

        var timeLabel: String {
            guard let lastSuccess else { return L10n.text("Успешных проверок пока нет") }
            let time = lastSuccess.formatted(date: .numeric, time: .standard)
            return L10n.text("Последняя успешная проверка · \(time)")
        }
    }

    private var ipv4 = Reading()
    private var ipv6 = Reading()

    subscript(family: MenuBarFamily) -> Reading {
        family == .ipv4 ? ipv4 : ipv6
    }

    mutating func invalidate() {
        ipv4.address = nil
        ipv6.address = nil
    }

    mutating func record(_ proof: ConnectionProof, at date: Date = .now) {
        invalidate()
        guard proof.issue == nil else { return }
        for value in proof.addresses {
            guard let ip = AddressEcho.parse(value), !AddressEcho.isSynthetic(ip) else { continue }
            let reading = Reading(address: ip, lastSuccess: date)
            if ip.contains(":") { ipv6 = reading } else { ipv4 = reading }
        }
    }
}
