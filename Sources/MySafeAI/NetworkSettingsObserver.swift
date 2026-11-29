import Foundation
import SystemConfiguration

/// Observes route and DNS changes that can leave NWPath's selected interface unchanged.
final class NetworkSettingsObserver {
    private let store: SCDynamicStore

    private final class Callback: Sendable {
        let changed: @Sendable ([String]) -> Void

        init(_ changed: @escaping @Sendable ([String]) -> Void) { self.changed = changed }
    }

    init?(changed: @escaping @Sendable ([String]) -> Void) {
        let callback = Callback(changed)
        var context = SCDynamicStoreContext(
            version: 0,
            info: Unmanaged.passUnretained(callback).toOpaque(),
            retain: { pointer in
                _ = Unmanaged<Callback>.fromOpaque(pointer).retain()
                return pointer
            },
            release: { pointer in Unmanaged<Callback>.fromOpaque(pointer).release() },
            copyDescription: nil
        )
        guard let store = SCDynamicStoreCreate(nil, "MySafeAI" as CFString, { _, keys, info in
            guard let info else { return }
            Unmanaged<Callback>.fromOpaque(info).takeUnretainedValue().changed(keys as? [String] ?? [])
        }, &context) else { return nil }

        let patterns = [
            "State:/Network/Global/(IPv4|IPv6|DNS|Proxies)",
            "State:/Network/Service/.*/(IPv4|IPv6|DNS|Proxies|PPP|IPSec)",
            "Setup:/Network/Service/.*/Proxies",
            "State:/Network/Interface/.*/(Link|IPv4|IPv6)"
        ]
        guard SCDynamicStoreSetNotificationKeys(store, nil, patterns as CFArray),
              SCDynamicStoreSetDispatchQueue(store, .main) else { return nil }
        self.store = store
    }

    static func requiresRecheck(_ keys: [String], routeInterfaces: Set<String>) -> Bool {
        guard !keys.isEmpty, !routeInterfaces.isEmpty else { return true }
        return keys.contains { key in
            let fields = key.split(separator: "/")
            // AirDrop and Continuity can change link-local IPv6 without changing an Internet route.
            guard fields.count == 5, fields[0] == "State:", fields[1] == "Network",
                  fields[2] == "Interface", fields[4] == "IPv6",
                  fields[3].wholeMatch(of: /(?:awdl|llw)[0-9]+/) != nil else { return true }
            return routeInterfaces.contains(String(fields[3]))
        }
    }

    deinit {
        SCDynamicStoreSetDispatchQueue(store, nil)
    }
}
