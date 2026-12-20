import NetworkDiagnostics
import AppKit
import Carbon
import Observation
import SwiftUI

@main
@MainActor
final class MySafeAIApp: NSObject, NSApplicationDelegate, NSPopoverDelegate, NSWindowDelegate {
    private let model = MonitorModel()
    private let popover = NSPopover()
    private var statusItem: NSStatusItem?
    private var addressMenu: NSMenu?
    private var offeredApproval: ProtectionController.Approval?
    private var approvalPanel: NSPanel?
    private var desktopWindow: NSWindow?
    private var languageObserver: NSObjectProtocol?
    private var displayedLanguage = L10n.language
    private let applicationIcon = Bundle.main.url(forResource: "AppIcon", withExtension: "icns")
        .flatMap { NSImage(contentsOf: $0) } ?? BrandMark.badge
    private let restoring: Bool
    private let smokeWindow: Bool
    private var trayOnly: Bool
    private static let trayOnlyKey = "trayOnly"

    private init(restoring: Bool, smokeWindow: Bool) {
        self.restoring = restoring
        self.smokeWindow = smokeWindow
        self.trayOnly = !smokeWindow && UserDefaults.standard.bool(forKey: Self.trayOnlyKey)
    }

    static func main() {
        let arguments = CommandLine.arguments
        if arguments.dropFirst().first == "run" {
            exit(ManagedCLI.run(Array(arguments.dropFirst(2))))
        }
        if arguments.count == 3, arguments[1] == "--recover-paused" {
            if let token = UUID(uuidString: arguments[2]) { ProcessPauser.recover(token) }
            return
        }
        let restoring = arguments.dropFirst().first == "--restore-paused"
        if restoring {
            guard arguments.count == 3, let token = UUID(uuidString: arguments[2]),
                  (try? PauseRecoveryStore.read())?.token == token else { return }
        }
        let application = NSApplication.shared
        let smokeWindow = arguments.dropFirst().first == "--smoke-window"
        if smokeWindow {
            let delegate = MySafeAIApp(restoring: false, smokeWindow: true)
            application.delegate = delegate
            withExtendedLifetime(delegate) { application.run() }
            exit(1)
        }
        do {
            let instance = try LocalProcessLock(directory: PauseRecoveryStore.directory, name: "application.lock")
            let delegate = MySafeAIApp(restoring: restoring, smokeWindow: false)
            application.setActivationPolicy(.accessory)
            application.delegate = delegate
            withExtendedLifetime((delegate, instance)) {
                application.run()
            }
        } catch LocalProcessLock.Failure.alreadyOwned {
            return
        } catch {
            let alert = NSAlert()
            alert.messageText = L10n.text("Не удалось открыть состояние защиты")
            alert.informativeText = L10n.text("Проверьте доступ к папке MySafeAI в Application Support и запустите приложение повторно.")
            alert.runModal()
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        popover.behavior = .transient
        popover.animates = false
        popover.appearance = NSAppearance(named: .darkAqua)
        popover.delegate = self

        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        statusItem = item
        item.button?.target = self
        item.button?.action = #selector(togglePopover)
        item.button?.sendAction(on: [.leftMouseUp, .rightMouseUp])
        observeProtectionStatus()

        installMenu()
        languageObserver = NotificationCenter.default.addObserver(
            forName: UserDefaults.didChangeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.refreshPreferences() }
        }
        if smokeWindow {
            showDesktopWindow()
            Task { @MainActor in
                guard self.desktopWindow?.isVisible == true, NSApp.activationPolicy() == .regular else { exit(1) }
                guard Bundle.main.url(forResource: "AppIcon", withExtension: "icns") != nil,
                      let expected = self.iconCenter(self.applicationIcon),
                      let dock = self.iconCenter(NSApp.applicationIconImage),
                      abs(dock.blueComponent - expected.blueComponent) < 0.06,
                      abs(dock.redComponent - expected.redComponent) < 0.06 else {
                    print("The Dock did not load the bundled MySafeAI icon")
                    exit(1)
                }
                guard let item = self.statusItem, let button = item.button else { exit(1) }
                let verified = MenuBarAddress.Reading(address: "2001:db8::42", lastSuccess: .now)
                self.renderStatus(label: "MySafeAI", reading: verified)
                guard button.title == verified.address, button.image != nil, button.imagePosition == .imageLeading,
                      self.makeAddressMenu(verified).items.last?.isEnabled == true else { exit(1) }
                let stale = MenuBarAddress.Reading(lastSuccess: verified.lastSuccess)
                self.renderStatus(label: "MySafeAI", reading: stale)
                guard button.title == "IP ?", self.makeAddressMenu(stale).items.last?.isEnabled == false,
                      button.toolTip?.contains(stale.timeLabel) == true else { exit(1) }
                self.renderStatus(label: "MySafeAI", reading: nil)
                guard button.title.isEmpty, button.image != nil, button.imagePosition == .imageOnly else {
                    print("Could not restore the icon-only status button", button.imagePosition.rawValue)
                    exit(1)
                }
                print("Menu bar IP, stale state, copy availability and icon-only mode passed")
                self.setTrayOnly(true)
                guard self.desktopWindow?.isVisible == false, NSApp.activationPolicy() == .accessory else { exit(1) }
                self.popover.close()
                self.showApprovalPanel()
                guard let panel = self.approvalPanel, panel.isVisible,
                      panel.styleMask.contains(.nonactivatingPanel),
                      panel.collectionBehavior.contains([.canJoinAllSpaces, .fullScreenAuxiliary, .canJoinAllApplications]),
                      panel.level == .statusBar else { exit(1) }
                self.openDesktopMode()
                guard self.desktopWindow?.isVisible == true, panel.isVisible == false,
                      NSApp.activationPolicy() == .regular else { exit(1) }
                print("macOS desktop window, tray mode, approval panel and reopen passed")
                exit(0)
            }
            return
        }
        let launchKind = NSAppleEventManager.shared().currentAppleEvent?
            .paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue
        if !trayOnly && !restoring && launchKind != keyAELaunchedAsLogInItem {
            showDesktopWindow()
        }

        let workspace = NSWorkspace.shared.notificationCenter
        workspace.addObserver(self, selector: #selector(applicationLaunched),
                              name: NSWorkspace.didLaunchApplicationNotification, object: nil)
        workspace.addObserver(self, selector: #selector(willSleep),
                              name: NSWorkspace.willSleepNotification, object: nil)
        workspace.addObserver(self, selector: #selector(didWake),
                              name: NSWorkspace.didWakeNotification, object: nil)
        workspace.addObserver(self, selector: #selector(showPendingApproval),
                              name: NSWorkspace.activeSpaceDidChangeNotification, object: nil)
        model.startProtectionIfConfigured()
    }

    func applicationWillTerminate(_ notification: Notification) {
        model.protection.stop()
    }

    @objc private func applicationLaunched() { model.protection.enforce() }
    @objc private func willSleep() { model.sleepChanged(true) }
    @objc private func didWake() { model.sleepChanged(false) }
    @objc private func showPendingApproval() { showApproval(for: model.protection.pendingApproval) }

    func popoverDidClose(_ notification: Notification) {
        updatePanelVisibility()
    }

    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow else { return }
        updatePanelVisibility(excluding: window)
    }

    func windowDidMiniaturize(_ notification: Notification) { updatePanelVisibility() }
    func windowDidDeminiaturize(_ notification: Notification) { updatePanelVisibility() }

    func windowDidResignKey(_ notification: Notification) {
        guard notification.object as? NSWindow === desktopWindow else { return }
        Task { @MainActor [weak self] in self?.showPendingApproval() }
    }

    private var desktopVisible: Bool {
        desktopWindow?.isVisible == true && desktopWindow?.isMiniaturized == false
    }

    private func updatePanelVisibility(excluding window: NSWindow? = nil) {
        guard !smokeWindow else { return }
        let hasDesktop = desktopVisible && (window == nil || window !== desktopWindow)
        let hasApproval = approvalPanel?.isVisible == true && (window == nil || window !== approvalPanel)
        model.panelVisibilityChanged(popover.isShown || hasDesktop || hasApproval)
    }

    private func observeProtectionStatus() {
        withObservationTracking {
            let status = model.protection.status
            model.background.announce(status, paused: model.protection.pausedApplications)
            let pending = model.protection.pendingApproval
            let needsApproval = pending != nil && pending != model.protection.declinedApproval
            let indicator: BrandMark.Indicator
            switch status {
            case .off: indicator = .off
            case .trusted: indicator = .trusted
            case .checking: indicator = .checking
            case .paused: indicator = .paused
            case .failed: indicator = .warning
            }
            let title = model.protection.protectionPausedUntil == nil ? status.title : L10n.text("Пауза защиты")
            let label = needsApproval ? L10n.text("MySafeAI · Подтвердить IP") : "MySafeAI · \(title)"
            statusItem?.button?.image = BrandMark.menuIcon(needsApproval ? .warning : indicator, label: label)
            renderStatus(label: label, reading: currentReading)
            if (status == .trusted && pending == nil) || status == .off || (pending != nil && !needsApproval) {
                offeredApproval = nil
                if approvalPanel?.isVisible == true {
                    Task { @MainActor [weak self] in
                        guard let self, self.model.protection.pendingApproval == pending else { return }
                        self.approvalPanel?.close()
                    }
                }
            }
            if needsApproval, pending != offeredApproval {
                Task { @MainActor [weak self] in self?.showApproval(for: pending) }
            }
        } onChange: { [weak self] in
            Task { @MainActor in self?.observeProtectionStatus() }
        }
    }

    private func refreshPreferences() {
        let preferences = MenuBarPreferences()
        if preferences != model.menuBarPreferences { model.menuBarPreferences = preferences }
        guard displayedLanguage != L10n.language else { return }
        displayedLanguage = L10n.language
        installMenu()
        let protection = model.protection
        let needsApproval = protection.pendingApproval != nil &&
            protection.pendingApproval != protection.declinedApproval
        let title = protection.protectionPausedUntil == nil ? protection.status.title : L10n.text("Пауза защиты")
        let label = needsApproval ? L10n.text("MySafeAI · Подтвердить IP") : "MySafeAI · \(title)"
        statusItem?.button?.image?.accessibilityDescription = label
        renderStatus(label: label, reading: currentReading)
    }

    private var currentReading: MenuBarAddress.Reading? {
        let preferences = model.menuBarPreferences
        return preferences.enabled ? model.protection.menuBarAddress[preferences.family] : nil
    }

    private func renderStatus(label: String, reading: MenuBarAddress.Reading?) {
        guard let item = statusItem, let button = item.button else { return }
        let title = reading?.title ?? ""
        if title != button.title {
            addressMenu?.cancelTracking()
            item.length = reading == nil ? NSStatusItem.squareLength : NSStatusItem.variableLength
            // Assigning a title can reset the status button's image position.
            button.title = title
            button.imagePosition = reading == nil ? .imageOnly : .imageLeading
        }
        button.toolTip = reading.map { "\(label)\n\($0.timeLabel)" } ?? label
    }

    private func makeAddressMenu(_ reading: MenuBarAddress.Reading) -> NSMenu {
        let menu = NSMenu()
        menu.autoenablesItems = false
        menu.addItem(withTitle: reading.title, action: nil, keyEquivalent: "").isEnabled = false
        menu.addItem(withTitle: reading.timeLabel, action: nil, keyEquivalent: "").isEnabled = false
        menu.addItem(.separator())
        let copy = menu.addItem(withTitle: L10n.text("Скопировать IP"), action: #selector(copyIP), keyEquivalent: "")
        copy.target = self
        copy.representedObject = reading.address
        copy.isEnabled = reading.address != nil
        return menu
    }

    @objc private func copyIP(_ sender: NSMenuItem) {
        currentReading?.copy(matching: sender.representedObject as? String, to: .general)
    }

    @objc private func togglePopover(_ sender: NSStatusBarButton) {
        if let event = NSApp.currentEvent,
           event.type == .rightMouseUp || event.modifierFlags.contains(.control),
           let reading = currentReading {
            let menu = makeAddressMenu(reading)
            addressMenu = menu
            defer { addressMenu = nil }
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.maxY), in: sender)
            return
        }
        if approvalPanel?.isVisible == true {
            approvalPanel?.makeKeyAndOrderFront(nil)
            return
        }
        if popover.isShown {
            popover.close()
            return
        }

        showPopover(at: sender)
    }

    private func showApproval(for approval: ProtectionController.Approval?) {
        guard let approval, approval == model.protection.pendingApproval,
              approval != model.protection.declinedApproval,
              approval != offeredApproval else { return }
        if NSApp.isActive, desktopWindow?.isKeyWindow == true, desktopWindow?.isOnActiveSpace == true { return }
        if popover.isShown {
            if NSApp.isActive, popover.contentViewController?.view.window?.isKeyWindow == true { return }
            popover.close()
        }
        if approvalPanel?.isVisible != true { showApprovalPanel() }
        if approvalPanel?.isVisible == true { offeredApproval = approval }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        if !trayOnly {
            showDesktopWindow()
            return true
        }
        if approvalPanel?.isVisible == true {
            approvalPanel?.makeKeyAndOrderFront(nil)
            return true
        }
        if !popover.isShown, let button = statusItem?.button {
            showPopover(at: button)
        }
        return true
    }

    @objc private func openDesktopMode() {
        setTrayOnly(false)
    }

    private func setTrayOnly(_ enabled: Bool) {
        trayOnly = enabled
        if !smokeWindow { UserDefaults.standard.set(enabled, forKey: Self.trayOnlyKey) }
        if enabled {
            hideDesktopWindow()
            NSApp.setActivationPolicy(.accessory)
            if !smokeWindow, !popover.isShown, approvalPanel?.isVisible != true, let button = statusItem?.button {
                showPopover(at: button)
            }
        } else {
            showDesktopWindow()
        }
    }

    private func showDesktopWindow() {
        NSApp.setActivationPolicy(.regular)
        NSApp.applicationIconImage = applicationIcon
        let window: NSWindow
        if let desktopWindow {
            window = desktopWindow
        } else {
            window = NSWindow(
                contentRect: CGRect(x: 0, y: 0, width: 470, height: 550),
                styleMask: [.titled, .closable, .miniaturizable, .resizable],
                backing: .buffered, defer: false
            )
            window.title = "MySafeAI"
            window.appearance = NSAppearance(named: .darkAqua)
            window.isReleasedWhenClosed = false
            window.delegate = self
            window.contentViewController = NSHostingController(rootView: dashboard(inWindow: true))
            window.contentMinSize = CGSize(width: Dashboard.size.width, height: 410)
            window.center()
            if !smokeWindow { window.setFrameAutosaveName("MySafeAI desktop") }
            desktopWindow = window
        }
        if window.isMiniaturized { window.deminiaturize(nil) }
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
        popover.close()
        if approvalPanel?.isVisible == true { approvalPanel?.close() }
        updatePanelVisibility()
    }

    private func hideDesktopWindow() {
        desktopWindow?.orderOut(nil)
        updatePanelVisibility()
    }

    private func iconCenter(_ icon: NSImage?) -> NSColor? {
        guard let image = icon?.cgImage(forProposedRect: nil, context: nil, hints: nil) else { return nil }
        return NSBitmapImageRep(cgImage: image)
            .colorAt(x: image.width / 2, y: image.height / 2)?.usingColorSpace(.sRGB)
    }

    private func dashboard(inWindow: Bool = false) -> Dashboard {
        Dashboard(model: model, inWindow: inWindow,
                  windowAction: inWindow ? hideDesktopWindow : openDesktopMode,
                  setTrayOnly: setTrayOnly)
    }

    private func installMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem()
        let appMenu = NSMenu(title: "MySafeAI")
        let openItem = appMenu.addItem(withTitle: L10n.text("Открыть окно MySafeAI"), action: #selector(openDesktopMode), keyEquivalent: "0")
        openItem.target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: L10n.text("Выйти из MySafeAI"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        main.addItem(appItem)
        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: L10n.text("Правка"))
        editMenu.addItem(withTitle: L10n.text("Вырезать"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: L10n.text("Копировать"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: L10n.text("Вставить"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: L10n.text("Выбрать всё"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        main.addItem(editItem)
        let windowItem = NSMenuItem()
        let windowMenu = NSMenu(title: L10n.text("Окно"))
        windowMenu.addItem(withTitle: L10n.text("Закрыть окно"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowMenu.addItem(withTitle: L10n.text("Свернуть"), action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowItem.submenu = windowMenu
        main.addItem(windowItem)
        NSApp.mainMenu = main
        NSApp.windowsMenu = windowMenu
    }

    private func showApprovalPanel() {
        let panel = approvalPanel ?? NSPanel(
            contentRect: CGRect(origin: .zero, size: Dashboard.size),
            styleMask: [.titled, .closable, .nonactivatingPanel],
            backing: .buffered, defer: false
        )
        panel.title = "MySafeAI"
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.appearance = NSAppearance(named: .darkAqua)
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.isFloatingPanel = true
        panel.becomesKeyOnlyIfNeeded = true
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .canJoinAllApplications]
        panel.delegate = self
        panel.contentViewController = NSHostingController(rootView: dashboard())
        panel.setContentSize(Dashboard.size)
        if let screen = NSScreen.screens.first(where: { $0.frame.contains(NSEvent.mouseLocation) }) ?? NSScreen.main {
            let frame = screen.visibleFrame
            panel.setFrameOrigin(CGPoint(x: frame.midX - panel.frame.width / 2,
                                         y: frame.midY - panel.frame.height / 2))
        }
        approvalPanel = panel
        panel.orderFrontRegardless()
        updatePanelVisibility()
    }

    private func showPopover(at button: NSStatusBarButton) {
        model.background.refresh()
        let controller = NSHostingController(rootView: dashboard())
        popover.contentViewController = controller
        popover.contentSize = Dashboard.size
        NSApp.activate()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        controller.view.window?.makeKey()
        updatePanelVisibility()
    }
}
