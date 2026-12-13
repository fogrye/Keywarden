import AppKit
import SwiftUI
import XCTest
@testable import Keywarden

/// Plays the flow shown in the README's showcase GIF in a real window on screen. Not a test of
/// behaviour: skipped unless `BW_SHOWCASE=1`. `scripts/record-showcase.sh` sets it, records the
/// screen meanwhile and cuts the recording to the window using the `SHOWCASE` marks printed here.
/// Runs in-process (UI automation would put its "Automation Running" banner on screen) against the
/// seeded disposable server, never a real account.
@MainActor
final class ShowcaseTests: XCTestCase {
    override class func tearDown() {
        SeededSession.end()
    }

    func testShowcase() async throws {
        guard ProcessInfo.processInfo.environment["BW_SHOWCASE"] == "1" else {
            throw XCTSkip("Only run by scripts/record-showcase.sh")
        }
        let model = try await VaultFlowTests.signedIn(try VaultFlowTests.account())
        let screen = try XCTUnwrap(NSScreen.main).frame
        let size = NSSize(width: 1120, height: 760)
        let frame = NSRect(x: ((screen.width - size.width) / 2).rounded(), y: screen.height - 70 - size.height,
                           width: size.width, height: size.height)
        let window = vaultWindow(model, frame: frame)
        defer { window.close() }
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
        try await pause(2)
        // Where the window really is (AppKit may have adjusted it), top-left origin, in points.
        let shown = window.frame
        mark("window \(Int(shown.minX)) \(Int(screen.height - shown.maxY)) \(Int(shown.width)) \(Int(shown.height))")
        mark("start")
        try await pause(1.2)

        // Search and walk the results with the arrow keys.
        model.focusRequest = .search
        try await pause(0.5)
        try await type("seed", in: window)
        try await pause(0.8)
        try await key(window, 125, NSDownArrowFunctionKey, throughApp: true)
        try await key(window, 36, 13)
        try await waitForDetail(model)
        try await pause(2.8)

        // Another kind of item, chosen from the list.
        model.focusRequest = .search
        try await pause(0.3)
        model.search = ""
        try await type("visa", in: window)
        try await pause(0.6)
        try await key(window, 125, NSDownArrowFunctionKey, throughApp: true)
        try await waitForDetail(model)
        try await pause(2.5)
        model.search = ""
        try await pause(1)

        // Quick Access, as ⌥⇧K opens it from any app.
        let settings = AppSettings(defaults: UserDefaults(suiteName: "showcase-\(UUID().uuidString)"), secure: .memory())
        let quick = QuickAccessController(vault: model, settings: settings) { _ in }
        quick.show()
        try await pause(1.2)
        for character in "mail" {
            quick.model.query.append(character)
            try await pause(0.2)
        }
        try await pause(1.2)
        await quick.model.perform(.showFields)
        try await pause(2.4)
        await quick.model.perform(.back)
        try await pause(0.6)
        quick.model.query = ""
        for character in "seed" {
            quick.model.query.append(character)
            try await pause(0.2)
        }
        try await pause(1.6)
        quick.hide()
        try await pause(1.2)

        // `kw run` asking for approval; Touch ID answers after a moment.
        let approvals = CLIApprovalCoordinator(model: model, openVault: {}) { _ in
            try? await Task.sleep(for: .seconds(3.2))
            return true
        }
        let request = CLIAccessRequest(
            kind: .inject,
            caller: CLICaller(app: "Terminal", appPID: nil, chain: ["zsh"], session: "showcase"),
            entries: [.init(label: "GITHUB_TOKEN", reference: "kw://Seed Login/password", itemName: nil),
                      .init(label: "DB_PASSWORD", reference: "kw://Mail/password", itemName: nil)],
            command: ["./deploy.sh", "--prod"])
        let decision = await approvals.authorize(request)
        XCTAssertEqual(decision, .approved)
        try await pause(1.5)
        mark("end")
    }

    // MARK: Helpers

    private func vaultWindow(_ model: VaultModel, frame: NSRect) -> NSWindow {
        let window = NSWindow(contentRect: frame,
                              styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                              backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.toolbarStyle = .unified
        let host = NSHostingView(rootView: RootView(model: model))
        host.sceneBridgingOptions = [.toolbars, .title]
        window.contentView = host
        window.setFrame(frame, display: true)
        return window
    }

    private func type(_ text: String, in window: NSWindow) async throws {
        for character in text {
            let characters = String(character)
            for type in [NSEvent.EventType.keyDown, .keyUp] {
                let event = try XCTUnwrap(NSEvent.keyEvent(
                    with: type, location: .zero, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                    windowNumber: window.windowNumber, context: nil, characters: characters,
                    charactersIgnoringModifiers: characters, isARepeat: false, keyCode: 0))
                NSApp.sendEvent(event)
            }
            try await pause(0.2)
        }
    }

    private func key(_ window: NSWindow, _ code: UInt16, _ scalar: Int, throughApp: Bool = false) async throws {
        let characters = String(UnicodeScalar(UInt32(scalar))!)
        let flags: NSEvent.ModifierFlags = code >= 123 && code <= 126 ? [.numericPad, .function] : []
        for type in [NSEvent.EventType.keyDown, .keyUp] {
            let event = try XCTUnwrap(NSEvent.keyEvent(
                with: type, location: .zero, modifierFlags: flags, timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: window.windowNumber, context: nil, characters: characters,
                charactersIgnoringModifiers: characters, isARepeat: false, keyCode: code))
            if throughApp { NSApp.sendEvent(event) } else { window.sendEvent(event) }
        }
        try await pause(0.5)
    }

    private func waitForDetail(_ model: VaultModel) async throws {
        let deadline = Date().addingTimeInterval(10)
        while model.shownDetail == nil, Date() < deadline { try await pause(0.05) }
        XCTAssertNotNil(model.shownDetail, "the item didn't open")
    }

    private func pause(_ seconds: Double) async throws {
        try await Task.sleep(for: .seconds(seconds))
    }

    private func mark(_ text: String) {
        print("SHOWCASE \(Date().timeIntervalSince1970) \(text)")
    }
}
