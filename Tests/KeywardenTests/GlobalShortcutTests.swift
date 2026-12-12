import AppKit
import Carbon.HIToolbox
import XCTest
@testable import Keywarden

@MainActor
final class GlobalShortcutTests: XCTestCase {
    private var suite = ""

    override func setUp() {
        super.setUp()
        suite = "keywarden.shortcut-tests.\(UUID().uuidString)"
    }

    override func tearDown() {
        UserDefaults(suiteName: suite)?.removePersistentDomain(forName: suite)
        super.tearDown()
    }

    private func event(_ code: Int, _ characters: String, _ flags: NSEvent.ModifierFlags = []) throws -> NSEvent {
        try XCTUnwrap(NSEvent.keyEvent(
            with: .keyDown, location: .zero, modifierFlags: flags, timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: 0, context: nil, characters: characters, charactersIgnoringModifiers: characters,
            isARepeat: false, keyCode: UInt16(code)))
    }

    private func settings() throws -> AppSettings {
        AppSettings(defaults: try XCTUnwrap(UserDefaults(suiteName: suite)), secure: .memory())
    }

    // MARK: KeyCombo

    func testKeyComboFromEvents() throws {
        let quick = try XCTUnwrap(KeyCombo(event: try event(kVK_ANSI_K, "k", [.option, .shift])))
        XCTAssertEqual(quick.keyCode, UInt32(kVK_ANSI_K))
        XCTAssertEqual(quick.modifiers, UInt32(optionKey | shiftKey))
        XCTAssertEqual(quick, .quickAccessDefault)
        let commandSpace = try XCTUnwrap(KeyCombo(event: try event(kVK_Space, " ", [.command, .shift])))
        XCTAssertEqual(commandSpace.display, "⇧⌘Space")

        XCTAssertNil(KeyCombo(event: try event(kVK_ANSI_K, "k")), "a bare letter cannot be a global shortcut")
        XCTAssertNil(KeyCombo(event: try event(kVK_ANSI_K, "K", [.shift])), "shift alone is not enough")

        let function = try XCTUnwrap(KeyCombo(event: try event(kVK_F5, "\u{F708}")))
        XCTAssertEqual(function.display, "F5")

        let chord = try XCTUnwrap(KeyCombo(event: try event(kVK_ANSI_K, "k", [.control, .option])))
        XCTAssertEqual(chord.modifiers, UInt32(controlKey | optionKey))
        XCTAssertTrue(chord.display.hasPrefix("⌃⌥"))
    }

    func testKeyComboEqualityIgnoresTheLayoutDependentLabel() {
        let qwerty = KeyCombo(keyCode: UInt32(kVK_ANSI_K), modifiers: UInt32(cmdKey), keyLabel: "K")
        let other = KeyCombo(keyCode: UInt32(kVK_ANSI_K), modifiers: UInt32(cmdKey), keyLabel: "Л")
        XCTAssertEqual(qwerty, other)
        XCTAssertNotEqual(qwerty, KeyCombo(keyCode: UInt32(kVK_ANSI_K), modifiers: UInt32(cmdKey | shiftKey), keyLabel: "K"))
        XCTAssertNotEqual(qwerty, KeyCombo(keyCode: UInt32(kVK_ANSI_J), modifiers: UInt32(cmdKey), keyLabel: "K"))
    }

    func testKeyComboRoundTripsThroughJSON() throws {
        let combo = KeyCombo.quickAccessDefault
        let decoded = try JSONDecoder().decode(KeyCombo.self, from: JSONEncoder().encode(combo))
        XCTAssertEqual(decoded, combo)
    }

    // MARK: Persistence

    func testDefaultsAndPersistence() throws {
        var settings = try self.settings()
        XCTAssertEqual(settings.quickAccessShortcut, .quickAccessDefault)
        XCTAssertNil(settings.showVaultShortcut)

        let custom = try XCTUnwrap(KeyCombo(event: try event(kVK_ANSI_K, "k", [.command, .option])))
        settings.showVaultShortcut = custom
        settings = try self.settings()
        XCTAssertEqual(settings.showVaultShortcut, custom)
        XCTAssertEqual(settings.quickAccessShortcut, .quickAccessDefault)

        settings.quickAccessShortcut = nil
        settings = try self.settings()
        XCTAssertNil(settings.quickAccessShortcut, "clearing must not revert to the default")
        XCTAssertEqual(settings.showVaultShortcut, custom)
    }

    // MARK: Recorder

    func testRecorderOutcomes() throws {
        XCTAssertEqual(ShortcutRecorder.outcome(for: try event(kVK_Escape, "\u{1b}"), other: nil), .cancel)
        XCTAssertEqual(ShortcutRecorder.outcome(for: try event(kVK_Delete, "\u{7f}"), other: nil), .clear)

        let commandK = try event(kVK_ANSI_K, "k", .command)
        let combo = try XCTUnwrap(KeyCombo(event: commandK))
        XCTAssertEqual(ShortcutRecorder.outcome(for: commandK, other: combo), .reject)
        XCTAssertEqual(ShortcutRecorder.outcome(for: commandK, other: nil), .set(combo))
        XCTAssertEqual(ShortcutRecorder.outcome(for: try event(kVK_ANSI_K, "k"), other: nil), .reject)
    }
}
