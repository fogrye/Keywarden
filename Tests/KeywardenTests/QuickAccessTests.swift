import AppKit
import SwiftUI
import XCTest
@testable import Keywarden

@MainActor
final class QuickAccessTests: XCTestCase {
    /// The seeded session is shared; later classes that sign in on their own must not inherit it.
    override class func tearDown() {
        SeededSession.end()
    }

    // MARK: Helpers

    private struct Spec {
        var name: String
        var favorite = false
        var deleted = false
        var archived = false
        var searchValues: [String] = []
    }

    private func snapshot(_ specs: [Spec]) throws -> VaultSnapshot {
        let items = specs.map { spec -> String in
            let values = spec.searchValues.map { "\"\($0)\"" }.joined(separator: ",")
            return #"{"id":"\#(UUID().uuidString)","name":"\#(spec.name)","type":1,"favorite":\#(spec.favorite),"folderId":null,"organizationId":null,"subtitle":"","searchValues":[\#(values)],"hasTotp":false,"hasPasskey":false,"deleted":\#(spec.deleted),"archived":\#(spec.archived),"revisionDate":"2026-01-01T00:00:00Z","iconHost":null}"#
        }
        let json = #"{"email":"a@example.test","server":"http://127.0.0.1:1","accountId":"\#(UUID().uuidString)","accountHash":"\#(String(repeating: "a", count: 64))","generation":1,"lastSync":null,"items":[\#(items.joined(separator: ","))],"folders":[],"failures":[]}"#
        return try JSONDecoder().decode(VaultSnapshot.self, from: Data(json.utf8))
    }

    private func model(_ specs: [Spec]) async throws -> VaultModel {
        let model = VaultModel()
        let deadline = Date().addingTimeInterval(15)
        while !model.isReady, Date() < deadline { try await Task.sleep(for: .milliseconds(50)) }
        model.loadForTesting(try snapshot(specs))
        return model
    }

    private func names(_ items: [VaultItemSummary]) -> [String] { items.map(\.name) }

    private func key(_ code: UInt16, _ characters: String, _ flags: NSEvent.ModifierFlags = [],
                     windowNumber: Int = 0) throws -> NSEvent {
        try XCTUnwrap(NSEvent.keyEvent(
            with: .keyDown, location: .zero, modifierFlags: flags, timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: windowNumber, context: nil, characters: characters, charactersIgnoringModifiers: characters,
            isARepeat: false, keyCode: code))
    }

    private func waitUntil(timeout: TimeInterval = 5, _ condition: () -> Bool) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while !condition(), Date() < deadline { try await Task.sleep(for: .milliseconds(50)) }
    }

    // MARK: Matching

    func testQuickMatchesRankNameBeforeOtherFields() async throws {
        let vault = try await model([Spec(name: "GitHub"), Spec(name: "Legit"),
                                     Spec(name: "Mail", searchValues: ["git@example.com"])])
        let found = VaultModel.quickMatches(vault.items, folders: vault.folders, query: "git")
        XCTAssertEqual(names(found), ["GitHub", "Legit", "Mail"])
    }

    func testFavoritesComeFirstWithinARank() async throws {
        let vault = try await model([Spec(name: "Gitlab"), Spec(name: "Gitea", favorite: true)])
        let found = VaultModel.quickMatches(vault.items, folders: vault.folders, query: "git")
        XCTAssertEqual(names(found).first, "Gitea")
        XCTAssertEqual(Set(names(found)), ["Gitea", "Gitlab"])
    }

    func testArchivedAndDeletedItemsNeverAppearAndLimitApplies() async throws {
        let vault = try await model([Spec(name: "Alpha"), Spec(name: "Archived", archived: true),
                                     Spec(name: "Deleted", deleted: true), Spec(name: "Bravo"), Spec(name: "Charlie")])
        let all = VaultModel.quickMatches(vault.items, folders: vault.folders, query: "")
        XCTAssertEqual(Set(names(all)), ["Alpha", "Bravo", "Charlie"])
        XCTAssertTrue(VaultModel.quickMatches(vault.items, folders: vault.folders, query: "Archived").isEmpty)
        XCTAssertTrue(VaultModel.quickMatches(vault.items, folders: vault.folders, query: "Deleted").isEmpty)
        XCTAssertEqual(VaultModel.quickMatches(vault.items, folders: vault.folders, query: "", limit: 2).count, 2)
    }

    func testAdvancedSearchQuery() async throws {
        let vault = try await model([Spec(name: "GitHub"), Spec(name: "Legit"), Spec(name: "Mail")])
        let found = VaultModel.quickMatches(vault.items, folders: vault.folders, query: ">name:git*")
        XCTAssertEqual(names(found), ["GitHub"])
    }

    // MARK: Keys

    func testKeyTable() throws {
        func action(_ code: UInt16, _ chars: String, _ flags: NSEvent.ModifierFlags = [],
                    caretAtEnd: Bool = true, fields: Bool = false) throws -> QuickAccessModel.Action? {
            QuickAccessKeys.action(for: try key(code, chars, flags), caretAtEnd: caretAtEnd, showingFields: fields)
        }
        let arrow: NSEvent.ModifierFlags = [.numericPad, .function]
        XCTAssertEqual(try action(125, "\u{F701}", arrow), .move(1))
        XCTAssertEqual(try action(126, "\u{F700}", arrow), .move(-1))
        XCTAssertEqual(try action(36, "\r"), .primary)
        XCTAssertEqual(try action(76, "\u{3}"), .primary)
        XCTAssertEqual(try action(53, "\u{1b}"), .close)
        XCTAssertEqual(try action(124, "\u{F703}", arrow), .showFields)
        XCTAssertNil(try action(124, "\u{F703}", arrow, caretAtEnd: false))
        XCTAssertNil(try action(124, "\u{F703}", arrow, fields: true))
        XCTAssertEqual(try action(123, "\u{F702}", arrow, fields: true), .back)
        XCTAssertNil(try action(123, "\u{F702}", arrow))
        XCTAssertEqual(try action(32, "u", .command), .copyUsername)
        XCTAssertEqual(try action(35, "p", .command), .copyPassword)
        XCTAssertEqual(try action(17, "t", .command), .copyCode)
        XCTAssertEqual(try action(31, "o", .command), .openInVault)
        XCTAssertEqual(try action(31, "O", [.command, .shift]), .openWebsite)
        XCTAssertNil(try action(32, "u", .option))
    }

    // MARK: Model

    func testMovementClampsAndCloseDismisses() async throws {
        let vault = try await model([Spec(name: "Alpha"), Spec(name: "Bravo"), Spec(name: "Charlie")])
        let quick = QuickAccessModel(vault: vault)
        var closed = 0
        quick.close = { closed += 1 }
        quick.refresh()
        XCTAssertEqual(quick.results.count, 3)
        let first = try XCTUnwrap(quick.results.first?.id)
        let last = try XCTUnwrap(quick.results.last?.id)
        XCTAssertEqual(quick.selectedID, first)

        await quick.perform(.move(1))
        XCTAssertEqual(quick.selectedID, quick.results[1].id)
        await quick.perform(.move(10))
        XCTAssertEqual(quick.selectedID, last)
        await quick.perform(.move(-10))
        XCTAssertEqual(quick.selectedID, first)

        await quick.perform(.close)
        XCTAssertEqual(closed, 1)

        quick.dropSecrets()
        XCTAssertTrue(quick.results.isEmpty)
        XCTAssertNil(quick.selectedID)
    }

    func testLoggedOutPrimaryOpensTheMainWindow() async throws {
        let vault = try await model([Spec(name: "Alpha")])
        vault.phase = .loggedOut
        let quick = QuickAccessModel(vault: vault)
        var opened: [String?] = []
        var closed = 0
        quick.openInVault = { opened.append($0) }
        quick.close = { closed += 1 }
        await quick.perform(.primary)
        XCTAssertEqual(opened, [nil])
        XCTAssertEqual(closed, 1)
    }

    // MARK: View

    func testHostedViewFiltersAsYouType() async throws {
        let vault = try await model([Spec(name: "Alpha"), Spec(name: "Bravo"), Spec(name: "Charlie")])
        let quick = QuickAccessModel(vault: vault)
        quick.refresh()
        let hosted = HostedWindow(QuickAccessView(model: quick), size: NSSize(width: 688, height: 520))
        defer { hosted.close() }

        var tree = try await hosted.tree(containing: "Alpha")
        for name in ["Alpha", "Bravo", "Charlie"] { XCTAssertTrue(tree.contains(name), "\(name) missing") }
        render(hosted, "quick-access")

        let typed = try await hosted.type("Bra", identifier: "quickAccessSearch")
        XCTAssertTrue(typed)
        tree = try await hosted.tree(without: "Alpha")
        XCTAssertTrue(tree.contains("Bravo"))
        XCTAssertFalse(tree.contains("Alpha"))
    }

    private func render(_ hosted: HostedWindow, _ name: String) {
        guard let directory = ProcessInfo.processInfo.environment["BW_RENDER_DIR"] else { return }
        let host = hosted.host
        host.layoutSubtreeIfNeeded()
        guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
        host.cacheDisplay(in: host.bounds, to: bitmap)
        if let png = bitmap.representation(using: .png, properties: [:]) {
            try? png.write(to: URL(fileURLWithPath: directory).appendingPathComponent("\(name).png"))
        }
    }

    // MARK: Controller

    func testControllerShowsAndHides() async throws {
        let vault = try await model([Spec(name: "Alpha")])
        let settings = AppSettings(defaults: nil, secure: .memory())
        let controller = QuickAccessController(vault: vault, settings: settings) { _ in }
        defer { controller.hide() }

        controller.show()
        XCTAssertTrue(controller.isVisible)

        let panel = controller.panelForTesting
        NSApp.sendEvent(try key(53, "\u{1b}", windowNumber: panel.windowNumber))
        try await waitUntil { !controller.isVisible }
        XCTAssertFalse(controller.isVisible, "Esc closes the bar")

        controller.toggle()
        XCTAssertTrue(controller.isVisible)
        controller.toggle()
        XCTAssertFalse(controller.isVisible)
    }

    func testFooterOffersOnlyKeysTheItemSupports() {
        let none = QuickAccessModel.footer(available: nil, showingFields: false)
        XCTAssertTrue(none.hasPrefix("⌘O "), none)
        XCTAssertFalse(none.contains("⌘T"), none)

        let loginWithoutCode = QuickAccessModel.Available(username: true, password: true, code: false, website: true,
                                                          primary: true, fields: true)
        let footer = QuickAccessModel.footer(available: loginWithoutCode, showingFields: false)
        for key in ["↩ ", "⌘U ", "⌘P ", "→ ", "⇧⌘O ", "⌘O "] { XCTAssertTrue(footer.contains(key), "\(key) in \(footer)") }
        XCTAssertFalse(footer.contains("⌘T"), footer)

        let note = QuickAccessModel.footer(available: .init(primary: true, fields: true), showingFields: false)
        XCTAssertFalse(note.contains("⌘U") || note.contains("⌘P") || note.contains("⇧⌘O"), note)

        XCTAssertTrue(QuickAccessModel.footer(available: nil, showingFields: true).contains("← "))
    }

    // MARK: Against the server

    func testCopiesFromTheBar() async throws {
        let vault = try await VaultFlowTests.signedIn(try VaultFlowTests.account())
        let pasteboard = NSPasteboard.general
        let quick = QuickAccessModel(vault: vault)
        quick.close = {}
        defer { SecureClipboard.clearIfOwned() }

        quick.query = "Seed Login"
        await quick.perform(.primary)
        XCTAssertEqual(pasteboard.string(forType: .string), "Seed-Password-1")
        XCTAssertNotNil(pasteboard.data(forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType")))

        await quick.perform(.copyUsername)
        XCTAssertEqual(pasteboard.string(forType: .string), "seed.user@example.com")

        await quick.perform(.copyCode)
        XCTAssertEqual(pasteboard.string(forType: .string)?.count, 6)
    }

    func testRepromptGatesTheBar() async throws {
        let vault = try await VaultFlowTests.signedIn(try VaultFlowTests.account())
        let original = Reprompt.authenticate
        defer {
            Reprompt.authenticate = original
            SecureClipboard.clearIfOwned()
        }
        let quick = QuickAccessModel(vault: vault)
        quick.close = {}
        quick.query = "Router admin"

        SecureClipboard.copy("sentinel")
        Reprompt.authenticate = { _ in false }
        await quick.perform(.copyUsername)
        XCTAssertEqual(NSPasteboard.general.string(forType: .string), "sentinel")

        Reprompt.authenticate = { _ in true }
        await quick.perform(.copyUsername)
        XCTAssertEqual(NSPasteboard.general.string(forType: .string), "admin")
    }

    func testAvailabilityFollowsTheSelectedItem() async throws {
        let vault = try await VaultFlowTests.signedIn(try VaultFlowTests.account())
        let quick = QuickAccessModel(vault: vault)

        func availability(_ query: String) async throws -> QuickAccessModel.Available {
            quick.query = query
            let deadline = Date().addingTimeInterval(10)
            while quick.available == nil, Date() < deadline { try await Task.sleep(for: .milliseconds(20)) }
            return try XCTUnwrap(quick.available, query)
        }

        let seed = try await availability("Seed Login")
        XCTAssertEqual(seed, .init(username: true, password: true, code: true, website: true, primary: true, fields: true))
        let router = try await availability("Router admin")
        XCTAssertTrue(router.username && router.password && router.website)
        XCTAssertFalse(router.code, "no one-time code key on this item")
        let card = try await availability("Travel Visa")
        XCTAssertFalse(card.username || card.password || card.code || card.website)
        XCTAssertTrue(card.primary)
    }

    func testClosingTheBarSelectsAndDecryptsNothing() async throws {
        let vault = try await model([Spec(name: "Alpha"), Spec(name: "Bravo")])
        let quick = QuickAccessModel(vault: vault)
        quick.isOpen = true
        quick.refresh()
        XCTAssertNotNil(quick.selectedID)
        quick.query = "Br"
        quick.clearOnClose()
        XCTAssertNil(quick.selectedID)
        XCTAssertNil(quick.available)
        XCTAssertTrue(quick.results.isEmpty)
        XCTAssertEqual(quick.query, "")
        try await Task.sleep(for: .milliseconds(300))
        XCTAssertNil(quick.available, "no detail fetch after the bar closed")

        vault.loadForTesting(try snapshot([Spec(name: "Charlie")]))
        quick.vaultChanged(keepSelection: true)
        XCTAssertNil(quick.selectedID, "a closed bar ignores vault changes")
    }

    func testOpenBarRefreshesWhenTheVaultChanges() async throws {
        let vault = try await model([Spec(name: "Alpha"), Spec(name: "Bravo")])
        let quick = QuickAccessModel(vault: vault)
        quick.isOpen = true
        quick.refresh()
        XCTAssertEqual(names(quick.results), ["Alpha", "Bravo"])

        vault.loadForTesting(try snapshot([Spec(name: "Charlie"), Spec(name: "Delta")]))
        quick.vaultChanged(keepSelection: true)
        XCTAssertEqual(names(quick.results), ["Charlie", "Delta"])
        XCTAssertEqual(quick.selectedID, quick.results.first?.id, "a selection that disappeared falls back to the first row")

        let kept = try XCTUnwrap(quick.results.last?.id)
        quick.select(kept)
        quick.vaultChanged(keepSelection: true)
        XCTAssertEqual(quick.selectedID, kept, "a surviving selection is kept")
    }
}
