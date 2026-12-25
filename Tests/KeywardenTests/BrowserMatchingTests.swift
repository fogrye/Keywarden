import Foundation
import Security
import XCTest
@testable import Keywarden

/// Which browser may launch the helper, decided from its arguments and recorded pins.
final class BrowserMatchingTests: XCTestCase {
    private let home = URL(fileURLWithPath: "/Users/tester")
    private let helper = "/Applications/Keywarden.app/Contents/Helpers/keywarden-native-host"

    private func ids(_ arguments: [String], pins: [String: String] = [:]) -> [String] {
        BrowserRegistry.candidates(arguments: arguments, home: home, pins: pins).map(\.browser.id)
    }

    /// The app keeps knowing its own team after an update replaces its bundle on disk, when the
    /// running code no longer matches the disk; the answer is read once and stays the signer's.
    func testCurrentTeamIsTheSignersAndStaysSo() throws {
        let team: String
        do { team = try PeerIdentity.currentTeam() } catch { throw XCTSkip("Unsigned build: \(error)") }
        var code: SecStaticCode?
        var information: CFDictionary?
        XCTAssertEqual(SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, [], &code), errSecSuccess)
        XCTAssertEqual(SecCodeCopySigningInformation(try XCTUnwrap(code), SecCSFlags(rawValue: kSecCSSigningInformation),
                                                     &information), errSecSuccess)
        let signed = (information as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
        XCTAssertEqual(team, signed)
        XCTAssertEqual(try PeerIdentity.currentTeam(), team)
    }

    func testFirefoxFamilyIsMatchedByManifestPathIgnoringCase() {
        let firefox = "/Users/tester/Library/Application Support/Mozilla/NativeMessagingHosts/com.8bit.bitwarden.json"
        // Zen and Ladybird launch through Mozilla's shared registration (seen on real installs).
        XCTAssertEqual(ids([helper, firefox, BrowserRegistry.firefoxExtensionID]), ["firefox", "zen", "ladybird"])
        // The folder on disk is "zen"; Bitwarden writes "Zen"; the filesystem treats them alike.
        let zen = "/Users/tester/Library/Application Support/Zen/NativeMessagingHosts/com.8bit.bitwarden.json"
        XCTAssertEqual(ids([helper, zen, BrowserRegistry.firefoxExtensionID]), ["zen"])
        let ladybird = "/Users/tester/Library/Application Support/Ladybird/NativeMessagingHosts/com.8bit.bitwarden.json"
        XCTAssertEqual(ids([helper, ladybird, BrowserRegistry.firefoxExtensionID]), ["ladybird"])
    }

    func testFirefoxFormRejectsOtherExtensionsAndManifests() {
        let firefox = "/Users/tester/Library/Application Support/Mozilla/NativeMessagingHosts/com.8bit.bitwarden.json"
        XCTAssertEqual(ids([helper, firefox, "{another-extension}"]), [])
        XCTAssertEqual(ids([helper, "/tmp/com.8bit.bitwarden.json", BrowserRegistry.firefoxExtensionID]), [])
        XCTAssertEqual(ids([helper]), [])
        XCTAssertEqual(ids([helper, firefox]), [])
    }

    func testChromiumFamilyNeedsARecordedPin() {
        let origin = "chrome-extension://nngceckbapebfimnlniiiahkandclblb/"
        XCTAssertEqual(ids([helper, origin]), [], "No built-in trust for untested Chromium browsers")
        let pin = BrowserRegistry.teamRequirement("EQHXZ8M8AV")
        XCTAssertEqual(ids([helper, origin], pins: ["chrome": pin]), ["chrome"])
        XCTAssertEqual(ids([helper, "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"], pins: ["chrome": pin]), [])
        let candidates = BrowserRegistry.candidates(arguments: [helper, origin], home: home, pins: ["chrome": pin])
        XCTAssertEqual(candidates.first?.requirements, [pin])
    }

    func testEveryBuiltInRequirementCompiles() {
        for browser in BrowserRegistry.all {
            for text in browser.builtInRequirements {
                var requirement: SecRequirement?
                XCTAssertEqual(SecRequirementCreateWithString(text as CFString, [], &requirement), errSecSuccess, text)
            }
        }
    }

    /// Ladybird's other processes, such as its page renderers, are signed by the same team but
    /// never launch hosts.
    func testOnlyLadybirdsHubMayLaunchTheHelper() throws {
        let executables = "/Applications/Ladybird.app/Contents/MacOS"
        guard FileManager.default.fileExists(atPath: executables + "/ladybird-hub") else {
            throw XCTSkip("Ladybird isn't installed")
        }
        let requirements = try XCTUnwrap(BrowserRegistry.browser("ladybird")).builtInRequirements
        for (name, accepted) in [("ladybird-hub", true), ("ladybird-render", false)] {
            var code: SecStaticCode?
            XCTAssertEqual(SecStaticCodeCreateWithPath(URL(fileURLWithPath: "\(executables)/\(name)") as CFURL, [], &code),
                           errSecSuccess)
            let satisfied = try requirements.contains { text in
                var requirement: SecRequirement?
                XCTAssertEqual(SecRequirementCreateWithString(text as CFString, [], &requirement), errSecSuccess)
                return SecStaticCodeCheckValidity(try XCTUnwrap(code), [], requirement) == errSecSuccess
            }
            XCTAssertEqual(satisfied, accepted, name)
        }
    }

    func testInstalledBrowsersSatisfyTheirRequirements() throws {
        for (id, path) in [("firefox", "/Applications/Firefox.app"), ("zen", "/Applications/Zen.app")] {
            guard FileManager.default.fileExists(atPath: path) else { continue }
            let browser = try XCTUnwrap(BrowserRegistry.browser(id))
            var code: SecStaticCode?
            XCTAssertEqual(SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code), errSecSuccess)
            let satisfied = browser.builtInRequirements.contains { text in
                var requirement: SecRequirement?
                guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
                      let requirement, let code else { return false }
                return SecStaticCodeCheckValidity(code, [], requirement) == errSecSuccess
            }
            XCTAssertTrue(satisfied, "\(path) must satisfy its built-in requirement")
            XCTAssertNotNil(PeerIdentity.browserPin(at: URL(fileURLWithPath: path)), "\(path) must be pinnable")
        }
    }

    func testUnsignedAppsCannotBePinned() throws {
        let app = FileManager.default.temporaryDirectory.appendingPathComponent("Unsigned-\(UUID().uuidString).app")
        try FileManager.default.createDirectory(at: app.appendingPathComponent("Contents/MacOS"),
                                                withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: app) }
        try Data("#!/bin/sh\n".utf8).write(to: app.appendingPathComponent("Contents/MacOS/unsigned"))
        XCTAssertNil(PeerIdentity.browserPin(at: app))
    }

    func testPinsAreIgnoredUnlessPrivate() throws {
        let home = FileManager.default.temporaryDirectory.appendingPathComponent("pins-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: home) }
        let pin = BrowserRegistry.teamRequirement("EQHXZ8M8AV")
        try BrowserPins.save(["chrome": pin, "not-a-browser": "x"], home: home)
        XCTAssertEqual(BrowserPins.load(home: home), ["chrome": pin])
        try FileManager.default.setAttributes([.posixPermissions: 0o644],
                                              ofItemAtPath: BrowserPins.fileURL(home: home).path)
        XCTAssertEqual(BrowserPins.load(home: home), [:], "A world-readable pin file is not trusted")
    }
}
