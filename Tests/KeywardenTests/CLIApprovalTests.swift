import AppKit
import SwiftUI
import XCTest
@testable import Keywarden

/// The approval popup shows what an untrusted process asked for, so the text must be complete,
/// unambiguous and impossible to disguise.
final class CLIApprovalTests: XCTestCase {
    func testArgumentsAreShellQuoted() {
        XCTAssertEqual(CLIApprovalText.command(["deploy", "--prod", "a/b-c_d.e:f,g=h+i@j%k"]),
                       "deploy --prod a/b-c_d.e:f,g=h+i@j%k")
        XCTAssertEqual(CLIApprovalText.command(["echo", "hello world", "it's", ""]),
                       #"echo 'hello world' 'it'\''s' ''"#)
        XCTAssertEqual(CLIApprovalText.command(["sh", "-c", "curl $URL; rm -rf ~"]),
                       "sh -c 'curl $URL; rm -rf ~'")
    }

    /// An argument that is one word with a space inside must not look like two arguments.
    func testQuotingKeepsArgumentBoundariesVisible() {
        XCTAssertNotEqual(CLIApprovalText.command(["a b"]), CLIApprovalText.command(["a", "b"]))
    }

    func testBidiAndControlCharactersAreSpelledOut() {
        XCTAssertEqual(CLIApprovalText.escape("a\u{202E}b"), "a\\u{202E}b")
        for scalar in [0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F] {
            let text = CLIApprovalText.escape("x\(UnicodeScalar(scalar)!)y")
            XCTAssertEqual(text, "x\\u{\(String(scalar, radix: 16, uppercase: true))}y")
        }
        XCTAssertEqual(CLIApprovalText.escape("one\ntwo\ttab\u{1B}[2J"), "one\\u{A}two\\u{9}tab\\u{1B}[2J")
        XCTAssertEqual(CLIApprovalText.escape("naïve — ✓ 日本語"), "naïve — ✓ 日本語", "Ordinary text stays as written")
    }

    func testCommandEscapesAfterQuoting() {
        let shown = CLIApprovalText.command(["cat", "report\u{202E}fdp.txt"])
        XCTAssertEqual(shown, "cat 'report\\u{202E}fdp.txt'")
        XCTAssertFalse(shown.unicodeScalars.contains { $0.value == 0x202E })
    }

    // MARK: View

    private func request(command: [String], masking: Bool = true,
                         entries: [CLIAccessRequest.Entry] = []) -> CLIAccessRequest {
        var request = CLIAccessRequest(
            kind: .inject,
            caller: CLICaller(app: "Ghostty", appPID: nil, chain: ["zsh"], session: "tty:1"),
            entries: entries, command: command)
        request.masking = masking
        return request
    }

    @MainActor func testLongCommandIsShownInFull() async throws {
        let tail = "END-OF-COMMAND"
        let argument = String(repeating: "x", count: 400) + tail
        let view = CLIApprovalView(request: request(command: ["run", argument]),
                                   waitingForUnlock: false, onDeny: {})
        let hosted = HostedWindow(view, size: NSSize(width: 520, height: 520))
        defer { hosted.close() }
        let tree = try await hosted.tree(containing: tail)
        XCTAssertTrue(tree.texts.contains { $0.contains("run " + argument) }, "The command must not be truncated")
    }

    @MainActor func testUnmaskedRunSaysValuesCanAppearInOutput() async throws {
        for (masking, expected) in [(true, "are hidden in its output"), (false, "can appear in its output")] {
            let view = CLIApprovalView(request: request(command: ["env"], masking: masking),
                                       waitingForUnlock: false, onDeny: {})
            let hosted = HostedWindow(view, size: NSSize(width: 520, height: 520))
            defer { hosted.close() }
            let tree = try await hosted.tree(containing: "Ghostty")
            let texts = tree.texts.joined(separator: "\n")
            XCTAssertTrue(texts.contains(expected), "masking \(masking): \(texts)")
        }
    }

    @MainActor func testIdOnlyReferencesAreFlaggedWhileLocked() async throws {
        let entries: [CLIAccessRequest.Entry] = [.init(label: nil, reference: "kw://abc/password", itemName: nil)]
        for (locked, expected) in [(true, true), (false, false)] {
            let view = CLIApprovalView(request: request(command: ["env"], entries: entries),
                                       waitingForUnlock: false, vaultLocked: locked, onDeny: {})
            let hosted = HostedWindow(view, size: NSSize(width: 520, height: 520))
            defer { hosted.close() }
            let tree = try await hosted.tree(containing: "Ghostty")
            let line = tree.texts.first { $0.contains("kw://abc/password") } ?? ""
            XCTAssertEqual(line.contains("(name shown after unlock)"), expected, "locked \(locked): \(line)")
        }
    }
}
