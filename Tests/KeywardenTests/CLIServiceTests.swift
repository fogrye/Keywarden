import Foundation
import XCTest
@testable import Keywarden

@MainActor
final class CLIServiceTests: XCTestCase {
    private final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var callers: [CLICaller] = []
        func add(_ caller: CLICaller) { lock.withLock { callers.append(caller) } }
        var all: [CLICaller] { lock.withLock { callers } }
    }

    func testAnUnsignedPeerGetsEOFAndNoHandler() async throws {
        let id = UUID().uuidString
        let listener = try NativeSocketListener(socket: "cli-test-\(id).sock", lock: "cli-test-\(id).lock")
        let team = (try? PeerIdentity.currentTeam()) ?? "TESTTEAM"
        let called = Recorder()
        let service = CLIService(listener: listener, team: team) { _, caller in
            called.add(caller)
            return CLIResponse(ok: true)
        }
        service.start()
        defer { service.stop() }

        let path = NativeFrames.directory + "/cli-test-\(id).sock"
        let reply: Data? = try await Task.detached {
            let fd = try NativeFrames.connect(to: path)
            defer { close(fd) }
            var timeout = timeval(tv_sec: 5, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            try? NativeFrames.writeFrame(fd, JSONEncoder().encode(CLIRequest(op: .status)))
            return try NativeFrames.readFrame(fd)
        }.value
        XCTAssertNil(reply, "an unverified peer is closed without a reply")
        XCTAssertTrue(called.all.isEmpty)
    }

    private struct Run {
        var status: Int32
        var output: String
    }

    private func run(_ executable: URL, _ arguments: [String]) async throws -> Run {
        try await withCheckedThrowingContinuation { continuation in
            let process = Process()
            process.executableURL = executable
            process.arguments = arguments
            let pipe = Pipe()
            process.standardOutput = pipe
            process.standardError = pipe
            process.terminationHandler = { process in
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                continuation.resume(returning: Run(status: process.terminationStatus,
                                                   output: String(decoding: data, as: UTF8.self)))
            }
            do { try process.run() } catch { continuation.resume(throwing: error) }
        }
    }

    func testTheRealKwTalksToTheService() async throws {
        let team: String
        do { team = try PeerIdentity.currentTeam() } catch { throw XCTSkip("Unsigned build: \(error)") }
        let kw = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/kw")
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: kw.path), "kw is not embedded in this host")

        let model = VaultModel()
        let deadline = Date().addingTimeInterval(15)
        while !model.isReady, Date() < deadline { try await Task.sleep(for: .milliseconds(50)) }
        let item = #"{"id":"\#(UUID().uuidString)","name":"Cli Visible","type":1,"favorite":false,"folderId":null,"organizationId":null,"subtitle":"","searchValues":[],"hasTotp":false,"hasPasskey":false,"deleted":false,"archived":false,"revisionDate":"2026-01-01T00:00:00Z","iconHost":null}"#
        let json = #"{"email":"a@example.test","server":"http://127.0.0.1:1","accountId":"\#(UUID().uuidString)","accountHash":"\#(String(repeating: "a", count: 64))","generation":1,"lastSync":null,"items":[\#(item)],"folders":[],"failures":[]}"#
        model.loadForTesting(try JSONDecoder().decode(VaultSnapshot.self, from: Data(json.utf8)))
        model.email = "a@example.test" // the shared SDK may have restored another account

        let settings = AppSettings(defaults: nil, secure: .memory())
        settings.cliEnabled = true
        let broker = CLIBroker(model: model, settings: settings, grants: CLIGrants()) { _ in .approved }
        let listener: NativeSocketListener
        do {
            listener = try NativeSocketListener(socket: "cli.sock", lock: "cli.lock")
        } catch TransportFailure.unavailable {
            // `kw` always connects to cli.sock; a running Keywarden (often relaunched by a browser) owns it.
            throw XCTSkip("Another Keywarden is serving cli.sock; quit it to run this test")
        }
        let recorder = Recorder()
        let service = CLIService(listener: listener, team: team) { request, caller in
            recorder.add(caller)
            return await broker.handle(request, from: caller)
        }
        service.start()
        defer { service.stop() }

        let status = try await run(kw, ["status", "--json"])
        if status.status == 4 { throw XCTSkip("The hosted app's signature does not satisfy kw: \(status.output)") }
        XCTAssertEqual(status.status, 0, status.output)
        XCTAssertTrue(status.output.contains("\"phase\" : \"unlocked\""), status.output)
        XCTAssertTrue(status.output.contains("\"email\" : \"a@example.test\""), status.output)

        let list = try await run(kw, ["list"])
        XCTAssertEqual(list.status, 0, list.output)
        XCTAssertTrue(list.output.contains("Cli Visible"), list.output)

        // Both requests reached the broker through the verified socket.
        let callers = recorder.all
        XCTAssertEqual(callers.count, 2)
        let caller = try XCTUnwrap(callers.last)
        XCTAssertFalse(caller.app.isEmpty)
        if caller.session.hasPrefix("proc:") {
            XCTAssertTrue(caller.session.hasPrefix("proc:\(getpid()):"), "kw was started by this process: \(caller.session)")
        }
    }
}
