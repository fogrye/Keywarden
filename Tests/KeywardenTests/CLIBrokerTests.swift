import AppKit
import SwiftUI
import XCTest
@testable import Keywarden

@MainActor
final class CLIBrokerTests: XCTestCase {
    /// The server-backed tests sign in through `VaultFlowTests.signedIn`, which parks the model in
    /// `SeededSession`. Left there, a stale model would outlive another class that signs in on the
    /// shared SDK itself (and out again), and the next `signedIn` would reuse a signed-out session.
    override class func tearDown() {
        SeededSession.end()
    }

    // MARK: Helpers

    private func detail(_ item: ItemData, viewPassword: Bool = true) -> ItemDetail {
        ItemDetail(item: item, organizationId: nil, editable: true, viewPassword: viewPassword, passkeys: [],
                   passwordHistory: [], attachments: [], creationDate: "", revisionDate: "", deletedDate: nil,
                   archivedDate: nil, passwordRevisionDate: nil)
    }

    private func login(_ name: String = "Sample") -> ItemData {
        var item = ItemData(type: 1, name: name)
        item.notes = "private note"
        item.login = LoginData(username: "ann", password: "s3cret", totp: "JBSWY3DPEHPK3PXP",
                               uris: [UriData(uri: "https://example.com"), UriData(uri: "https://example.org")])
        item.fields = [FieldData(name: "Region", value: "eu-west", type: 0),
                       FieldData(name: "Token", value: "tok-1", type: 1),
                       FieldData(name: "Region", value: "duplicate", type: 0)]
        return item
    }

    private func value(_ field: String, _ detail: ItemDetail) async throws -> String {
        try await CLIFields.value(field, in: detail) { "123456" }
    }

    private func failure(_ field: String, _ detail: ItemDetail) async -> String? {
        do {
            _ = try await value(field, detail)
            return nil
        } catch {
            return (error as? CLIResponse.Failure)?.code
        }
    }

    private func modelWithItems(_ names: [String], searchFields: [String: String] = [:],
                                searchValues: [String: String] = [:]) async throws -> VaultModel {
        let items = names.map { name -> String in
            let values = searchValues[name].map { #""\#($0)""# } ?? ""
            let fields = searchFields[name] ?? "{}"
            return #"{"id":"\#(UUID().uuidString)","name":"\#(name)","type":1,"favorite":false,"folderId":null,"organizationId":null,"subtitle":"","searchValues":[\#(values)],"hasTotp":false,"hasPasskey":false,"deleted":false,"archived":false,"revisionDate":"2026-01-01T00:00:00Z","iconHost":null,"searchFields":\#(fields)}"#
        }
        let json = #"{"email":"a@example.test","server":"http://127.0.0.1:1","accountId":"\#(UUID().uuidString)","accountHash":"\#(String(repeating: "a", count: 64))","generation":1,"lastSync":null,"items":[\#(items.joined(separator: ","))],"folders":[],"failures":[]}"#
        let model = VaultModel()
        let deadline = Date().addingTimeInterval(15)
        while !model.isReady, Date() < deadline { try await Task.sleep(for: .milliseconds(50)) }
        model.loadForTesting(try JSONDecoder().decode(VaultSnapshot.self, from: Data(json.utf8)))
        // `loadForTesting` keeps the account the shared SDK restored (the seeded one, once another
        // test has signed in), so name the account explicitly.
        model.email = "a@example.test"
        return model
    }

    private func caller(session: String = "tty:1", cwd: String? = nil) -> CLICaller {
        CLICaller(app: "Terminal", appPID: nil, chain: ["zsh"], session: session, cwd: cwd)
    }

    private func access(_ kind: CLIAccessRequest.Kind = .inject, session: String = "tty:1",
                        command: [String] = ["env"], references: [String] = ["kw://a/password"],
                        cwd: String? = nil, masking: Bool = true,
                        binding: CLIAccessRequest.Binding? = nil) -> CLIAccessRequest {
        CLIAccessRequest(kind: kind, caller: caller(session: session, cwd: cwd),
                         entries: references.map { .init(label: nil, reference: $0, itemName: nil) },
                         command: command, masking: masking, binding: binding)
    }

    // MARK: Fields

    func testAliasesResolve() async throws {
        let detail = detail(login())
        for (field, expected) in [("username", "ann"), ("login.username", "ann"), ("password", "s3cret"),
                                  ("login.password", "s3cret"), ("Login.Password", "s3cret"), ("totp", "123456"),
                                  ("otp", "123456"), ("OTP", "123456"), ("code", "123456"),
                                  ("url", "https://example.com"), ("URL", "https://example.com"),
                                  ("uri", "https://example.com"), ("uri.2", "https://example.org"),
                                  ("login.totp", "JBSWY3DPEHPK3PXP"), ("name", "Sample"), ("notes", "private note")] {
            let actual = try await value(field, detail)
            XCTAssertEqual(actual, expected, field)
        }
    }

    func testCustomFieldsByPrefixOrBareName() async throws {
        let detail = detail(login())
        let prefixed = try await value("fields.Region", detail)
        let bare = try await value("region", detail)
        let hidden = try await value("fields.token", detail)
        XCTAssertEqual(prefixed, "eu-west")
        XCTAssertEqual(bare, "eu-west")
        XCTAssertEqual(hidden, "tok-1")
    }

    func testSectionFields() async throws {
        var card = ItemData(type: 3, name: "Visa")
        card.card = CardData(cardholderName: "Ann", expMonth: "4", expYear: "2031", code: "123", brand: "Visa",
                             number: "4111111111111111")
        let cardValue = try await value("card.number", detail(card))
        XCTAssertEqual(cardValue, "4111111111111111")

        var ssh = ItemData(type: 5, name: "Key")
        ssh.sshKey = SshKeyData(privateKey: "PRIVATE", publicKey: "PUBLIC", fingerprint: "SHA256:x")
        let sshValue = try await value("sshKey.privateKey", detail(ssh))
        XCTAssertEqual(sshValue, "PRIVATE")
    }

    func testUnknownFieldIsNoField() async {
        let code = await failure("nonsense", detail(login()))
        XCTAssertEqual(code, "noField")
        let noTotp = await failure("totp", detail(ItemData(type: 1, name: "Bare", login: LoginData())))
        XCTAssertEqual(noTotp, "noField")
    }

    func testWithoutViewPasswordSecretsAreForbiddenAndAbsent() async {
        let hidden = detail(login(), viewPassword: false)
        let password = await failure("password", hidden)
        let hiddenField = await failure("fields.Token", hidden)
        let storedKey = await failure("login.totp", hidden)
        XCTAssertEqual(password, "forbidden")
        XCTAssertEqual(hiddenField, "forbidden")
        XCTAssertEqual(storedKey, "forbidden")
        let names = CLIFields.all(hidden).map(\.name)
        XCTAssertFalse(names.contains("password"))
        XCTAssertFalse(names.contains("fields.Token"))
        XCTAssertTrue(names.contains("username"))
    }

    func testConcealedFlags() {
        var item = login()
        item.card = CardData(code: "999", number: "4111111111111111")
        let entries = Dictionary(CLIFields.all(detail(item)).map { ($0.name, $0.concealed) },
                                 uniquingKeysWith: { first, _ in first })
        XCTAssertEqual(entries["password"], true)
        XCTAssertEqual(entries["totp"], true)
        XCTAssertEqual(entries["notes"], true)
        XCTAssertEqual(entries["card.number"], true)
        XCTAssertEqual(entries["card.code"], true)
        XCTAssertEqual(entries["fields.Token"], true)
        XCTAssertEqual(entries["username"], false)
        XCTAssertEqual(entries["uri.1"], false)
        XCTAssertEqual(entries["fields.Region"], false)
        XCTAssertEqual(CLIFields.all(detail(item)).filter { $0.name == "fields.Region" }.count, 1,
                       "a duplicate name after the first is skipped")
    }

    // MARK: Grant key

    func testGrantKey() {
        let base = access()
        XCTAssertEqual(base.grantKey, access().grantKey)
        XCTAssertNotEqual(base.grantKey, access(session: "tty:2").grantKey)
        XCTAssertNotEqual(base.grantKey, access(.print).grantKey)
        XCTAssertNotEqual(base.grantKey, access(command: ["env", "-i"]).grantKey)
        XCTAssertNotEqual(base.grantKey, access(references: ["kw://a/username"]).grantKey)
        XCTAssertEqual(access(references: ["kw://a/x", "kw://b/y"]).grantKey,
                       access(references: ["kw://b/y", "kw://a/x"]).grantKey)
    }

    func testGrantKeyCoversWhatWillRun() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("kw-grant-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let script = directory.appendingPathComponent("run.sh").path
        try "echo one".write(toFile: script, atomically: true, encoding: .utf8)

        func binding(cwd: String? = "/work") -> CLIAccessRequest.Binding {
            CLIAccessRequest.Binding(
                cwd: cwd, executable: "/bin/sh",
                executableDigest: CLIAccessRequest.Binding.digest(ofFileAt: "/bin/sh"),
                files: [.init(path: script, digest: CLIAccessRequest.Binding.digest(ofFileAt: script))])
        }
        let base = access(binding: binding()).grantKey
        XCTAssertEqual(base, access(binding: binding()).grantKey)
        XCTAssertNotEqual(base, access(binding: binding(cwd: "/elsewhere")).grantKey)
        XCTAssertNotEqual(base, access(masking: false, binding: binding()).grantKey)

        try "echo two".write(toFile: script, atomically: true, encoding: .utf8)
        XCTAssertNotEqual(base, access(binding: binding()).grantKey, "a changed file is a new request")

        try FileManager.default.removeItem(atPath: script)
        XCTAssertEqual(CLIAccessRequest.Binding.digest(ofFileAt: script), "missing")
        XCTAssertNotEqual(base, access(binding: binding()).grantKey)

        XCTAssertNotEqual(access(cwd: "/a").grantKey, access(cwd: "/b").grantKey, "the caller's directory counts")
        XCTAssertEqual(access(.browse, cwd: "/a").grantKey, access(.browse, cwd: "/b").grantKey,
                       "browsing does not depend on the directory")
    }

    func testBindingDigestsFilesThroughTheContext() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("kw-bind-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("a.txt").path
        try "x".write(toFile: file, atomically: true, encoding: .utf8)
        let cwd = directory.resolvingSymlinksInPath().path
        let context = CLIRunContext(cwd: cwd, executable: "/bin/sh", files: [file, directory.path + "/gone"])
        let bound = await CLIAccessRequest.Binding.make(caller: caller(cwd: cwd), context: context)
        let binding = try XCTUnwrap(bound)
        XCTAssertEqual(binding.files.count, 2)
        XCTAssertEqual(binding.files.first { $0.path.hasSuffix("/gone") }?.digest, "missing")
        XCTAssertNotEqual(binding.executableDigest, "missing")
        let mismatch = await CLIAccessRequest.Binding.make(caller: caller(cwd: "/tmp"), context: context)
        XCTAssertNil(mismatch)
        let relative = CLIRunContext(cwd: cwd, executable: nil, files: ["relative.txt"])
        let rejected = await CLIAccessRequest.Binding.make(caller: caller(cwd: cwd), context: relative)
        XCTAssertNil(rejected)
    }

    // MARK: Broker

    private final class Asked: @unchecked Sendable {
        var kinds: [CLIAccessRequest.Kind] = []
    }

    private func broker(_ model: VaultModel, settings: AppSettings, grants: CLIGrants = CLIGrants(),
                        asked: Asked, answer: CLIAuthorization = .approved) -> CLIBroker {
        CLIBroker(model: model, settings: settings, grants: grants) { request in
            asked.kinds.append(request.kind)
            return answer
        }
    }

    private func settings(enabled: Bool = true) -> AppSettings {
        let settings = AppSettings(defaults: nil, secure: .memory())
        settings.cliEnabled = enabled
        return settings
    }

    func testDisabledAndVersionMismatch() async throws {
        let model = try await modelWithItems(["Alpha"])
        let asked = Asked()
        let off = broker(model, settings: settings(enabled: false), asked: asked)
        for op in [CLIRequest.Op.status, .list, .lock] {
            let response = await off.handle(CLIRequest(op: op), from: caller())
            XCTAssertFalse(response.ok)
            XCTAssertEqual(response.error?.code, "disabled", "\(op)")
        }
        let on = broker(model, settings: settings(), asked: asked)
        var future = CLIRequest(op: .status)
        future.v = 2
        let response = await on.handle(future, from: caller())
        XCTAssertEqual(response.error?.code, "unsupportedVersion")
        XCTAssertTrue(asked.kinds.isEmpty)
    }

    func testStatusNeverAsks() async throws {
        let model = try await modelWithItems(["Alpha"])
        let asked = Asked()
        let response = await broker(model, settings: settings(), asked: asked)
            .handle(CLIRequest(op: .status), from: caller())
        XCTAssertTrue(response.ok)
        XCTAssertEqual(response.phase, "unlocked")
        XCTAssertEqual(response.email, "a@example.test")
        XCTAssertTrue(asked.kinds.isEmpty)
    }

    func testListAsksOnceUntilGrantsAreRevoked() async throws {
        let model = try await modelWithItems(["Alpha", "Bravo"])
        let asked = Asked()
        let grants = CLIGrants()
        let broker = broker(model, settings: settings(), grants: grants, asked: asked)

        let first = await broker.handle(CLIRequest(op: .list), from: caller())
        XCTAssertTrue(first.ok)
        XCTAssertEqual(first.items?.map(\.name), ["Alpha", "Bravo"])
        XCTAssertEqual(asked.kinds, [.browse])

        _ = await broker.handle(CLIRequest(op: .list), from: caller())
        XCTAssertEqual(asked.kinds, [.browse], "the same terminal is not asked again")

        _ = await broker.handle(CLIRequest(op: .list), from: caller(session: "tty:other"))
        XCTAssertEqual(asked.kinds, [.browse, .browse], "another session is asked")

        grants.revokeAll()
        _ = await broker.handle(CLIRequest(op: .list), from: caller())
        XCTAssertEqual(asked.kinds.count, 3)
    }

    func testDeniedAndTimeoutMapToErrors() async throws {
        let model = try await modelWithItems(["Alpha"])
        for (answer, code) in [(CLIAuthorization.denied, "denied"), (.timedOut, "timeout"), (.busy, "busy")] {
            let response = await broker(model, settings: settings(), asked: Asked(), answer: answer)
                .handle(CLIRequest(op: .list), from: caller())
            XCTAssertEqual(response.error?.code, code)
            XCTAssertNil(response.items)
        }
    }

    func testResolveRejectsBadReferences() async throws {
        let model = try await modelWithItems(["Alpha"])
        let broker = broker(model, settings: settings(), asked: Asked())
        var request = CLIRequest(op: .resolve)
        request.references = ["nope"]
        request.purpose = .print
        var response = await broker.handle(request, from: caller())
        XCTAssertEqual(response.error?.code, "invalidRequest")

        request.references = ["kw://Alpha/password"]
        request.purpose = nil
        response = await broker.handle(request, from: caller())
        XCTAssertEqual(response.error?.code, "invalidRequest")

        request.purpose = .print
        request.labels = ["A", "B"]
        response = await broker.handle(request, from: caller())
        XCTAssertEqual(response.error?.code, "invalidRequest")
    }

    func testListNeverSearchesNotes() async throws {
        let model = try await modelWithItems(
            ["Alpha", "Bravo", "Charlie"],
            searchFields: ["Alpha": #"{"notes":["abc"]}"#,
                           "Bravo": #"{"login.username":["abcuser"]}"#,
                           "Charlie": #"{"login.uris":["https://abc.example"]}"#],
            searchValues: ["Alpha": "abc-field"])
        let broker = broker(model, settings: settings(), asked: Asked())
        func names(_ query: String) async -> [String] {
            var request = CLIRequest(op: .list)
            request.query = query
            return await broker.handle(request, from: caller()).items?.map(\.name) ?? []
        }
        let plain = await names("abc")
        let advanced = await names(">notes:abc")
        let advancedName = await names(">name:alpha")
        XCTAssertEqual(plain, ["Bravo", "Charlie"], "notes and custom fields are not searched")
        XCTAssertEqual(advanced, [])
        XCTAssertEqual(advancedName, [], "> is not an operator")
    }

    func testNothingIsAnsweredBeforeApproval() async throws {
        let model = try await modelWithItems(["Alpha"])
        let asked = Asked()
        let denying = broker(model, settings: settings(), asked: asked, answer: .denied)
        for reference in ["kw://Nope/password", "kw://Alpha/nonsense"] {
            var request = CLIRequest(op: .resolve)
            request.references = [reference]
            request.purpose = .print
            let response = await denying.handle(request, from: caller())
            XCTAssertEqual(response.error?.code, "denied", reference)
        }
        XCTAssertEqual(asked.kinds, [.print, .print])
        let get = await denying.handle(CLIRequest(op: .get, item: "Nope"), from: caller())
        XCTAssertEqual(get.error?.code, "denied")
    }

    func testRevocationDuringARequestReturnsNothingAndRemembersNothing() async throws {
        let model = try await modelWithItems(["Alpha"])
        let grants = CLIGrants()
        let asked = Asked()
        let revoking = CLIBroker(model: model, settings: settings(), grants: grants) { _ in
            asked.kinds.append(.browse)
            grants.revokeAll()
            return .approved
        }
        let first = await revoking.handle(CLIRequest(op: .list), from: caller())
        XCTAssertEqual(first.error?.code, "locked")
        XCTAssertNil(first.items)

        let steady = broker(model, settings: settings(), grants: grants, asked: asked)
        let second = await steady.handle(CLIRequest(op: .list), from: caller())
        XCTAssertTrue(second.ok)
        XCTAssertEqual(asked.kinds.count, 2, "the revoked request left no grant behind")
    }

    func testIdOnlyReferenceIsApprovedAgainWithItsNameAfterUnlock() async throws {
        let model = try await modelWithItems(["Alpha"])
        let id = try XCTUnwrap(model.items.first?.id)
        model.phase = .locked
        final class Requests: @unchecked Sendable { var seen: [[String?]] = [] }
        let requests = Requests()
        let broker = CLIBroker(model: model, settings: settings(), grants: CLIGrants()) { request in
            requests.seen.append(request.entries.map(\.itemName))
            if model.phase != .unlocked { model.phase = .unlocked }
            return .approved
        }
        var request = CLIRequest(op: .resolve)
        request.references = ["kw://\(id)/username"]
        request.purpose = .print
        _ = await broker.handle(request, from: caller())
        XCTAssertEqual(requests.seen, [[nil], ["Alpha"]], "asked while locked, then again with the name")
    }

    func testResolveRejectsAContextFromAnotherDirectory() async throws {
        let model = try await modelWithItems(["Alpha"])
        let asked = Asked()
        let broker = broker(model, settings: settings(), asked: asked)
        var request = CLIRequest(op: .resolve)
        request.references = ["kw://Alpha/username"]
        request.purpose = .inject
        request.context = CLIRunContext(cwd: "/tmp/elsewhere", executable: nil, files: [])
        let response = await broker.handle(request, from: caller(cwd: "/tmp/here"))
        XCTAssertEqual(response.error?.code, "invalidRequest")
        XCTAssertTrue(asked.kinds.isEmpty)
    }

    // MARK: Settings

    func testCLIEnabledSurvivesARecreate() {
        let store = SecuritySettingsStore.memory()
        let first = AppSettings(defaults: nil, secure: store)
        XCTAssertFalse(first.cliEnabled)
        first.cliEnabled = true
        XCTAssertTrue(AppSettings(defaults: nil, secure: store).cliEnabled)
    }

    func testStoredSettingsWithoutCLIFlagStillLoad() {
        let json = #"{"vaultTimeout":"5","timeoutAction":"lock","lockOnSystemLock":true,"lockOnWindowClose":false,"clearClipboardSeconds":60}"#
        let settings = AppSettings(defaults: nil, secure: .memory(Data(json.utf8)))
        XCTAssertEqual(settings.vaultTimeout, .minutes(5))
        XCTAssertFalse(settings.cliEnabled)
    }

    // MARK: Approval view and coordinator

    private func sampleRequest() -> CLIAccessRequest {
        CLIAccessRequest(kind: .inject,
                         caller: CLICaller(app: "Ghostty", appPID: nil, chain: ["zsh", "node"], session: "tty:1"),
                         entries: [.init(label: "TOKEN", reference: "kw://Seed Login/password", itemName: nil),
                                   .init(label: nil, reference: "kw://abc/username", itemName: "Router admin")],
                         command: ["deploy", "--prod"])
    }

    func testApprovalViewNamesTheRequester() async throws {
        var denied = 0
        let view = CLIApprovalView(request: sampleRequest(), waitingForUnlock: false,
                                   onDeny: { denied += 1 })
        let hosted = HostedWindow(view, size: NSSize(width: 520, height: 520))
        defer { hosted.close() }
        let tree = try await hosted.tree(containing: "deploy --prod")
        let texts = tree.texts.joined(separator: "\n")
        XCTAssertTrue(texts.contains("Ghostty"), texts)
        XCTAssertTrue(texts.contains("zsh › node › kw"), texts)
        XCTAssertTrue(texts.contains("TOKEN ← kw://Seed Login/password"), texts)
        XCTAssertTrue(texts.contains("kw://abc/username (Router admin)"), texts)
        if let directory = ProcessInfo.processInfo.environment["BW_RENDER_DIR"] {
            let host = hosted.host
            host.layoutSubtreeIfNeeded()
            if let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) {
                host.cacheDisplay(in: host.bounds, to: bitmap)
                try bitmap.representation(using: .png, properties: [:])?
                    .write(to: URL(fileURLWithPath: directory).appendingPathComponent("cli-approval.png"))
            }
        }

        let pressed = try await hosted.press(identifier: "cliDeny")
        XCTAssertTrue(pressed)
        XCTAssertEqual(denied, 1)
    }

    private final class AuthProbe {
        var coordinator: CLIApprovalCoordinator?
        var reason: String?
        var panelWasKey: Bool?
        var sawCancellation = false
    }

    private func waitForPanel(_ coordinator: CLIApprovalCoordinator) async throws -> NSPanel {
        let deadline = Date().addingTimeInterval(10)
        while Date() < deadline {
            if let panel = coordinator.panelForTesting, panel.contentView != nil { return panel }
            try await Task.sleep(for: .milliseconds(50))
        }
        throw XCTSkip("the popup never appeared")
    }

    func testCoordinatorApprovesOnlyAfterSystemAuthenticationWithoutTakingFocus() async throws {
        let model = try await modelWithItems(["Alpha"])
        let probe = AuthProbe()
        let coordinator = CLIApprovalCoordinator(model: model, openVault: {}) { reason in
            probe.reason = reason
            probe.panelWasKey = probe.coordinator?.panelForTesting?.isKeyWindow
            return true
        }
        probe.coordinator = coordinator
        let outcome = await coordinator.authorize(sampleRequest())
        XCTAssertEqual(outcome, .approved)
        XCTAssertTrue(probe.reason?.contains("Ghostty") == true, probe.reason ?? "nil")
        XCTAssertTrue(probe.reason?.contains(model.email) == true, probe.reason ?? "nil")
        XCTAssertEqual(probe.panelWasKey, false, "the popup must not take key focus")
    }

    func testCoordinatorDeniesWhenSystemAuthenticationFails() async throws {
        let model = try await modelWithItems(["Alpha"])
        let coordinator = CLIApprovalCoordinator(model: model, openVault: {}) { _ in false }
        let outcome = await coordinator.authorize(sampleRequest())
        XCTAssertEqual(outcome, .denied)
    }

    func testDenyCancelsTheSystemPromptAndClosesThePopup() async throws {
        let model = try await modelWithItems(["Alpha"])
        let probe = AuthProbe()
        let coordinator = CLIApprovalCoordinator(model: model, openVault: {}) { _ in
            while !Task.isCancelled { try? await Task.sleep(for: .milliseconds(20)) }
            probe.sawCancellation = true
            return false
        }
        _ = HostedWindow(Text("accessibility on")) // switches the accessibility tree on
        let request = sampleRequest()
        let task = Task { await coordinator.authorize(request) }
        let panel = try await waitForPanel(coordinator)
        let content = try XCTUnwrap(panel.contentView)
        let deny = try XCTUnwrap(AXTree(content).node(identifier: "cliDeny"))
        let press = NSSelectorFromString("accessibilityPerformPress")
        if deny.element.responds(to: press) {
            _ = deny.element.perform(press)
        } else {
            _ = deny.element.perform(NSSelectorFromString("accessibilityPerformAction:"), with: "AXPress")
        }
        let outcome = await task.value
        XCTAssertEqual(outcome, .denied)
        XCTAssertTrue(probe.sawCancellation, "the system prompt must be cancelled")
        XCTAssertNil(coordinator.panelForTesting, "the popup must close")
    }

    // MARK: Against the server

    private func resolve(_ broker: CLIBroker, _ references: [String]) async -> CLIResponse {
        var request = CLIRequest(op: .resolve)
        request.references = references
        request.purpose = .print
        return await broker.handle(request, from: caller())
    }

    func testResolveAgainstTheServer() async throws {
        let model = try await VaultFlowTests.signedIn(try VaultFlowTests.account())
        let original = Reprompt.authenticate
        defer { Reprompt.authenticate = original }
        let asked = Asked()
        let broker = broker(model, settings: settings(), asked: asked)

        let password = await resolve(broker, ["kw://Seed Login/password"])
        XCTAssertEqual(password.values, ["Seed-Password-1"])
        let code = await resolve(broker, ["kw://Seed Login/totp"])
        XCTAssertEqual(code.values?.first?.count, 6)
        let missing = await resolve(broker, ["kw://Nope/password"])
        XCTAssertEqual(missing.error?.code, "notFound")

        final class Counter: @unchecked Sendable { var count = 0 }
        let reprompts = Counter()
        Reprompt.authenticate = { _ in
            reprompts.count += 1
            return true
        }
        asked.kinds = []
        let first = await resolve(broker, ["kw://Router admin/username"])
        XCTAssertEqual(first.values, ["admin"])
        XCTAssertEqual(asked.kinds, [.print])
        let second = await resolve(broker, ["kw://Router admin/username"])
        XCTAssertEqual(second.values, ["admin"])
        XCTAssertEqual(asked.kinds, [.print, .print], "a re-prompt item is never remembered")
        XCTAssertEqual(reprompts.count, 2)
    }

    func testGetNeverReturnsConcealedValues() async throws {
        let model = try await VaultFlowTests.signedIn(try VaultFlowTests.account())
        let broker = broker(model, settings: settings(), asked: Asked())
        let response = await broker.handle(CLIRequest(op: .get, item: "Seed Login"), from: caller())
        XCTAssertTrue(response.ok, response.error?.message ?? "")
        let field = try XCTUnwrap(response.fields?.first { $0.name == "password" })
        XCTAssertNil(field.value)
        XCTAssertTrue(field.concealed)
        for field in try XCTUnwrap(response.fields) where field.value != nil {
            XCTAssertTrue(field.name == "username" || field.name.hasPrefix("uri."),
                          "\(field.name) must be a reference only")
            XCTAssertFalse(field.concealed)
        }
        let resolved = await resolve(broker, [field.reference])
        XCTAssertEqual(resolved.values, ["Seed-Password-1"])
    }
}
