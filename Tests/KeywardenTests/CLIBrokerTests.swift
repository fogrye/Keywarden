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

    private func modelWithItems(_ names: [String]) async throws -> VaultModel {
        let items = names.map { name in
            #"{"id":"\#(UUID().uuidString)","name":"\#(name)","type":1,"favorite":false,"folderId":null,"organizationId":null,"subtitle":"","searchValues":[],"hasTotp":false,"hasPasskey":false,"deleted":false,"archived":false,"revisionDate":"2026-01-01T00:00:00Z","iconHost":null}"#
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

    private func caller(session: String = "tty:1") -> CLICaller {
        CLICaller(app: "Terminal", appPID: nil, chain: ["zsh"], session: session)
    }

    private func access(_ kind: CLIAccessRequest.Kind = .inject, session: String = "tty:1",
                        command: [String] = ["env"], references: [String] = ["kw://a/password"]) -> CLIAccessRequest {
        CLIAccessRequest(kind: kind, caller: caller(session: session),
                         entries: references.map { .init(label: nil, reference: $0, itemName: nil) }, command: command)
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
        let view = CLIApprovalView(request: sampleRequest(), needsClick: true, waitingForUnlock: false,
                                   onApprove: {}, onDeny: { denied += 1 })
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

    func testCoordinatorWaitsForAClickWithoutTakingFocus() async throws {
        let model = try await modelWithItems(["Alpha"])
        model.biometricEnabled = false
        let coordinator = CLIApprovalCoordinator(model: model) {}
        _ = HostedWindow(Text("accessibility on")) // switches the accessibility tree on
        let request = sampleRequest()
        let task = Task { await coordinator.authorize(request) }

        let deadline = Date().addingTimeInterval(10)
        var approve: AXTree.Node?
        var panel: NSPanel?
        while approve == nil, Date() < deadline {
            try await Task.sleep(for: .milliseconds(100))
            guard let shown = coordinator.panelForTesting, let content = shown.contentView else { continue }
            panel = shown
            approve = AXTree(content).node(identifier: "cliApprove")
        }
        let shown = try XCTUnwrap(panel, "the popup never appeared")
        XCTAssertFalse(shown.isKeyWindow, "the popup must not take key focus")
        let button = try XCTUnwrap(approve)
        let press = NSSelectorFromString("accessibilityPerformPress")
        if button.element.responds(to: press) {
            _ = button.element.perform(press)
        } else {
            _ = button.element.perform(NSSelectorFromString("accessibilityPerformAction:"), with: "AXPress")
        }
        let outcome = await task.value
        XCTAssertEqual(outcome, .approved)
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
        let resolved = await resolve(broker, [field.reference])
        XCTAssertEqual(resolved.values, ["Seed-Password-1"])
    }
}
