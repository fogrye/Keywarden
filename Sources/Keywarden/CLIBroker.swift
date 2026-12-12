import CryptoKit
import Foundation

/// What a `kw` caller asks for, as the approval popup shows it and as approvals are remembered.
struct CLIAccessRequest: Equatable, Sendable {
    enum Kind: String, Sendable { case unlock, browse, print, inject }
    struct Entry: Equatable, Sendable {
        var label: String?
        var reference: String
        var itemName: String?
    }

    var kind: Kind
    var caller: CLICaller
    var entries: [Entry]
    var command: [String]
    /// SHA-256 hex of the JSON array [session, kind, command, sorted references]. Display-only
    /// fields (labels, item names) are not part of it.
    var grantKey: String

    /// Computes `grantKey` from the other fields.
    init(kind: Kind, caller: CLICaller, entries: [Entry], command: [String]) {
        self.init(kind: kind, caller: caller, entries: entries, command: command,
                  grantKey: Self.makeGrantKey(session: caller.session, kind: kind, command: command,
                                              references: entries.map(\.reference)))
    }

    init(kind: Kind, caller: CLICaller, entries: [Entry], command: [String], grantKey: String) {
        self.kind = kind
        self.caller = caller
        self.entries = entries
        self.command = command
        self.grantKey = grantKey
    }

    private struct Key: Encodable {
        let session: String
        let kind: String
        let command: [String]
        let references: [String]

        func encode(to encoder: any Encoder) throws {
            var container = encoder.unkeyedContainer()
            try container.encode(session)
            try container.encode(kind)
            try container.encode(command)
            try container.encode(references)
        }
    }

    static func makeGrantKey(session: String, kind: Kind, command: [String], references: [String]) -> String {
        let key = Key(session: session, kind: kind.rawValue, command: command, references: references.sorted())
        // Encoding strings cannot fail; were it to, a random key never matches a remembered grant.
        let data = (try? JSONEncoder().encode(key)) ?? Data(UUID().uuidString.utf8)
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

enum CLIAuthorization: Equatable, Sendable { case approved, denied, timedOut, busy }

/// Approvals remembered in memory only, until the vault locks, signs out, or the CLI is switched off.
@MainActor
final class CLIGrants {
    private var keys: Set<String> = []

    func contains(_ request: CLIAccessRequest) -> Bool { keys.contains(request.grantKey) }
    func remember(_ request: CLIAccessRequest) { keys.insert(request.grantKey) }
    func revokeAll() { keys.removeAll() }
}

/// Answers `kw` requests from the vault model, asking `authorize` whenever policy requires.
@MainActor
final class CLIBroker {
    private let model: VaultModel
    private let settings: AppSettings
    private let grants: CLIGrants
    private let authorize: @MainActor (CLIAccessRequest) async -> CLIAuthorization

    init(model: VaultModel, settings: AppSettings, grants: CLIGrants,
         authorize: @escaping @MainActor (CLIAccessRequest) async -> CLIAuthorization) {
        self.model = model
        self.settings = settings
        self.grants = grants
        self.authorize = authorize
    }

    func handle(_ request: CLIRequest, from caller: CLICaller) async -> CLIResponse {
        guard request.v == CLIProtocol.version else { return Self.failed(.unsupportedVersion) }
        guard settings.cliEnabled else { return Self.failed(.disabled) }
        switch request.op {
        case .status: return status()
        case .lock:
            await model.lock()
            return CLIResponse(ok: true)
        case .unlock: return await unlock(caller)
        case .list: return await list(request, caller)
        case .get: return await get(request, caller)
        case .resolve: return await resolve(request, caller)
        }
    }

    // MARK: Operations

    private func status() -> CLIResponse {
        let phase = switch model.phase {
        case .loggedOut: "loggedOut"
        case .unlocked: "unlocked"
        case .locked, .loading: "locked"
        }
        return CLIResponse(ok: true, phase: phase, email: model.email, server: model.server)
    }

    private func unlock(_ caller: CLICaller) async -> CLIResponse {
        switch model.phase {
        case .unlocked: return CLIResponse(ok: true)
        case .loggedOut: return Self.failed(.loggedOut)
        case .locked, .loading:
            let access = CLIAccessRequest(kind: .unlock, caller: caller, entries: [], command: [])
            if let failure = Self.failure(of: await authorize(access)) { return Self.failed(failure) }
            return model.phase == .unlocked ? CLIResponse(ok: true) : Self.failed(.locked)
        }
    }

    private func list(_ request: CLIRequest, _ caller: CLICaller) async -> CLIResponse {
        let access = CLIAccessRequest(kind: .browse, caller: caller, entries: [], command: [])
        return await guarded(access) {
            let matches = VaultModel.quickMatches(model.items, folders: model.folders,
                                                  query: request.query ?? "", limit: .max)
            let folders = Dictionary(model.folders.map { ($0.id, $0.name) }) { first, _ in first }
            let items = matches.map { item in
                Self.summary(item, folder: item.folderId.flatMap { folders[$0] })
            }
            return .done(CLIResponse(ok: true, items: items))
        }
    }

    private func get(_ request: CLIRequest, _ caller: CLICaller) async -> CLIResponse {
        guard let key = request.item, !key.isEmpty else { return Self.failed(.invalidRequest) }
        let access = CLIAccessRequest(kind: .browse, caller: caller, entries: [], command: [])
        return await guarded(access) {
            let match: Match
            switch find(key) {
            case .success(let found): match = found
            case .failure(let failure): return .failure(failure)
            }
            guard let detail = try? await SDKClient.shared.item(id: match.item.id) else { return .failure(unreadable()) }
            // Values the vault hides, and everything on an item that asks to re-confirm, stay out.
            let fields = CLIFields.all(detail).map { entry in
                CLIResponse.Field(name: entry.name,
                                  reference: SecretReference.make(itemID: match.item.id, field: entry.name),
                                  value: (entry.concealed || detail.item.reprompt) ? nil : entry.value,
                                  concealed: entry.concealed)
            }
            let item = Self.summary(match.item, folder: model.folderName(match.item.folderId))
            return .done(CLIResponse(ok: true, item: item, fields: fields))
        }
    }

    private func resolve(_ request: CLIRequest, _ caller: CLICaller) async -> CLIResponse {
        guard let references = request.references, !references.isEmpty, let purpose = request.purpose,
              request.labels == nil || request.labels?.count == references.count else {
            return Self.failed(.invalidRequest)
        }
        var parsed: [SecretReference] = []
        for text in references {
            guard let reference = SecretReference(text) else { return Self.failed(.invalidRequest) }
            parsed.append(reference)
        }
        let labels = request.labels
        let entries = references.enumerated().map {
            CLIAccessRequest.Entry(label: labels?[$0.offset], reference: $0.element, itemName: nil)
        }
        let access = CLIAccessRequest(kind: purpose == .inject ? .inject : .print, caller: caller,
                                      entries: entries, command: request.command ?? [])
        return await guarded(access) {
            var details: [String: ItemDetail] = [:]
            var reprompts: [String] = []
            var names: [Int: String] = [:]
            var values: [String] = []
            for (index, reference) in parsed.enumerated() {
                let match: Match
                switch find(reference.item) {
                case .success(let found): match = found
                case .failure(let failure): return .failure(failure)
                }
                let id = match.item.id
                let detail: ItemDetail
                if let known = details[id] {
                    detail = known
                } else {
                    guard let fetched = try? await SDKClient.shared.item(id: id) else { return .failure(unreadable()) }
                    details[id] = fetched
                    if fetched.item.reprompt { reprompts.append(match.item.name) }
                    detail = fetched
                }
                if match.byID { names[index] = match.item.name }
                do throws(CLIResponse.Failure) {
                    values.append(try await CLIFields.value(reference.field, in: detail) {
                        try await self.model.totpCode(id).code
                    })
                } catch {
                    return .failure(error)
                }
            }
            return .done(CLIResponse(ok: true, values: values), reprompts: reprompts, names: names)
        }
    }

    // MARK: Approval flow

    private enum Production {
        case failure(CLIResponse.Failure)
        /// `reprompts` names the items that ask to re-confirm; `names` maps an entry index to the
        /// name of the item its reference gave by id.
        case done(CLIResponse, reprompts: [String] = [], names: [Int: String] = [:])
    }

    /// The flow shared by browsing, printing and injecting: sign-in check, approval (before the
    /// vault is unlocked, or when no remembered approval covers the request), re-prompts for items
    /// that ask for them, and a last look at the vault before anything leaves.
    private func guarded(_ request: CLIAccessRequest, produce: () async -> Production) async -> CLIResponse {
        var request = request
        if model.phase == .loggedOut { return Self.failed(.loggedOut) }
        var approved = false
        if model.phase != .unlocked {
            if let failure = Self.failure(of: await authorize(request)) { return Self.failed(failure) }
            approved = true
            guard model.phase == .unlocked else { return Self.failed(.locked) }
        }

        let response: CLIResponse
        let reprompts: [String]
        switch await produce() {
        case .failure(let failure):
            return Self.failed(failure)
        case .done(let produced, let items, let names):
            response = produced
            reprompts = items
            for (index, name) in names where request.entries.indices.contains(index) {
                request.entries[index].itemName = name
            }
        }

        if !approved, !reprompts.isEmpty || !grants.contains(request) {
            if let failure = Self.failure(of: await authorize(request)) { return Self.failed(failure) }
        }
        for name in reprompts {
            guard await Reprompt.authenticate(name) else { return Self.failed(.denied) }
        }
        // Whatever happened while waiting, nothing is returned from a vault that has locked or from
        // a command line that has been switched off since.
        guard settings.cliEnabled else { return Self.failed(.disabled) }
        guard model.phase == .unlocked else { return Self.failed(.locked) }
        if reprompts.isEmpty { grants.remember(request) }
        return response
    }

    private static func failure(of authorization: CLIAuthorization) -> CLIResponse.Failure? {
        switch authorization {
        case .approved: nil
        case .denied: .denied
        case .timedOut: .timeout
        case .busy: .busy
        }
    }

    private static func failed(_ failure: CLIResponse.Failure) -> CLIResponse {
        CLIResponse(ok: false, error: failure)
    }

    // MARK: Items

    private struct Match {
        let item: VaultItemSummary
        let byID: Bool
    }

    /// An id wins; otherwise the live items named `key`, ignoring case.
    private func find(_ key: String) -> Result<Match, CLIResponse.Failure> {
        if let item = model.items.first(where: { !$0.deleted && $0.id.caseInsensitiveCompare(key) == .orderedSame }) {
            return .success(Match(item: item, byID: true))
        }
        let named = model.items.filter {
            !$0.deleted && !$0.archived && $0.name.caseInsensitiveCompare(key) == .orderedSame
        }
        switch named.count {
        case 0: return .failure(.notFound(key))
        case 1: return .success(Match(item: named[0], byID: false))
        default: return .failure(.ambiguous(key, ids: named.map(\.id)))
        }
    }

    private static func summary(_ item: VaultItemSummary, folder: String?) -> CLIResponse.Item {
        CLIResponse.Item(id: item.id, name: item.name, type: String(describing: item.kind),
                         subtitle: item.subtitle, folder: folder)
    }

    /// A read from the vault failed: the vault locking underneath is the usual reason.
    private func unreadable() -> CLIResponse.Failure {
        model.phase == .unlocked
            ? CLIResponse.Failure(code: "unreadable", message: "Keywarden could not read the item.")
            : .locked
    }
}
