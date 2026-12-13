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

    /// What will run, as the app verified it: the caller's working directory from the kernel and
    /// digests of the executable and the files named on the command line, read by the app itself.
    struct Binding: Equatable, Sendable {
        struct File: Equatable, Sendable {
            var path: String
            var digest: String
        }

        /// The digest of a file that is gone, unreadable or not a regular file.
        static let missing = "missing"
        static let maximumFiles = 64

        var cwd: String?
        var executable: String?
        var executableDigest: String?
        /// Sorted by path.
        var files: [File]

        init(cwd: String?, executable: String? = nil, executableDigest: String? = nil, files: [File] = []) {
            self.cwd = cwd
            self.executable = executable
            self.executableDigest = executableDigest
            self.files = files
        }

        /// Verifies `context` against the kernel's view of `caller` and digests what it names.
        /// Nil when the context can't be trusted: another working directory than the caller's,
        /// a relative path, or too many files. Without a context only the caller's directory counts.
        static func make(caller: CLICaller, context: CLIRunContext?) async -> Binding? {
            guard let context else { return Binding(cwd: caller.cwd) }
            guard let cwd = caller.cwd, sameDirectory(cwd, context.cwd) else { return nil }
            let paths = [context.executable].compactMap { $0 } + context.files
            guard paths.allSatisfy({ $0.hasPrefix("/") }), context.files.count <= maximumFiles else { return nil }
            return await Task.detached {
                Binding(cwd: cwd,
                        executable: context.executable,
                        executableDigest: context.executable.map(digest(ofFileAt:)),
                        files: Set(context.files).sorted().map { File(path: $0, digest: digest(ofFileAt: $0)) })
            }.value
        }

        private static func sameDirectory(_ lhs: String, _ rhs: String) -> Bool {
            func real(_ path: String) -> String { URL(fileURLWithPath: path).resolvingSymlinksInPath().path }
            return lhs == rhs || real(lhs) == real(rhs)
        }

        /// SHA-256 hex of a regular file's contents, or `missing`.
        nonisolated static func digest(ofFileAt path: String) -> String {
            // O_NONBLOCK: a FIFO named on the command line must not hang the broker.
            let descriptor = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
            guard descriptor >= 0 else { return missing }
            defer { close(descriptor) }
            var info = Darwin.stat()
            guard fstat(descriptor, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return missing }
            var hasher = SHA256()
            var buffer = [UInt8](repeating: 0, count: 1 << 20)
            let size = buffer.count
            while true {
                let count = read(descriptor, &buffer, size)
                if count < 0 { return missing }
                if count == 0 { break }
                hasher.update(data: buffer[0..<count])
            }
            return hasher.finalize().map { String(format: "%02x", $0) }.joined()
        }
    }

    var kind: Kind
    var caller: CLICaller
    var entries: [Entry]
    /// The argv to run, without any `--no-masking` marker.
    var command: [String]
    /// Whether the command's output is masked.
    var masking: Bool
    var binding: Binding
    /// SHA-256 hex of the JSON array [session, kind, command, sorted references, masking, and the
    /// binding]. Display-only fields (labels, item names) are not part of it.
    var grantKey: String

    /// Computes `grantKey` from the other fields. Without a `binding`, printing and injecting
    /// key on the caller's working directory; other kinds on nothing beyond the session.
    init(kind: Kind, caller: CLICaller, entries: [Entry], command: [String], masking: Bool = true,
         binding: Binding? = nil) {
        let binding = binding ?? Binding(cwd: kind == .print || kind == .inject ? caller.cwd : nil)
        self.kind = kind
        self.caller = caller
        self.entries = entries
        self.command = command
        self.masking = masking
        self.binding = binding
        self.grantKey = Self.makeGrantKey(session: caller.session, kind: kind, command: command,
                                          references: entries.map(\.reference), masking: masking,
                                          binding: binding)
    }

    private struct Key: Encodable {
        let session: String
        let kind: String
        let command: [String]
        let references: [String]
        let masking: Bool
        let binding: Binding

        func encode(to encoder: any Encoder) throws {
            var container = encoder.unkeyedContainer()
            try container.encode(session)
            try container.encode(kind)
            try container.encode(command)
            try container.encode(references)
            try container.encode(masking)
            try container.encode(binding.cwd)
            try container.encode(binding.executable)
            try container.encode(binding.executableDigest)
            try container.encode(binding.files.map { [$0.path, $0.digest] })
        }
    }

    static func makeGrantKey(session: String, kind: Kind, command: [String], references: [String],
                             masking: Bool, binding: Binding) -> String {
        let key = Key(session: session, kind: kind.rawValue, command: command, references: references.sorted(),
                      masking: masking, binding: binding)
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
    /// Counts the revocations. A request that began in an earlier epoch has outlived a lock, a
    /// sign-out or a switch-off and must not return values or leave a grant behind.
    private(set) var epoch = 0

    func contains(_ request: CLIAccessRequest) -> Bool { keys.contains(request.grantKey) }
    func remember(_ request: CLIAccessRequest) { keys.insert(request.grantKey) }
    func revokeAll() {
        keys.removeAll()
        epoch += 1
    }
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
        let epoch = grants.epoch
        switch request.op {
        case .status: return status()
        case .lock:
            await model.lock()
            return CLIResponse(ok: true)
        case .unlock: return await unlock(caller)
        case .list: return await list(request, caller, epoch: epoch)
        case .get: return await get(request, caller, epoch: epoch)
        case .resolve: return await resolve(request, caller, epoch: epoch)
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

    /// Live items whose name, subtitle, login username or websites contain `query`, best first.
    /// Unlike the vault's own search this never looks at notes, custom fields or other text the
    /// summaries carry, and `>` is not an operator: what a listing can answer is only what it prints.
    static func listMatches(_ items: [VaultItemSummary], query: String) -> [VaultItemSummary] {
        let live = items.filter { !$0.deleted && !$0.archived }
        let query = query.trimmingCharacters(in: .whitespaces)
        guard !query.isEmpty else { return live }
        func contains(_ text: String) -> Bool { text.localizedCaseInsensitiveContains(query) }
        let ranked = live.enumerated().compactMap { offset, item -> (rank: Int, offset: Int, item: VaultItemSummary)? in
            if item.name.range(of: query, options: [.caseInsensitive, .diacriticInsensitive, .anchored]) != nil {
                return (0, offset, item)
            }
            if contains(item.name) { return (1, offset, item) }
            let stored = (item.searchFields?["login.username"] ?? []) + (item.searchFields?["login.uris"] ?? [])
            return contains(item.subtitle) || stored.contains(where: contains) ? (2, offset, item) : nil
        }
        return ranked.sorted {
            if $0.rank != $1.rank { return $0.rank < $1.rank }
            if $0.item.favorite != $1.item.favorite { return $0.item.favorite }
            return $0.offset < $1.offset
        }.map(\.item)
    }

    /// `get` prints only what the summary already shows: the name, the username and the websites.
    /// Everything else is a reference to resolve through `kw read`.
    private static func isPrinted(_ field: String) -> Bool {
        field == "name" || field == "username" || field.hasPrefix("uri.")
    }

    private func list(_ request: CLIRequest, _ caller: CLICaller, epoch: Int) async -> CLIResponse {
        let access = CLIAccessRequest(kind: .browse, caller: caller, entries: [], command: [])
        return await guarded(access, epoch: epoch) {
            let matches = Self.listMatches(model.items, query: request.query ?? "")
            let folders = Dictionary(model.folders.map { ($0.id, $0.name) }) { first, _ in first }
            let items = matches.map { item in
                Self.summary(item, folder: item.folderId.flatMap { folders[$0] })
            }
            return .done(CLIResponse(ok: true, items: items))
        }
    }

    private func get(_ request: CLIRequest, _ caller: CLICaller, epoch: Int) async -> CLIResponse {
        guard let key = request.item, !key.isEmpty else { return Self.failed(.invalidRequest) }
        let access = CLIAccessRequest(kind: .browse, caller: caller, entries: [], command: [])
        return await guarded(access, epoch: epoch) {
            let match: Match
            switch find(key) {
            case .success(let found): match = found
            case .failure(let failure): return .failure(failure)
            }
            guard let detail = try? await SDKClient.shared.item(id: match.item.id) else { return .failure(unreadable()) }
            // Only the name, username and websites are shown; the rest, and everything on an item
            // that asks to re-confirm, is a reference only.
            let fields = CLIFields.all(detail).map { entry in
                let shown = Self.isPrinted(entry.name) && !entry.concealed && !detail.item.reprompt
                return CLIResponse.Field(name: entry.name,
                                         reference: SecretReference.make(itemID: match.item.id, field: entry.name),
                                         value: shown ? entry.value : nil,
                                         concealed: entry.concealed)
            }
            let item = Self.summary(match.item, folder: model.folderName(match.item.folderId))
            return .done(CLIResponse(ok: true, item: item, fields: fields))
        }
    }

    private func resolve(_ request: CLIRequest, _ caller: CLICaller, epoch: Int) async -> CLIResponse {
        guard let references = request.references, !references.isEmpty, let purpose = request.purpose,
              request.labels == nil || request.labels?.count == references.count else {
            return Self.failed(.invalidRequest)
        }
        var parsed: [SecretReference] = []
        for text in references {
            guard let reference = SecretReference(text) else { return Self.failed(.invalidRequest) }
            parsed.append(reference)
        }
        // The caller's own claims about its directory and files are checked here, before anything
        // is shown to the user, so an approval names what will really run.
        guard let binding = await CLIAccessRequest.Binding.make(caller: caller, context: request.context) else {
            return Self.failed(.invalidRequest)
        }
        let labels = request.labels
        let entries = references.enumerated().map {
            CLIAccessRequest.Entry(label: labels?[$0.offset], reference: $0.element, itemName: nil)
        }
        let access = CLIAccessRequest(kind: purpose == .inject ? .inject : .print, caller: caller,
                                      entries: entries, command: request.command ?? [],
                                      masking: request.masking ?? true, binding: binding)
        return await guarded(access, references: parsed, epoch: epoch) {
            var details: [String: ItemDetail] = [:]
            var reprompts: [String] = []
            var values: [String] = []
            for reference in parsed {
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
                do throws(CLIResponse.Failure) {
                    values.append(try await CLIFields.value(reference.field, in: detail) {
                        try await self.model.totpCode(id).code
                    })
                } catch {
                    return .failure(error)
                }
            }
            return .done(CLIResponse(ok: true, values: values), reprompts: reprompts)
        }
    }

    // MARK: Approval flow

    private enum Production {
        case failure(CLIResponse.Failure)
        /// `reprompts` names the items that ask to re-confirm.
        case done(CLIResponse, reprompts: [String] = [])
    }

    /// The names of the items that `references` give by id, by entry index, from the summaries
    /// alone. Empty while the vault is locked.
    private func itemNames(_ references: [SecretReference]) -> [Int: String] {
        guard model.phase == .unlocked else { return [:] }
        var names: [Int: String] = [:]
        for (index, reference) in references.enumerated() {
            if case .success(let match) = find(reference.item), match.byID { names[index] = match.item.name }
        }
        return names
    }

    private func applyNames(_ request: inout CLIAccessRequest, _ names: [Int: String]) {
        for (index, name) in names where request.entries.indices.contains(index) {
            request.entries[index].itemName = name
        }
    }

    /// The flow shared by browsing, printing and injecting: sign-in check, approval first (before
    /// the vault is unlocked, or when no remembered approval covers the request), and only then the
    /// answer, so a caller nobody approved learns nothing, not even that an item is missing.
    /// Items that ask to re-confirm do so before anything leaves, and the epoch is checked last:
    /// nothing is returned from a vault that has locked since the request began.
    private func guarded(_ request: CLIAccessRequest, references: [SecretReference] = [], epoch: Int,
                         produce: () async -> Production) async -> CLIResponse {
        var epoch = epoch
        var request = request
        if model.phase == .loggedOut { return Self.failed(.loggedOut) }
        if model.phase != .unlocked {
            // Locked: the items can't be named for the popup yet.
            if let failure = Self.failure(of: await authorize(request)) { return Self.failed(failure) }
            guard model.phase == .unlocked else { return Self.failed(.locked) }
            // Unlocking itself moves the vault through phases that revoke grants; what counts is
            // that nothing revokes them from here on.
            epoch = grants.epoch
            // Items given by id are known now. The approval did not show their names, so ask again.
            let names = itemNames(references)
            if !names.isEmpty {
                applyNames(&request, names)
                if let failure = Self.failure(of: await authorize(request)) { return Self.failed(failure) }
                guard model.phase == .unlocked else { return Self.failed(.locked) }
            }
        } else {
            applyNames(&request, itemNames(references))
            if !grants.contains(request) {
                if let failure = Self.failure(of: await authorize(request)) { return Self.failed(failure) }
            }
        }

        let response: CLIResponse
        let reprompts: [String]
        switch await produce() {
        case .failure(let failure):
            return Self.failed(failure)
        case .done(let produced, let items):
            response = produced
            reprompts = items
        }
        for name in reprompts {
            guard await Reprompt.authenticate(name) else { return Self.failed(.denied) }
        }
        guard settings.cliEnabled else { return Self.failed(.disabled) }
        guard grants.epoch == epoch, model.phase == .unlocked else { return Self.failed(.locked) }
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
