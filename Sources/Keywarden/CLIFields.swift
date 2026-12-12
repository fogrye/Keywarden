import Foundation

/// Addressing of an item's values for `kw://item/field` references.
enum CLIFields {
    struct Entry: Equatable {
        let name: String
        let value: String
        let concealed: Bool
    }

    private static let sections = ["card", "identity", "sshKey", "bankAccount", "driversLicense", "passport"]

    private static let concealedNames: Set<String> = [
        "password", "totp", "notes", "card.number", "card.code", "identity.ssn",
        "identity.passportNumber", "identity.licenseNumber", "sshKey.privateKey",
        "bankAccount.accountNumber", "bankAccount.pin", "bankAccount.iban",
        "driversLicense.licenseNumber", "passport.passportNumber",
        "passport.nationalIdentificationNumber",
    ]

    private static func sectionEntries(_ item: ItemData) -> [Entry] {
        guard let data = try? JSONEncoder().encode(item),
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return [] }
        var entries: [Entry] = []
        for section in sections {
            guard let values = root[section] as? [String: Any] else { continue }
            for key in values.keys.sorted() {
                guard let text = values[key] as? String, !text.isEmpty else { continue }
                let name = "\(section).\(key)"
                entries.append(Entry(name: name, value: text, concealed: concealedNames.contains(name)))
            }
        }
        return entries
    }

    /// Custom fields addressable by name: first of each name, linked and unnamed ones skipped.
    private static func customFields(_ item: ItemData) -> [FieldData] {
        var seen: Set<String> = []
        return item.fields.filter { field in
            guard field.kind != .linked, !field.name.isEmpty else { return false }
            return seen.insert(field.name).inserted
        }
    }

    static func all(_ detail: ItemDetail) -> [Entry] {
        let item = detail.item
        var entries: [Entry] = []
        if let login = item.login {
            if !login.username.isEmpty { entries.append(Entry(name: "username", value: login.username, concealed: false)) }
            if !login.password.isEmpty, detail.viewPassword {
                entries.append(Entry(name: "password", value: login.password, concealed: true))
            }
            if !login.totp.isEmpty { entries.append(Entry(name: "totp", value: "", concealed: true)) }
            for (index, uri) in login.uris.filter({ !$0.uri.isEmpty }).enumerated() {
                entries.append(Entry(name: "uri.\(index + 1)", value: uri.uri, concealed: false))
            }
        }
        entries += sectionEntries(item)
        if !item.notes.isEmpty { entries.append(Entry(name: "notes", value: item.notes, concealed: true)) }
        for field in customFields(item) {
            let hidden = field.kind == .hidden
            if hidden, !detail.viewPassword { continue }
            entries.append(Entry(name: "fields.\(field.name)", value: field.value, concealed: hidden))
        }
        return entries
    }

    /// Main-actor isolated: `code` asks the vault model for the current one-time code.
    @MainActor
    static func value(_ field: String, in detail: ItemDetail,
                      code: () async throws -> String) async throws(CLIResponse.Failure) -> String {
        let item = detail.item
        let missing = CLIResponse.Failure.noField(item.name, field)
        var key = field
        switch field.lowercased() {
        case "otp", "code": key = "totp"
        case "url", "uri": key = "uri.1"
        case "login.username": key = "username"
        case "login.password": key = "password"
        default: break
        }

        if key.lowercased() == "totp" {
            guard let login = item.login, !login.totp.isEmpty else { throw missing }
            do { return try await code() } catch { throw missing }
        }
        if key == "login.totp" {
            guard let login = item.login, !login.totp.isEmpty else { throw missing }
            guard detail.viewPassword else { throw CLIResponse.Failure.forbidden(item.name) }
            return login.totp
        }
        if key == "name" { return item.name }
        if key == "password", item.login?.password.isEmpty == false, !detail.viewPassword {
            throw CLIResponse.Failure.forbidden(item.name)
        }
        if let entry = all(detail).first(where: { $0.name == key }) { return entry.value }

        let custom = customFields(item)
        let bare = key.lowercased().hasPrefix("fields.") ? String(key.dropFirst("fields.".count)) : nil
        for candidate in [bare, key].compactMap({ $0 }) {
            if let match = custom.first(where: { $0.name.caseInsensitiveCompare(candidate) == .orderedSame }) {
                if match.kind == .hidden, !detail.viewPassword { throw CLIResponse.Failure.forbidden(item.name) }
                return match.value
            }
        }
        throw missing
    }
}
