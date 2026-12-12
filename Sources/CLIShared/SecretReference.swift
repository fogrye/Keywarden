import Foundation

struct SecretReference: Equatable, Sendable {
    static let scheme = "kw://"
    let item: String     // id or exact name
    let field: String

    init?(_ text: String) {
        guard text.hasPrefix(Self.scheme) else { return nil }
        let rest = text.dropFirst(Self.scheme.count)
        guard let slash = rest.lastIndex(of: "/") else { return nil }
        let rawItem = String(rest[rest.startIndex..<slash])
        let rawField = String(rest[rest.index(after: slash)...])
        let item = rawItem.removingPercentEncoding ?? rawItem
        let field = rawField.removingPercentEncoding ?? rawField
        guard !item.isEmpty, !field.isEmpty else { return nil }
        self.item = item
        self.field = field
    }

    private static let fieldAllowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")

    static func make(itemID: String, field: String) -> String {
        scheme + itemID + "/" + (field.addingPercentEncoding(withAllowedCharacters: fieldAllowed) ?? field)
    }
}
