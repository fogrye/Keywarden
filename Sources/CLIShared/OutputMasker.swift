import Foundation

/// Streaming byte-level redaction of secret values in a child's output.
struct OutputMasker {
    static let replacement = Data("<concealed by Keywarden>".utf8)
    static let minimumLength = 4

    private let secrets: [[UInt8]]
    private var pending: [UInt8] = []

    init(secrets: [String]) {
        var seen = Set<[UInt8]>()
        var unique: [[UInt8]] = []
        for secret in secrets {
            let bytes = Array(secret.utf8)
            guard bytes.count >= Self.minimumLength, seen.insert(bytes).inserted else { continue }
            unique.append(bytes)
        }
        self.secrets = unique.sorted { $0.count > $1.count }
    }

    mutating func feed(_ chunk: Data) -> Data {
        if secrets.isEmpty { return chunk }
        pending.append(contentsOf: chunk)
        return scan(final: false)
    }

    mutating func finish() -> Data {
        scan(final: true)
    }

    private mutating func scan(final: Bool) -> Data {
        var out = Data()
        var i = 0
        let end = pending.count
        scanning: while i < end {
            if !final {
                // A proper prefix of some secret reaching the end of the buffer: wait for more bytes.
                let remaining = end - i
                for secret in secrets where secret.count > remaining {
                    if pending[i..<end].elementsEqual(secret[0..<remaining]) { break scanning }
                }
            }
            var matched = false
            for secret in secrets where secret.count <= end - i {
                if pending[i..<(i + secret.count)].elementsEqual(secret) {
                    out.append(Self.replacement)
                    i += secret.count
                    matched = true
                    break
                }
            }
            if !matched {
                out.append(pending[i])
                i += 1
            }
        }
        pending.removeFirst(i)
        return out
    }
}
