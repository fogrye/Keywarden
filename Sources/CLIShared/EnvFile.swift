import Foundation

struct EnvFileError: Error, Equatable { let line: Int }

enum EnvFile {
    static func parse(_ text: String) throws -> [(key: String, value: String)] {
        var result: [(key: String, value: String)] = []
        let lines = text.split(omittingEmptySubsequences: false, whereSeparator: { $0 == "\n" || $0 == "\r\n" })
        for (index, raw) in lines.enumerated() {
            let number = index + 1
            var line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if line.hasPrefix("export ") {
                line = String(line.dropFirst("export ".count)).trimmingCharacters(in: .whitespaces)
            }
            guard let eq = line.firstIndex(of: "=") else { throw EnvFileError(line: number) }
            let key = String(line[line.startIndex..<eq]).trimmingCharacters(in: .whitespaces)
            guard isKey(key) else { throw EnvFileError(line: number) }
            let rest = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            guard let value = value(of: rest) else { throw EnvFileError(line: number) }
            result.append((key: key, value: value))
        }
        return result
    }

    private static func isKey(_ key: String) -> Bool {
        guard let first = key.unicodeScalars.first else { return false }
        func letter(_ c: Unicode.Scalar) -> Bool { (c >= "A" && c <= "Z") || (c >= "a" && c <= "z") || c == "_" }
        guard letter(first) else { return false }
        return key.unicodeScalars.allSatisfy { letter($0) || ($0 >= "0" && $0 <= "9") }
    }

    private static func value(of rest: String) -> String? {
        guard let quote = rest.first, quote == "\"" || quote == "'" else {
            var text = rest
            if let comment = text.range(of: " #") { text = String(text[text.startIndex..<comment.lowerBound]) }
            if text.hasPrefix("#") { text = "" }
            return text.trimmingCharacters(in: .whitespaces)
        }
        var out = ""
        var index = rest.index(after: rest.startIndex)
        while index < rest.endIndex {
            let c = rest[index]
            if c == quote {
                let tail = rest[rest.index(after: index)...].trimmingCharacters(in: .whitespaces)
                return tail.isEmpty || tail.hasPrefix("#") ? out : nil
            }
            if quote == "\"", c == "\\" {
                let next = rest.index(after: index)
                if next < rest.endIndex {
                    switch rest[next] {
                    case "\"": out.append("\""); index = rest.index(after: next); continue
                    case "\\": out.append("\\"); index = rest.index(after: next); continue
                    case "n": out.append("\n"); index = rest.index(after: next); continue
                    default: break
                    }
                }
            }
            out.append(c)
            index = rest.index(after: index)
        }
        return nil   // unterminated
    }
}
