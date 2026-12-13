import Foundation

enum CLIProtocol { static let version = 1 }

struct CLIRequest: Codable, Equatable, Sendable {
    enum Op: String, Codable, Sendable { case status, unlock, lock, list, get, resolve }
    enum Purpose: String, Codable, Sendable { case print, inject }
    var v = CLIProtocol.version
    var op: Op
    var query: String? = nil          // list
    var item: String? = nil           // get
    var references: [String]? = nil   // resolve
    var labels: [String]? = nil       // resolve + inject: env names parallel to references (display only)
    var purpose: Purpose? = nil       // resolve
    var command: [String]? = nil      // resolve + inject: argv shown in the approval
    var masking: Bool? = nil          // resolve + inject: false only for `kw run --no-masking`
    var context: CLIRunContext? = nil // resolve + inject: what the command will run
}

/// What `kw run` is about to execute, as `kw` saw it. The app checks `cwd` against the kernel and
/// hashes the executable and files itself, so an approval covers this exact program and these inputs.
struct CLIRunContext: Codable, Equatable, Sendable {
    var cwd: String           // absolute working directory of kw
    var executable: String?   // absolute resolved path of command[0] (PATH lookup done by kw), nil if not found
    var files: [String]       // absolute paths of command arguments (and --env-file paths) that are existing regular files
}

struct CLIResponse: Codable, Equatable, Sendable {
    struct Failure: Codable, Equatable, Sendable, Error {
        var code: String
        var message: String

        static let disabled = Failure(code: "disabled", message: "Command-line access is off. Turn it on in Keywarden › Settings › Command Line.")
        static let unsupportedVersion = Failure(code: "unsupportedVersion", message: "This kw and the running Keywarden are different versions. Reinstall kw from the app.")
        static let invalidRequest = Failure(code: "invalidRequest", message: "Keywarden could not read the request.")
        static let loggedOut = Failure(code: "loggedOut", message: "Keywarden is signed out.")
        static let locked = Failure(code: "locked", message: "The vault is locked.")
        static let denied = Failure(code: "denied", message: "The request was denied.")
        static let timeout = Failure(code: "timeout", message: "Nobody answered the request in time.")
        static let busy = Failure(code: "busy", message: "Too many requests are waiting for approval.")

        static func notFound(_ item: String) -> Failure {
            Failure(code: "notFound", message: "No item matches “\(item)”.")
        }
        static func ambiguous(_ item: String, ids: [String]) -> Failure {
            Failure(code: "ambiguous", message: "Several items are named “\(item)”. Use an id: \(ids.joined(separator: ", "))")
        }
        static func noField(_ item: String, _ field: String) -> Failure {
            Failure(code: "noField", message: "“\(item)” has no field “\(field)”.")
        }
        static func forbidden(_ item: String) -> Failure {
            Failure(code: "forbidden", message: "“\(item)” hides this value.")
        }
    }
    struct Item: Codable, Equatable, Sendable {
        var id: String
        var name: String
        var type: String
        var subtitle: String
        var folder: String?
    }
    struct Field: Codable, Equatable, Sendable {
        var name: String
        var reference: String
        var value: String?
        var concealed: Bool
    }
    var ok: Bool
    var error: Failure? = nil
    var phase: String? = nil
    var email: String? = nil
    var server: String? = nil                          // status
    var items: [Item]? = nil                           // list
    var item: Item? = nil
    var fields: [Field]? = nil                         // get
    var values: [String]? = nil                        // resolve, parallel to references
}
