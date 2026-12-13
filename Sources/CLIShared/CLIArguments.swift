import Foundation

struct CLIUsageError: Error, Equatable { let message: String }

enum CLICommand: Equatable {
    case help, version
    case status(json: Bool), unlock, lock
    case list(query: String?, json: Bool)
    case get(item: String, json: Bool)
    case read(reference: String, newline: Bool)
    case run(envFiles: [String], masking: Bool, command: [String])
    case inject(input: String?, output: String?, force: Bool)

    static func parse(_ arguments: [String]) -> Result<CLICommand, CLIUsageError> {
        guard let name = arguments.first else { return .success(.help) }
        let rest = Array(arguments.dropFirst())
        func fail(_ message: String) -> Result<CLICommand, CLIUsageError> { .failure(CLIUsageError(message: message)) }

        switch name {
        case "help", "--help", "-h":
            return .success(.help)
        case "--version":
            return .success(.version)
        case "status":
            var json = false
            for arg in rest {
                if arg == "--json" { json = true } else { return fail(unexpected(arg)) }
            }
            return .success(.status(json: json))
        case "unlock", "lock":
            if let arg = rest.first { return fail(unexpected(arg)) }
            return .success(name == "unlock" ? .unlock : .lock)
        case "list":
            var json = false
            var query: String?
            for arg in rest {
                if arg == "--json" { json = true }
                else if arg.hasPrefix("-") { return fail(unexpected(arg)) }
                else if query == nil { query = arg }
                else { return fail(unexpected(arg)) }
            }
            return .success(.list(query: query, json: json))
        case "get":
            var json = false
            var item: String?
            for arg in rest {
                if arg == "--json" { json = true }
                else if arg.hasPrefix("-") { return fail(unexpected(arg)) }
                else if item == nil { item = arg }
                else { return fail(unexpected(arg)) }
            }
            guard let item else { return fail("get needs an item") }
            return .success(.get(item: item, json: json))
        case "read":
            var newline = true
            var reference: String?
            for arg in rest {
                if arg == "-n" || arg == "--no-newline" { newline = false }
                else if arg.hasPrefix("-") { return fail(unexpected(arg)) }
                else if reference == nil { reference = arg }
                else { return fail(unexpected(arg)) }
            }
            guard let reference else { return fail("read needs a reference") }
            guard SecretReference(reference) != nil else { return fail("“\(reference)” is not a kw:// reference") }
            return .success(.read(reference: reference, newline: newline))
        case "run":
            var envFiles: [String] = []
            var masking = true
            var index = 0
            var command: [String]?
            while index < rest.count {
                let arg = rest[index]
                if arg == "--" { command = Array(rest[(index + 1)...]); break }
                switch arg {
                case "--env-file":
                    index += 1
                    guard index < rest.count else { return fail("--env-file needs a file") }
                    envFiles.append(rest[index])
                case "--no-masking":
                    masking = false
                default:
                    return fail(unexpected(arg))
                }
                index += 1
            }
            guard let command else { return fail("run needs -- followed by a command") }
            guard !command.isEmpty else { return fail("run needs a command after --") }
            return .success(.run(envFiles: envFiles, masking: masking, command: command))
        case "inject":
            var input: String?
            var output: String?
            var force = false
            var index = 0
            while index < rest.count {
                let arg = rest[index]
                switch arg {
                case "-i", "--in-file":
                    index += 1
                    guard index < rest.count else { return fail("\(arg) needs a file") }
                    input = rest[index]
                case "-o", "--out-file":
                    index += 1
                    guard index < rest.count else { return fail("\(arg) needs a file") }
                    output = rest[index]
                case "-f", "--force":
                    force = true
                default:
                    return fail(unexpected(arg))
                }
                index += 1
            }
            return .success(.inject(input: input, output: output, force: force))
        default:
            return fail("unknown command “\(name)”")
        }
    }

    private static func unexpected(_ arg: String) -> String {
        arg.hasPrefix("-") ? "unknown option “\(arg)”" : "unexpected argument “\(arg)”"
    }

    static let usage = """
    Usage: kw <command>

      status [--json]                  Show whether the vault is unlocked
      unlock                           Unlock through Keywarden
      lock                             Lock the vault
      list [QUERY] [--json]            List items: name, subtitle, id
      get ITEM [--json]                Show an item's fields and their references
      read REFERENCE [-n]              Print one value
      run [--env-file FILE]... [--no-masking] -- COMMAND [ARG]...
                                       Run COMMAND with kw:// references in its environment resolved
      inject [-i FILE] [-o FILE] [-f]  Replace {{ kw://... }} in a template

    References: kw://ITEM/FIELD. ITEM is a name or id. FIELD is username, password, totp, uri,
    notes, fields.<name>, or a path such as card.number or sshKey.privateKey.
    """
}
