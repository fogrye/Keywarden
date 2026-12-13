import AppKit
import Darwin
import Foundation

// `kw`: a thin client for the running Keywarden app. It holds no key and never sees the master
// password; every vault read goes through the app's CLI socket, which authorizes each request.

/// The child's pid for the signal handlers below. Written once before the handlers can use it.
nonisolated(unsafe) private var forwardTarget: pid_t = 0

private enum Status {
    static let failure: Int32 = 1
    static let usage: Int32 = 2
    static let denied: Int32 = 3
    static let unreachable: Int32 = 4
    static let notFound: Int32 = 127
}

// MARK: Output

@discardableResult
private func writeAll(_ descriptor: Int32, _ data: Data) -> Bool {
    data.withUnsafeBytes { buffer in
        var offset = 0
        while offset < buffer.count {
            let written = Darwin.write(descriptor, buffer.baseAddress!.advanced(by: offset), buffer.count - offset)
            if written < 0 {
                if errno == EINTR { continue }
                return false
            }
            offset += written
        }
        return true
    }
}

private func say(_ text: String) {
    writeAll(STDOUT_FILENO, Data(text.utf8))
}

private func fail(_ message: String, _ code: Int32 = Status.failure) -> Never {
    writeAll(STDERR_FILENO, Data("kw: \(message)\n".utf8))
    exit(code)
}

private func appUnreachable() -> Never {
    fail("Keywarden is not answering. Open Keywarden and try again.", Status.unreachable)
}

private func printJSON(_ value: some Encodable) {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    guard let data = try? encoder.encode(value) else { fail("Could not format the output.") }
    writeAll(STDOUT_FILENO, data + Data("\n".utf8))
}

/// Keeps table rows on one line.
private func oneLine(_ text: String) -> String {
    text.replacingOccurrences(of: "\r\n", with: "\\n")
        .replacingOccurrences(of: "\n", with: "\\n")
        .replacingOccurrences(of: "\r", with: "\\n")
        .replacingOccurrences(of: "\t", with: " ")
}

private struct StatusOutput: Encodable {
    let phase: String
    let email: String
    let server: String
}

private struct GetOutput: Encodable {
    let item: CLIResponse.Item
    let fields: [CLIResponse.Field]
}

// MARK: Locating the app

/// A copy of the private helper in `Sources/NativeHost/main.swift`.
private func executableURL() -> URL? {
    var capacity: UInt32 = 0
    _ = _NSGetExecutablePath(nil, &capacity)
    guard capacity > 0, capacity <= 4096 else { return nil }
    var path = [CChar](repeating: 0, count: Int(capacity))
    guard _NSGetExecutablePath(&path, &capacity) == 0, let end = path.firstIndex(of: 0),
          let resolved = String(bytes: path[..<end].map(UInt8.init(bitPattern:)), encoding: .utf8) else {
        return nil
    }
    return URL(fileURLWithPath: resolved).resolvingSymlinksInPath()
}

/// The app bundle this `kw` is embedded in, or nil for a binary anywhere else.
private func appBundleURL() -> URL? {
    guard let executable = executableURL() else { return nil }
    let helpers = executable.deletingLastPathComponent()
    let contents = helpers.deletingLastPathComponent()
    let application = contents.deletingLastPathComponent()
    guard executable.lastPathComponent == "kw",
          helpers.lastPathComponent == "Helpers",
          contents.lastPathComponent == "Contents",
          application.pathExtension == "app" else { return nil }
    return application
}

// MARK: Talking to the app

/// Connects to the app's CLI socket, starting the app once when it is not running, and verifies
/// that the listener is the genuine Keywarden.
private func connectToApp(_ app: URL?) -> Int32 {
    guard let team = try? PeerIdentity.currentTeam() else { appUnreachable() }
    let deadline = ProcessInfo.processInfo.systemUptime + 10
    var launchChecked = false
    while ProcessInfo.processInfo.systemUptime < deadline {
        if let fd = try? NativeFrames.connect(to: NativeFrames.cliSocketPath) {
            var enabled: Int32 = 1
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
            guard (try? PeerIdentity.verifyPeer(fd, identifier: PeerIdentity.appID, team: team)) != nil else {
                close(fd)
                appUnreachable()
            }
            return fd
        }
        if !launchChecked {
            launchChecked = true
            // An already running app may still be starting its listener; never reopen its vault.
            if let app, NSRunningApplication.runningApplications(withBundleIdentifier: PeerIdentity.appID).isEmpty {
                guard (try? PeerIdentity.verifySignedApp(at: app, team: team)) != nil else { appUnreachable() }
                let configuration = NSWorkspace.OpenConfiguration()
                configuration.activates = false
                configuration.addsToRecentItems = false
                configuration.arguments = ["--background"]
                NSWorkspace.shared.openApplication(at: app, configuration: configuration) { _, _ in }
            }
        }
        usleep(100_000)
    }
    appUnreachable()
}

private func exitStatus(for failure: CLIResponse.Failure) -> Int32 {
    switch failure.code {
    case "denied", "timeout": Status.denied
    case "disabled": Status.unreachable
    default: Status.failure
    }
}

/// One request per connection. Exits with the app's error message when the request fails.
private func ask(_ request: CLIRequest, app: URL?) -> CLIResponse {
    let fd = connectToApp(app)
    defer { close(fd) }
    let response: CLIResponse
    do {
        try NativeFrames.writeFrame(fd, JSONEncoder().encode(request))
        guard let data = try NativeFrames.readFrame(fd) else { throw TransportFailure.disconnected }
        response = try JSONDecoder().decode(CLIResponse.self, from: data)
    } catch {
        appUnreachable()
    }
    guard response.ok else {
        let failure = response.error ?? CLIResponse.Failure(code: "failure", message: "The request failed.")
        fail(failure.message, exitStatus(for: failure))
    }
    return response
}

/// Resolves references to values, parallel to `request.references`.
private func resolveValues(_ request: CLIRequest, app: URL?) -> [String] {
    let response = ask(request, app: app)
    guard let values = response.values, values.count == request.references?.count else {
        fail("Keywarden returned an unexpected response.")
    }
    return values
}

// MARK: run

private func forwardTerminalSignal(_ number: Int32) {
    guard forwardTarget > 0 else { return }
    let foreground = tcgetpgrp(STDIN_FILENO)
    if foreground < 0 || foreground != getpgid(forwardTarget) { kill(forwardTarget, number) }
}

private func forwardSignal(_ number: Int32) {
    if forwardTarget > 0 { kill(forwardTarget, number) }
}

/// Copies `input` to `output`, hiding every secret. Keeps draining after a failed write so the
/// child is never blocked on a full pipe.
private func pump(from input: Int32, to output: Int32, secrets: [String]) {
    var masker = OutputMasker(secrets: secrets)
    var buffer = [UInt8](repeating: 0, count: 65536)
    var writable = true
    while true {
        let count = buffer.withUnsafeMutableBytes { Darwin.read(input, $0.baseAddress, $0.count) }
        if count < 0 {
            if errno == EINTR { continue }
            break
        }
        if count == 0 { break }
        let masked = masker.feed(Data(buffer[0..<count]))
        if writable, !masked.isEmpty { writable = writeAll(output, masked) }
    }
    let rest = masker.finish()
    if writable, !rest.isEmpty { writeAll(output, rest) }
}

private func execute(_ command: [String]) -> Never {
    var argv: [UnsafeMutablePointer<CChar>?] = command.map { strdup($0) }
    argv.append(nil)
    execvp(command[0], &argv)
    fail("\(command[0]): \(String(cString: strerror(errno)))", Status.notFound)
}

private func runCommand(envFiles: [String], masking: Bool, command: [String], app: URL?) -> Never {
    let original = ProcessInfo.processInfo.environment
    var environment = original
    for file in envFiles {
        guard let data = FileManager.default.contents(atPath: file),
              let text = String(data: data, encoding: .utf8) else {
            fail("\(file): cannot read the file")
        }
        do {
            for entry in try EnvFile.parse(text) { environment[entry.key] = entry.value }
        } catch let error as EnvFileError {
            fail("\(file):\(error.line): invalid line", Status.usage)
        } catch {
            fail("\(file): invalid file", Status.usage)
        }
    }

    let names = environment.filter { $0.value.hasPrefix(SecretReference.scheme) }.keys.sorted()
    for name in names where SecretReference(environment[name]!) == nil {
        fail("\(name): invalid reference", Status.usage)
    }

    var secrets: [String] = []
    if !names.isEmpty {
        // The masking choice and context travel with the request, so each is approved separately.
        let request = CLIRequest(op: .resolve, references: names.map { environment[$0]! }, labels: names,
                                 purpose: .inject, command: command, masking: masking,
                                 context: RunContext.current(command: command, envFiles: envFiles,
                                                             environment: environment))
        secrets = resolveValues(request, app: app)
        for (name, value) in zip(names, secrets) { environment[name] = value }
    }

    if !masking || names.isEmpty {
        for (name, value) in environment where original[name] != value { setenv(name, value, 1) }
        execute(command)
    }

    // Plain C handlers: an ignored signal would be inherited by the child. Ctrl-C and Ctrl-\ reach
    // the child from the terminal only while it is in the foreground process group; otherwise forward.
    signal(SIGINT, forwardTerminalSignal)
    signal(SIGQUIT, forwardTerminalSignal)
    signal(SIGTERM, forwardSignal)
    signal(SIGHUP, forwardSignal)

    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    process.arguments = ["--"] + command
    process.environment = environment
    let standardOutput = Pipe()
    let standardError = Pipe()
    process.standardOutput = standardOutput
    process.standardError = standardError
    do {
        try process.run()
    } catch {
        fail("\(command[0]): cannot start the command", Status.notFound)
    }
    forwardTarget = process.processIdentifier

    let hidden = secrets
    let readers = DispatchGroup()
    for (pipe, target) in [(standardOutput, STDOUT_FILENO), (standardError, STDERR_FILENO)] {
        let input = pipe.fileHandleForReading.fileDescriptor
        DispatchQueue.global().async(group: readers) { pump(from: input, to: target, secrets: hidden) }
    }
    process.waitUntilExit()
    readers.wait()
    withExtendedLifetime((standardOutput, standardError)) {}
    exit(process.terminationReason == .uncaughtSignal
         ? 128 + process.terminationStatus : process.terminationStatus)
}

// MARK: inject

private func injectTemplate(input: String?, output: String?, force: Bool, app: URL?) -> Never {
    if let output, !force, access(output, F_OK) == 0 { fail("\(output) exists; use --force") }

    let data: Data
    if let input {
        guard let contents = FileManager.default.contents(atPath: input) else {
            fail("\(input): cannot read the file")
        }
        data = contents
    } else {
        data = FileHandle.standardInput.readDataToEndOfFile()
    }
    guard let template = String(data: data, encoding: .utf8) else { fail("The template is not valid UTF-8.") }

    var result = data
    let text = template as NSString
    guard let pattern = try? NSRegularExpression(pattern: #"\{\{\s*(kw://[^}]+?)\s*\}\}"#) else {
        fail("Could not read the template.")
    }
    let matches = pattern.matches(in: template, range: NSRange(location: 0, length: text.length))
    if !matches.isEmpty {
        var references: [String] = []
        for match in matches {
            let reference = text.substring(with: match.range(at: 1))
            if !references.contains(reference) { references.append(reference) }
        }
        for reference in references where SecretReference(reference) == nil {
            fail("\(reference): invalid reference", Status.usage)
        }
        let values = resolveValues(CLIRequest(op: .resolve, references: references, purpose: .print,
                                              context: RunContext.current(extraFiles: input.map { [$0] } ?? [])), app: app)
        let byReference = Dictionary(uniqueKeysWithValues: zip(references, values))
        let output = NSMutableString(string: template)
        for match in matches.reversed() {
            let reference = text.substring(with: match.range(at: 1))
            output.replaceCharacters(in: match.range, with: byReference[reference] ?? "")
        }
        result = Data((output as String).utf8)
    }

    guard let output else {
        if !writeAll(STDOUT_FILENO, result) { fail("Could not write the output.") }
        exit(0)
    }
    let flags = O_WRONLY | O_CREAT | O_NOFOLLOW | (force ? O_TRUNC : O_EXCL)
    let fd = open(output, flags, 0o600)
    guard fd >= 0 else {
        if errno == EEXIST { fail("\(output) exists; use --force") }
        if errno == ELOOP { fail("\(output) is a symbolic link; refusing to write through it") }
        fail("\(output): \(String(cString: strerror(errno)))")
    }
    fchmod(fd, 0o600)
    guard writeAll(fd, result), close(fd) == 0 else { fail("\(output): could not write the file") }
    exit(0)
}

// MARK: Commands

private func runTool(_ arguments: [String]) -> Never {
    let command: CLICommand
    switch CLICommand.parse(arguments) {
    case .success(let parsed):
        command = parsed
    case .failure(let error):
        let usage = CLICommand.usage
        writeAll(STDERR_FILENO, Data("kw: \(error.message)\n\(usage)\(usage.hasSuffix("\n") ? "" : "\n")".utf8))
        exit(Status.usage)
    }

    let app = appBundleURL()
    switch command {
    case .help:
        let usage = CLICommand.usage
        say(usage.hasSuffix("\n") ? usage : usage + "\n")

    case .version:
        let information = app.flatMap { Bundle(url: $0)?.infoDictionary }
        if let version = information?["CFBundleShortVersionString"] as? String,
           let build = information?["CFBundleVersion"] as? String {
            say("kw \(version) (\(build))\n")
        } else {
            say("kw (development build)\n")
        }

    case .status(let json):
        let response = ask(CLIRequest(op: .status), app: app)
        if json {
            printJSON(StatusOutput(phase: response.phase ?? "", email: response.email ?? "",
                                   server: response.server ?? ""))
        } else {
            let phase = response.phase ?? "unknown"
            let details = [response.email, response.server].compactMap { $0 }.filter { !$0.isEmpty }
            say("Keywarden is \(phase == "loggedOut" ? "signed out" : phase)"
                + (details.isEmpty ? "" : " (\(details.joined(separator: ", ")))") + "\n")
        }

    case .unlock:
        _ = ask(CLIRequest(op: .unlock), app: app)

    case .lock:
        _ = ask(CLIRequest(op: .lock), app: app)

    case .list(let query, let json):
        let items = ask(CLIRequest(op: .list, query: query), app: app).items ?? []
        if json {
            printJSON(items)
        } else {
            say(items.map { "\(oneLine($0.name))\t\(oneLine($0.subtitle))\t\($0.id)\n" }.joined())
        }

    case .get(let name, let json):
        let response = ask(CLIRequest(op: .get, item: name), app: app)
        guard let item = response.item else { fail("Keywarden returned an unexpected response.") }
        let fields = response.fields ?? []
        if json {
            printJSON(GetOutput(item: item, fields: fields))
        } else {
            var text = "\(oneLine(item.name)) (\(item.type))\n"
            for field in fields {
                text += "\(oneLine(field.name))\t\(field.value.map(oneLine) ?? "<concealed>")\t\(field.reference)\n"
            }
            say(text)
        }

    case .read(let reference, let newline):
        let values = resolveValues(CLIRequest(op: .resolve, references: [reference], purpose: .print,
                                              context: RunContext.current()), app: app)
        if !writeAll(STDOUT_FILENO, Data((values[0] + (newline ? "\n" : "")).utf8)) {
            fail("Could not write the output.")
        }

    case .run(let envFiles, let masking, let argv):
        runCommand(envFiles: envFiles, masking: masking, command: argv, app: app)

    case .inject(let input, let output, let force):
        injectTemplate(input: input, output: output, force: force, app: app)
    }
    exit(0)
}

runTool(Array(CommandLine.arguments.dropFirst()))
