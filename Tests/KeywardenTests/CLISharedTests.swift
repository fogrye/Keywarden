import XCTest
@testable import Keywarden

final class CLISharedTests: XCTestCase {
    // MARK: RunContext

    func testRunContextResolvesExecutableAndFiles() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let bin = directory.appendingPathComponent("bin", isDirectory: true)
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let tool = bin.appendingPathComponent("tool")
        try Data("#!/bin/sh\n".utf8).write(to: tool)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)
        let plain = directory.appendingPathComponent("plain.txt")
        try Data("x".utf8).write(to: plain)
        let link = directory.appendingPathComponent("link.txt")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: plain)
        let cwd = RunContext.realPath(directory.path, cwd: "/")

        let real = RunContext.realPath(tool.path, cwd: "/")
        XCTAssertEqual(RunContext.executable("tool", cwd: cwd, path: "/nonexistent:\(bin.path)"), real)
        XCTAssertEqual(RunContext.executable("./bin/tool", cwd: cwd, path: nil), real)
        XCTAssertNil(RunContext.executable("missing", cwd: cwd, path: bin.path))
        XCTAssertNil(RunContext.executable("plain.txt", cwd: cwd, path: directory.path), "not executable")

        let files = RunContext.files(["plain.txt", "link.txt", "--flag", "bin", "gone"], cwd: cwd)
        XCTAssertEqual(files, [RunContext.realPath(plain.path, cwd: "/")])
    }

    // MARK: SecretReference

    func testReferenceParsing() {
        let simple = SecretReference("kw://GitHub/password")
        XCTAssertEqual(simple?.item, "GitHub")
        XCTAssertEqual(simple?.field, "password")
        XCTAssertEqual(SecretReference("kw://a/b/password")?.item, "a/b")
        XCTAssertEqual(SecretReference("kw://a/b/password")?.field, "password")
        let decoded = SecretReference("kw://My%20Bank/fields.Region")
        XCTAssertEqual(decoded?.item, "My Bank")
        XCTAssertEqual(decoded?.field, "fields.Region")
        for bad in ["kw://x", "kw://x/", "kw:///field", "op://x/y", "x/y"] {
            XCTAssertNil(SecretReference(bad), bad)
        }
    }

    func testMakeRoundTripsAFieldWithASpace() throws {
        let text = SecretReference.make(itemID: "abc-123", field: "fields.Home Region")
        XCTAssertEqual(text, "kw://abc-123/fields.Home%20Region")
        let parsed = try XCTUnwrap(SecretReference(text))
        XCTAssertEqual(parsed.item, "abc-123")
        XCTAssertEqual(parsed.field, "fields.Home Region")
    }

    // MARK: EnvFile

    func testEnvFileParsing() throws {
        let text = """
        # comment

        PLAIN=value
        export EXPORTED=1
        DOUBLE="a \\"b\\" \\\\ c\\nd"
        SINGLE='x\\ny # not a comment'
        TRAILING=word # note
        REF=kw://Seed Login/password
        """
        let pairs = try EnvFile.parse(text)
        XCTAssertEqual(pairs.map(\.key), ["PLAIN", "EXPORTED", "DOUBLE", "SINGLE", "TRAILING", "REF"])
        XCTAssertEqual(pairs.map(\.value), ["value", "1", "a \"b\" \\ c\nd", "x\\ny # not a comment", "word",
                                            "kw://Seed Login/password"])
    }

    func testEnvFileReportsTheBadLine() {
        XCTAssertThrowsError(try EnvFile.parse("A=1\n\nnot a pair\nB=2")) {
            XCTAssertEqual($0 as? EnvFileError, EnvFileError(line: 3))
        }
        XCTAssertThrowsError(try EnvFile.parse("1BAD=x")) {
            XCTAssertEqual($0 as? EnvFileError, EnvFileError(line: 1))
        }
    }

    // MARK: OutputMasker

    private func mask(_ chunks: [String], secrets: [String]) -> String {
        var masker = OutputMasker(secrets: secrets)
        var out = Data()
        for chunk in chunks { out.append(masker.feed(Data(chunk.utf8))) }
        out.append(masker.finish())
        return String(decoding: out, as: UTF8.self)
    }

    private let replacement = String(decoding: OutputMasker.replacement, as: UTF8.self)

    func testMaskerReplacesASecretInOneChunk() {
        XCTAssertEqual(mask(["token=hunter22!"], secrets: ["hunter22"]), "token=\(replacement)!")
    }

    func testMaskerReplacesASecretSplitAcrossChunks() {
        XCTAssertEqual(mask(["token=hun", "ter22 ok"], secrets: ["hunter22"]), "token=\(replacement) ok")
    }

    func testMaskerLeavesAHeldPrefixThatDoesNotCompleteUntouched() {
        XCTAssertEqual(mask(["hun", "gry"], secrets: ["hunter22"]), "hungry")
    }

    func testMaskerPrefersTheLongerSecret() {
        XCTAssertEqual(mask(["a hunter22222 b"], secrets: ["hunter22", "hunter22222"]), "a \(replacement) b")
        XCTAssertEqual(mask(["a hunter22222 b"], secrets: ["hunter22222", "hunter22"]), "a \(replacement) b")
    }

    func testMaskerIgnoresShortSecrets() {
        XCTAssertEqual(mask(["abc abc"], secrets: ["abc"]), "abc abc")
    }

    func testMaskerFinishFlushesAHeldPrefix() {
        var masker = OutputMasker(secrets: ["hunter22"])
        XCTAssertEqual(masker.feed(Data("say hun".utf8)), Data("say ".utf8))
        XCTAssertEqual(masker.finish(), Data("hun".utf8))
    }

    func testMaskerWithoutSecretsPassesThrough() {
        var masker = OutputMasker(secrets: [])
        XCTAssertEqual(masker.feed(Data("anything".utf8)), Data("anything".utf8))
    }

    // MARK: Arguments

    private func parse(_ arguments: String...) -> Result<CLICommand, CLIUsageError> { CLICommand.parse(arguments) }

    func testParsesEveryCommand() throws {
        XCTAssertEqual(try parse().get(), .help)
        XCTAssertEqual(try parse("help").get(), .help)
        XCTAssertEqual(try parse("--help").get(), .help)
        XCTAssertEqual(try parse("-h").get(), .help)
        XCTAssertEqual(try parse("--version").get(), .version)
        XCTAssertEqual(try parse("status").get(), .status(json: false))
        XCTAssertEqual(try parse("status", "--json").get(), .status(json: true))
        XCTAssertEqual(try parse("unlock").get(), .unlock)
        XCTAssertEqual(try parse("lock").get(), .lock)
        XCTAssertEqual(try parse("list").get(), .list(query: nil, json: false))
        XCTAssertEqual(try parse("list", "git", "--json").get(), .list(query: "git", json: true))
        XCTAssertEqual(try parse("get", "GitHub").get(), .get(item: "GitHub", json: false))
        XCTAssertEqual(try parse("get", "GitHub", "--json").get(), .get(item: "GitHub", json: true))
        XCTAssertEqual(try parse("read", "kw://a/b").get(), .read(reference: "kw://a/b", newline: true))
        XCTAssertEqual(try parse("read", "kw://a/b", "-n").get(), .read(reference: "kw://a/b", newline: false))
        XCTAssertEqual(try parse("read", "--no-newline", "kw://a/b").get(), .read(reference: "kw://a/b", newline: false))
        XCTAssertEqual(try parse("run", "--", "echo", "hi").get(),
                       .run(envFiles: [], masking: true, command: ["echo", "hi"]))
        XCTAssertEqual(try parse("run", "--env-file", "a.env", "--env-file", "b.env", "--no-masking", "--", "ls", "-l").get(),
                       .run(envFiles: ["a.env", "b.env"], masking: false, command: ["ls", "-l"]))
        XCTAssertEqual(try parse("inject").get(), .inject(input: nil, output: nil, force: false))
        XCTAssertEqual(try parse("inject", "-i", "in.tpl", "-o", "out", "-f").get(),
                       .inject(input: "in.tpl", output: "out", force: true))
        XCTAssertEqual(try parse("inject", "--in-file", "in.tpl", "--out-file", "out", "--force").get(),
                       .inject(input: "in.tpl", output: "out", force: true))
    }

    func testRunKeepsFlagsAfterTheSeparatorForTheCommand() throws {
        XCTAssertEqual(try parse("run", "--", "ls", "--no-masking").get(),
                       .run(envFiles: [], masking: true, command: ["ls", "--no-masking"]))
    }

    func testUsageErrors() {
        let bad: [[String]] = [
            ["run", "echo"], ["run", "--"], ["run"], ["run", "--env-file"], ["read", "notaref"], ["read"],
            ["status", "--bogus"], ["unlock", "extra"], ["get"], ["get", "a", "b"], ["frobnicate"],
            ["inject", "-i"], ["list", "a", "b"],
        ]
        for arguments in bad {
            if case .success(let command) = CLICommand.parse(arguments) {
                XCTFail("\(arguments) parsed as \(command)")
            }
        }
    }

    // MARK: Install in Terminal

    @MainActor
    func testInstallCommandQuotesTheAppPath() {
        let command = CommandLineSettings.installCommand(app: URL(fileURLWithPath: "/Apps/Bob's Keywarden.app"))
        XCTAssertTrue(command.hasSuffix("sudo ln -sf '/Apps/Bob'\\''s Keywarden.app/Contents/Helpers/kw' /usr/local/bin/kw"),
                      command)
    }

    @MainActor
    func testInstallStateFollowsTheSymlink() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("kw-link-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("Applications/Keywarden.app")
        let other = root.appendingPathComponent("Old/Keywarden.app")
        let bin = root.appendingPathComponent("bin")
        try FileManager.default.createDirectory(at: bin, withIntermediateDirectories: true)
        let link = bin.appendingPathComponent("kw")

        XCTAssertEqual(CommandLineSettings.installState(link: link, app: app), .missing)

        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: app.path + "/Contents/Helpers/kw")
        XCTAssertEqual(CommandLineSettings.installState(link: link, app: app), .installed)

        // Relative links resolve against the link's folder, as the shell does.
        try FileManager.default.removeItem(at: link)
        try FileManager.default.createSymbolicLink(atPath: link.path,
                                                   withDestinationPath: "../Applications/Keywarden.app/Contents/Helpers/kw")
        XCTAssertEqual(CommandLineSettings.installState(link: link, app: app), .installed)

        try FileManager.default.removeItem(at: link)
        try FileManager.default.createSymbolicLink(atPath: link.path, withDestinationPath: other.path + "/Contents/Helpers/kw")
        XCTAssertEqual(CommandLineSettings.installState(link: link, app: app),
                       .otherCopy(other.path + "/Contents/Helpers/kw"))

        // A copied binary isn't tied to any app, so it is shown as another copy too.
        try FileManager.default.removeItem(at: link)
        try Data("#!/bin/sh\n".utf8).write(to: link)
        XCTAssertEqual(CommandLineSettings.installState(link: link, app: app), .otherCopy(link.path))
    }

    @MainActor
    func testInstallScriptRunsTheCommandAndRemovesItself() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("kw-test-\(UUID().uuidString).command")
        try Data(CommandLineSettings.installScript("echo 'it'\\''s running' && false").utf8).write(to: url)
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/zsh")
        process.arguments = [url.path]
        let output = Pipe()
        process.standardOutput = output
        try process.run()
        process.waitUntilExit()
        let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        XCTAssertTrue(text.contains("it's running"), text)
        XCTAssertTrue(text.contains("kw was not installed."), text)
        XCTAssertFalse(FileManager.default.fileExists(atPath: url.path), "the script deletes itself")
    }
}
