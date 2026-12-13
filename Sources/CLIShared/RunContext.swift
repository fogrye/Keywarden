import Foundation

/// What a `kw` request is about besides its references: where it runs and which files it names.
/// The app folds this into the approval, so a changed executable or file asks again.
enum RunContext {
    /// An absolute path with symlinks resolved. Relative paths are taken from `cwd`.
    static func realPath(_ path: String, cwd: String) -> String {
        let url = path.hasPrefix("/") ? URL(fileURLWithPath: path) : URL(fileURLWithPath: path, relativeTo: URL(fileURLWithPath: cwd, isDirectory: true))
        return url.standardizedFileURL.resolvingSymlinksInPath().path
    }

    static func isRegularFile(_ path: String) -> Bool {
        var info = stat()
        return stat(path, &info) == 0 && (info.st_mode & S_IFMT) == S_IFREG
    }

    static func isExecutableFile(_ path: String) -> Bool {
        isRegularFile(path) && access(path, X_OK) == 0
    }

    /// The program `command` starts: a name with `/` is taken from `cwd`; a bare name is searched in `path`.
    static func executable(_ name: String, cwd: String, path: String?) -> String? {
        if name.contains("/") {
            let resolved = realPath(name, cwd: cwd)
            return isExecutableFile(resolved) ? resolved : nil
        }
        for directory in (path ?? "").split(separator: ":", omittingEmptySubsequences: false) {
            let base = directory.isEmpty ? "." : String(directory)
            let resolved = realPath(base + "/" + name, cwd: cwd)
            if isExecutableFile(resolved) { return resolved }
        }
        return nil
    }

    /// Real paths of the named files that exist as regular files, without repeats, in first-seen order.
    static func files(_ candidates: [String], cwd: String) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        for candidate in candidates where !candidate.isEmpty {
            let resolved = realPath(candidate, cwd: cwd)
            if isRegularFile(resolved), seen.insert(resolved).inserted { result.append(resolved) }
        }
        return result
    }

    static func current(command: [String] = [], envFiles: [String] = [], extraFiles: [String] = [],
                        environment: [String: String] = ProcessInfo.processInfo.environment) -> CLIRunContext {
        let cwd = realPath(FileManager.default.currentDirectoryPath, cwd: "/")
        let program = command.first.flatMap { executable($0, cwd: cwd, path: environment["PATH"]) }
        return CLIRunContext(cwd: cwd, executable: program,
                             files: files(envFiles + extraFiles + command.dropFirst(), cwd: cwd))
    }
}
