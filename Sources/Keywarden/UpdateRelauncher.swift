import AppKit
import Observation

/// Homebrew and drag-installs replace the bundle under a running Keywarden. Browsers and `kw` check
/// the running app against its bundle on disk, so they can't reach the old process any more. It
/// relaunches into the new copy: at once unless the vault is unlocked, otherwise when it locks.
@MainActor @Observable
final class UpdateRelauncher {
    enum Decision: Equatable { case none, now, whenLocked }

    /// A newer copy is installed; the relaunch waits for the vault to lock.
    private(set) var pending = false

    @ObservationIgnored private let model: VaultModel
    @ObservationIgnored private let bundle = Bundle.main.bundleURL
    @ObservationIgnored private let runningVersion = Bundle.main.infoDictionary?["CFBundleVersion"] as? String
    /// Whether a Keywarden window is open, so the new copy opens one too.
    @ObservationIgnored var windowOpen: () -> Bool = { false }
    @ObservationIgnored private var timer: Timer?
    @ObservationIgnored private var checking = false
    @ObservationIgnored private var relaunching = false

    init(model: VaultModel) {
        self.model = model
    }

    /// Relaunches only for a different build whose signature checks out: a half-copied bundle fails
    /// that check and is retried on the next look.
    static func decide(running: String?, onDisk: String?, verified: Bool, phase: VaultModel.Phase) -> Decision {
        guard let running, let onDisk, running != onDisk, verified else { return .none }
        return phase == .unlocked ? .whenLocked : .now
    }

    static func diskVersion(of bundle: URL) -> String? {
        let info = NSDictionary(contentsOf: bundle.appendingPathComponent("Contents/Info.plist")) as? [String: Any]
        return info?["CFBundleVersion"] as? String
    }

    func start() {
        timer = Timer.scheduledTimer(withTimeInterval: 20, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.check() }
        }
        NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: NSApp,
                                               queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.check() }
        }
    }

    /// Called whenever the vault's phase changes: a pending relaunch runs once it isn't unlocked.
    func phaseChanged(_ phase: VaultModel.Phase) {
        if pending, phase != .unlocked { relaunch() }
    }

    func check() {
        guard !checking, !pending, !relaunching,
              let onDisk = Self.diskVersion(of: bundle), onDisk != runningVersion else { return }
        checking = true
        let bundle = bundle
        Task {
            // Checking the whole bundle's signature reads every file in it, so not on the main thread.
            let verified = await Task.detached(priority: .utility) {
                guard let team = try? PeerIdentity.currentTeam() else { return false }
                return (try? PeerIdentity.verifySignedApp(at: bundle, team: team)) != nil
            }.value
            checking = false
            switch Self.decide(running: runningVersion, onDisk: onDisk, verified: verified, phase: model.phase) {
            case .none: break
            case .now: relaunch()
            case .whenLocked: pending = true
            }
        }
    }

    /// Quits and starts the installed copy once this one has exited, since a second instance would
    /// hand off to this one and quit.
    func relaunch() {
        guard !relaunching else { return }
        let script = """
            while /bin/kill -0 "$1" 2>/dev/null; do /bin/sleep 0.2; done
            if [ "$3" = 1 ]; then exec /usr/bin/open "$2"; else exec /usr/bin/open -g "$2" --args --background; fi
            """
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sh")
        process.arguments = ["-c", script, "relaunch", String(getpid()), bundle.path, windowOpen() ? "1" : "0"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        // Without a successor running, staying on the old copy beats quitting.
        guard (try? process.run()) != nil else { return }
        relaunching = true
        // Not inside the caller's main-actor task: termination waits for another main-actor task to
        // lock the vault, which can't run while this one still occupies the main queue.
        RunLoop.main.perform { MainActor.assumeIsolated { NSApp.terminate(nil) } }
    }
}
