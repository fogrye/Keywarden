import AppKit
import LocalAuthentication
import Observation
import SwiftUI

/// What the popup shows and what the user did to it.
@MainActor @Observable
private final class CLIApprovalState {
    var confirming = false
    var waitingForUnlock = false
    /// The vault is locked, so items named only by id are not identified yet.
    var vaultLocked = false
    @ObservationIgnored var denied = false
    @ObservationIgnored var workDone = false
}

/// Shows one approval popup at a time for `kw` requests and reports the user's answer. The popup is
/// ordered front without taking key focus, so a Return typed into the terminal cannot approve.
@MainActor
final class CLIApprovalCoordinator {
    static let timeout: Duration = .seconds(90)
    static let maxPending = 4

    private let model: VaultModel
    private let openVault: () -> Void
    private let authenticate: @MainActor (String) async -> Bool
    private var active = false
    private var queue: [CheckedContinuation<Void, Never>] = []
    private var panel: FloatingPanel?

    /// `authenticate` shows the system prompt with the given reason and reports success.
    init(model: VaultModel, openVault: @escaping () -> Void,
         authenticate: @escaping @MainActor (String) async -> Bool = { reason in
             await Task.detached { BiometricCoordinator.shared.approvedForCLI(reason: reason) }.value
         }) {
        self.model = model
        self.openVault = openVault
        self.authenticate = authenticate
    }

    #if DEBUG
    var panelForTesting: NSPanel? { panel }
    #endif

    func authorize(_ request: CLIAccessRequest) async -> CLIAuthorization {
        if active {
            guard queue.count < Self.maxPending else { return .busy }
            await withCheckedContinuation { queue.append($0) }
        }
        else { active = true }
        defer {
            if queue.isEmpty { active = false }
            else { queue.removeFirst().resume() }
        }
        // A client that hung up while waiting its turn needs no popup.
        guard !Task.isCancelled else { return .denied }
        return await present(request)
    }

    /// Keywarden's own Touch ID unlock is on and the Mac can evaluate it.
    private var touchIDUsable: Bool {
        model.biometricEnabled
            && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    private func present(_ request: CLIAccessRequest) async -> CLIAuthorization {
        let state = CLIApprovalState()
        state.vaultLocked = model.phase != .unlocked
        let view = CLIApprovalHost(request: request, state: state)
        let host = NSHostingView(rootView: view)
        host.frame = NSRect(origin: .zero, size: host.fittingSize)
        let panel = FloatingPanel(identifier: "cliApproval", level: .modalPanel, content: host)
        panel.setContentSize(host.fittingSize)
        let size = host.fittingSize
        let mouse = NSEvent.mouseLocation
        if let screen = NSScreen.screens.first(where: { NSMouseInRect(mouse, $0.frame, false) }) ?? NSScreen.main {
            let frame = screen.visibleFrame
            panel.setFrameTopLeftPoint(NSPoint(x: frame.midX - size.width / 2, y: frame.maxY - frame.height * 0.2))
        }
        self.panel = panel
        panel.orderFrontRegardless()
        let result = await decide(request, state: state)
        BiometricCoordinator.shared.cancel(BiometricCoordinator.cliConnection)
        panel.orderOut(nil)
        panel.contentView = nil
        self.panel = nil
        return result
    }

    private func decide(_ request: CLIAccessRequest, state: CLIApprovalState) async -> CLIAuthorization {
        let model = self.model
        let authenticate = self.authenticate
        let reason = String(localized: "let \(request.caller.app) use vault items from \(model.email)",
                            comment: "Touch ID prompt: “Keywarden is trying to …”")
        let unlockReason = String(localized: "unlock \(model.email) and let \(request.caller.app) use vault items",
                                  comment: "Touch ID prompt: “Keywarden is trying to …”")
        let deadline = ContinuousClock.now + Self.timeout

        // Every approval is a system authentication; `work` is the one in flight.
        func confirm() -> Task<CLIAuthorization, Never> {
            state.confirming = true
            return Task { @MainActor in
                let ok = await authenticate(reason)
                state.workDone = true
                return ok ? .approved : .denied
            }
        }
        var work: Task<CLIAuthorization, Never>?

        if model.phase == .unlocked {
            work = confirm()
        }
        else if touchIDUsable {
            // One touch unlocks the vault and approves.
            state.confirming = true
            work = Task { @MainActor in
                let unlocked = await model.unlockBiometrics(reason: unlockReason,
                                                            connection: BiometricCoordinator.cliConnection)
                state.workDone = true
                return unlocked ? .approved : .denied
            }
        }
        else {
            state.waitingForUnlock = true
            openVault()
        }

        var outcome: CLIAuthorization?
        while outcome == nil {
            state.vaultLocked = model.phase != .unlocked
            if state.denied { outcome = .denied }
            else if Task.isCancelled { outcome = .denied }
            else if ContinuousClock.now >= deadline { outcome = .timedOut }
            else if let work {
                if state.workDone { outcome = await work.value }
            }
            else if state.waitingForUnlock, model.phase == .unlocked {
                state.waitingForUnlock = false
                if request.kind == .unlock { outcome = .approved }
                else { work = confirm() }
            }
            if outcome == nil { try? await Task.sleep(for: .milliseconds(250)) }
        }
        if let work, !state.workDone {
            // Dismiss the system prompt, then let the task wind down.
            BiometricCoordinator.shared.cancel(BiometricCoordinator.cliConnection)
            work.cancel()
            _ = await work.value
        }
        return outcome ?? .denied
    }
}

/// Binds the popup to the coordinator's live state.
private struct CLIApprovalHost: View {
    let request: CLIAccessRequest
    let state: CLIApprovalState

    var body: some View {
        CLIApprovalView(request: request, waitingForUnlock: state.waitingForUnlock, confirming: state.confirming,
                        vaultLocked: state.vaultLocked, onDeny: { state.denied = true })
    }
}

/// How the popup writes out what a process asked for. The text comes from an untrusted process, so
/// nothing is hidden: commands are shell-quoted, invisible and direction-changing characters are
/// spelled out, and long text scrolls instead of being cut.
enum CLIApprovalText {
    /// Control, format (including bidi and zero-width) and line-separator characters, as `\u{…}`.
    static func escape(_ text: String) -> String {
        var out = ""
        for scalar in text.unicodeScalars {
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator:
                out += "\\u{" + String(scalar.value, radix: 16, uppercase: true) + "}"
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    private static let shellSafe = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_@%+=:,./-")

    static func quote(_ argument: String) -> String {
        if !argument.isEmpty, argument.allSatisfy({ shellSafe.contains($0) }) { return argument }
        return "'" + argument.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// The argv as a shell would read it, with unprintable characters escaped.
    static func command(_ argv: [String]) -> String {
        escape(argv.map(quote).joined(separator: " "))
    }
}

/// Monospaced, selectable and complete; scrolls beyond 120 pt.
private struct ScrollingMonospaced<Content: View>: View {
    let content: Content

    init(@ViewBuilder content: () -> Content) { self.content = content() }

    var body: some View {
        ScrollView {
            content
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxHeight: 120)
        .fixedSize(horizontal: false, vertical: true)
    }
}

struct CLIApprovalView: View {
    let request: CLIAccessRequest
    let waitingForUnlock: Bool
    var confirming = false
    var vaultLocked = false
    let onDeny: () -> Void

    private var title: String {
        let app = request.caller.app
        switch request.kind {
        case .unlock: return String(localized: "\(app) wants to unlock Keywarden")
        case .browse: return String(localized: "\(app) wants to list your vault items")
        case .print: return String(localized: "\(app) wants to read these values")
        case .inject: return String(localized: "\(app) wants to run a command with these values")
        }
    }

    private var caption: String? {
        switch request.kind {
        case .unlock: return nil
        case .browse: return String(localized: "Names, usernames and websites only. No passwords.")
        case .print: return String(localized: "The values are printed to the requesting process.")
        case .inject:
            if !request.masking {
                return String(localized: "The values go to the command’s environment and can appear in its output.")
            }
            return String(localized: "The values go to the command’s environment and are hidden in its output.")
        }
    }

    private var icon: NSImage? {
        request.caller.appPID.flatMap { NSRunningApplication(processIdentifier: $0)?.icon }
    }

    private func entryLine(_ entry: CLIAccessRequest.Entry) -> String {
        var line = CLIApprovalText.escape(entry.label.map { "\($0) ← \(entry.reference)" } ?? entry.reference)
        if let name = entry.itemName { line += " (\(CLIApprovalText.escape(name)))" }
        else if vaultLocked { line += " " + String(localized: "(name shown after unlock)") }
        return line
    }

    var body: some View {
        VStack {
            card
            Spacer(minLength: 0)
        }
        .padding(24)
    }

    private var card: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 12) {
                if let icon {
                    Image(nsImage: icon).resizable().frame(width: 44, height: 44)
                }
                else {
                    Image(systemName: "terminal").font(.system(size: 30)).frame(width: 44, height: 44)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.headline).fixedSize(horizontal: false, vertical: true)
                    if let caption {
                        Text(caption).font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            Divider()
            row("Requested by") {
                Text(verbatim: CLIApprovalText.escape((request.caller.chain + ["kw"]).joined(separator: " › ")))
                    .textSelection(.enabled)
            }
            if request.kind == .inject, !request.command.isEmpty {
                row("Command") {
                    ScrollingMonospaced {
                        Text(verbatim: CLIApprovalText.command(request.command))
                    }
                }
            }
            if !request.entries.isEmpty {
                row("Items") {
                    ScrollingMonospaced {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(Array(request.entries.enumerated()), id: \.offset) { _, entry in
                                Text(verbatim: entryLine(entry))
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                    }
                }
            }
            if waitingForUnlock {
                Text("Unlock Keywarden to continue.").font(.callout).foregroundStyle(.secondary)
            }
            else if confirming {
                Text("Confirm with Touch ID to continue.").font(.callout).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Deny", action: onDeny)
                    .accessibilityIdentifier("cliDeny")
            }
        }
        .padding(20)
        .frame(width: 460)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .shadow(color: .black.opacity(0.3), radius: 18, y: 8)
    }

    private func row<Content: View>(_ label: LocalizedStringKey, @ViewBuilder content: () -> Content) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).foregroundStyle(.secondary).frame(width: 90, alignment: .trailing)
            content().frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
