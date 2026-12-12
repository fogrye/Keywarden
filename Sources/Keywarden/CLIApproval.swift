import AppKit
import LocalAuthentication
import Observation
import SwiftUI

/// What the popup shows and what the user did to it.
@MainActor @Observable
private final class CLIApprovalState {
    enum Click { case approve, deny }
    var needsClick = false
    var waitingForUnlock = false
    @ObservationIgnored var click: Click?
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
    private var active = false
    private var queue: [CheckedContinuation<Void, Never>] = []
    private var panel: FloatingPanel?

    init(model: VaultModel, openVault: @escaping () -> Void) {
        self.model = model
        self.openVault = openVault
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

    private var touchIDUsable: Bool {
        model.biometricEnabled
            && LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    private func present(_ request: CLIAccessRequest) async -> CLIAuthorization {
        let state = CLIApprovalState()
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
        BiometricCoordinator.shared.cancel(BiometricCoordinator.appConnection)
        panel.orderOut(nil)
        panel.contentView = nil
        self.panel = nil
        return result
    }

    private func decide(_ request: CLIAccessRequest, state: CLIApprovalState) async -> CLIAuthorization {
        let model = self.model
        let reason = String(localized: "let \(request.caller.app) use vault items from \(model.email)",
                            comment: "Touch ID prompt: “Keywarden is trying to …”")
        let deadline = ContinuousClock.now + Self.timeout
        let usable = touchIDUsable

        // Rows that ask for Touch ID run it as `work`; the others wait for a click or the unlock.
        var work: Task<CLIAuthorization, Never>?

        switch (model.phase == .unlocked, usable) {
        case (false, true):
            work = Task { @MainActor in
                await model.unlockBiometrics()
                state.workDone = true
                return model.phase == .unlocked ? .approved : .denied
            }
        case (true, true):
            work = Task { @MainActor in
                let ok = await Task.detached { BiometricCoordinator.shared.approvedInApp(reason: reason) }.value
                state.workDone = true
                return ok ? .approved : .denied
            }
        case (false, false):
            state.waitingForUnlock = true
            state.needsClick = request.kind != .unlock
            openVault()
        case (true, false):
            state.needsClick = true
        }

        var outcome: CLIAuthorization?
        while outcome == nil {
            if state.click == .deny { outcome = .denied }
            else if Task.isCancelled { outcome = .denied }
            else if ContinuousClock.now >= deadline { outcome = .timedOut }
            else if let work {
                if state.workDone { outcome = await work.value }
            }
            else if state.waitingForUnlock {
                if model.phase == .unlocked {
                    state.waitingForUnlock = false
                    if request.kind == .unlock { outcome = .approved }
                }
            }
            else if state.click == .approve { outcome = .approved }
            if outcome == nil { try? await Task.sleep(for: .milliseconds(250)) }
        }
        if let work, !state.workDone {
            // Dismiss the Touch ID dialog, then let the task wind down.
            BiometricCoordinator.shared.cancel(BiometricCoordinator.appConnection)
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
        CLIApprovalView(request: request, needsClick: state.needsClick, waitingForUnlock: state.waitingForUnlock,
                        onApprove: { state.click = .approve }, onDeny: { state.click = .deny })
    }
}

struct CLIApprovalView: View {
    let request: CLIAccessRequest
    let needsClick: Bool
    let waitingForUnlock: Bool
    let onApprove: () -> Void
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
            // `kw run --no-masking` sends the flag in front of the command, so it is asked about separately.
            if request.command.first == "--no-masking" {
                return String(localized: "The values go to the command’s environment and can appear in its output.")
            }
            return String(localized: "The values go to the command’s environment and are hidden in its output.")
        }
    }

    private var icon: NSImage? {
        request.caller.appPID.flatMap { NSRunningApplication(processIdentifier: $0)?.icon }
    }

    private func entryLine(_ entry: CLIAccessRequest.Entry) -> String {
        var line = entry.label.map { "\($0) ← \(entry.reference)" } ?? entry.reference
        if let name = entry.itemName { line += " (\(name))" }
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
                Text(verbatim: (request.caller.chain + ["kw"]).joined(separator: " › "))
                    .textSelection(.enabled)
            }
            if request.kind == .inject, !request.command.isEmpty {
                row("Command") {
                    Text(verbatim: request.command.joined(separator: " "))
                        .font(.system(.body, design: .monospaced))
                        .lineLimit(3).truncationMode(.middle)
                        .help(request.command.joined(separator: " "))
                }
            }
            if !request.entries.isEmpty {
                row("Items") {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(request.entries.enumerated()), id: \.offset) { _, entry in
                            Text(verbatim: entryLine(entry))
                                .font(.system(.body, design: .monospaced))
                                .lineLimit(1).truncationMode(.middle)
                        }
                    }
                }
            }
            if waitingForUnlock {
                Text("Unlock Keywarden to continue.").font(.callout).foregroundStyle(.secondary)
            }
            HStack {
                Spacer()
                Button("Deny", action: onDeny)
                    .accessibilityIdentifier("cliDeny")
                if needsClick {
                    Button("Approve", action: onApprove)
                        .disabled(waitingForUnlock)
                        .accessibilityIdentifier("cliApprove")
                }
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
