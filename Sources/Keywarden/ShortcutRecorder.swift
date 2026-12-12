import AppKit
import Carbon.HIToolbox
import SwiftUI

/// A settings row that records a global shortcut: click, press the combination, done.
struct ShortcutRecorder: View {
    let title: LocalizedStringKey
    let subtitle: LocalizedStringKey
    @Binding var combo: KeyCombo?
    /// The other global shortcut; one combination can't trigger two actions.
    let other: KeyCombo?
    let action: GlobalHotkeys.Action
    let hotkeys: GlobalHotkeys?

    @State private var recording = false
    @State private var monitor: Any?
    @State private var swallowToggle = false

    enum Outcome: Equatable { case cancel, clear, set(KeyCombo), reject }

    static func outcome(for event: NSEvent, other: KeyCombo?) -> Outcome {
        let modifiers = event.modifierFlags.intersection([.command, .option, .control, .shift])
        if modifiers.isEmpty {
            if Int(event.keyCode) == kVK_Escape { return .cancel }
            if Int(event.keyCode) == kVK_Delete { return .clear }
        }
        guard let combo = KeyCombo(event: event), combo != other else { return .reject }
        return .set(combo)
    }

    private var identifier: String {
        action == .quickAccess ? "shortcut.quickAccess" : "shortcut.showVault"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                VStack(alignment: .leading) {
                    Text(title)
                    Text(subtitle).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Button(action: toggleRecording) {
                    if recording {
                        Text("Type shortcut…")
                    } else if let combo {
                        Text(verbatim: combo.display)
                    } else {
                        Text("Record Shortcut")
                    }
                }
                .accessibilityIdentifier(identifier)
                if combo != nil && !recording {
                    Button("Clear shortcut", systemImage: "xmark.circle.fill") { combo = nil }
                        .labelStyle(.iconOnly)
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                }
            }
            if hotkeys?.failed.contains(action) == true {
                Text("macOS or another app already uses this shortcut.")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
        }
        .onDisappear(perform: stop)
    }

    private func toggleRecording() {
        // The click that ended recording (mouse-down in the monitor) still delivers its action on mouse-up.
        if swallowToggle { swallowToggle = false; return }
        if recording { stop() } else { start() }
    }

    /// After a click ends recording, swallows the button action that same click is about to fire.
    private func swallowClickAction() {
        swallowToggle = true
        final class Box { var token: Any? }
        let box = Box()
        let flag = $swallowToggle
        box.token = NSEvent.addLocalMonitorForEvents(matching: .leftMouseUp) { event in
            if let token = box.token { NSEvent.removeMonitor(token) }
            box.token = nil
            // Runs after the click has been dispatched, so a click elsewhere doesn't leave it set.
            DispatchQueue.main.async { flag.wrappedValue = false }
            return event
        }
    }

    private func start() {
        recording = true
        hotkeys?.suspend()
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown]) { event in
            if event.type == .leftMouseDown {
                stop()
                swallowClickAction()
                return event
            }
            switch Self.outcome(for: event, other: other) {
            case .cancel: stop()
            case .clear: combo = nil; stop()
            case .set(let new): combo = new; stop()
            case .reject: NSSound.beep()
            }
            return nil
        }
    }

    private func stop() {
        guard recording else { return }
        recording = false
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        hotkeys?.resume()
    }
}
