import AppKit
import Observation
import SwiftUI

/// The Quick Access bar's state. It reads the vault but never touches the main window's search,
/// selection or destination, and asks for the master password re-prompt itself.
@MainActor @Observable
final class QuickAccessModel {
    enum Action: Equatable {
        case move(Int), primary, copyUsername, copyPassword, copyCode, openWebsite, openInVault
        case showFields, back, close, unlock
    }

    let vault: VaultModel
    var query = "" {
        didSet {
            guard query != oldValue, !quiet else { return }
            fields = nil
            refresh()
        }
    }
    private(set) var results: [VaultItemSummary] = []
    private(set) var selectedID: String? {
        didSet { if selectedID != oldValue { updateAvailability() } }
    }
    /// The selected item's fields, while they are listed instead of the results.
    private(set) var fields: [CopyableField]?
    private(set) var fieldIndex = 0
    /// A detail fetch, re-prompt or unlock is in flight; its dialog may take key focus meanwhile.
    private(set) var busy = false {
        didSet { if oldValue && !busy { busyEnded() } }
    }
    /// Bumped on every reset; the view moves focus back to the search field.
    private(set) var focusToken = 0
    var message: String?

    @ObservationIgnored var close: () -> Void = {}
    @ObservationIgnored var openInVault: (String?) -> Void = { _ in }
    @ObservationIgnored var regainFocus: () -> Void = {}
    /// Called when a busy operation finishes, so the controller can restore the bar's focus.
    @ObservationIgnored var busyEnded: () -> Void = {}
    /// The item whose re-prompt was passed while the bar was open.
    @ObservationIgnored private var repromptPassedID: String?

    init(vault: VaultModel) {
        self.vault = vault
    }

    func reset() {
        query = ""
        fields = nil
        message = nil
        repromptPassedID = nil
        refresh()
        focusToken += 1
    }

    /// Clears state when the bar closes without selecting anything, so no item is decrypted after it's gone.
    func clearOnClose() {
        isOpen = false
        quiet = true
        query = ""
        quiet = false
        dropSecrets()
        message = nil
        focusToken += 1
    }

    /// Whether the bar is showing; vault changes only refresh an open bar.
    @ObservationIgnored var isOpen = false
    @ObservationIgnored private var quiet = false

    /// The vault's phase or items changed under an open bar.
    func vaultChanged(keepSelection: Bool) {
        guard isOpen else { return }
        refresh(keepSelection: keepSelection)
    }

    func refresh(keepSelection: Bool = false) {
        guard vault.phase == .unlocked else {
            results = []
            selectedID = nil
            return
        }
        results = VaultModel.quickMatches(vault.items, folders: vault.folders, query: query)
        if keepSelection, let selectedID, results.contains(where: { $0.id == selectedID }) { return }
        selectedID = results.first?.id
    }

    /// Forgets everything decrypted, when the vault locks or signs out.
    func dropSecrets() {
        fields = nil
        results = []
        selectedID = nil
        repromptPassedID = nil
    }

    func select(_ id: String) {
        selectedID = id
    }

    /// What the selected item can copy, so the footer offers only keys that do something.
    struct Available: Equatable {
        var username = false, password = false, code = false, website = false
        /// Return copies a value; without one it opens the item in Keywarden.
        var primary = false
        var fields = false
    }

    /// Nil until the selected item's detail is read.
    private(set) var available: Available?
    @ObservationIgnored private var availabilityTask: Task<Void, Never>?

    /// Reads the selected item once it stays selected briefly, keeping only which fields exist.
    private func updateAvailability() {
        availabilityTask?.cancel()
        available = nil
        guard let id = selectedID, vault.phase == .unlocked else { return }
        availabilityTask = Task { [weak self] in
            // Holding an arrow key moves the selection faster than items need decrypting.
            try? await Task.sleep(for: .milliseconds(80))
            guard !Task.isCancelled, let detail = try? await SDKClient.shared.item(id: id),
                  !Task.isCancelled, let self, self.selectedID == id, self.vault.phase == .unlocked else { return }
            self.available = Self.available(in: detail)
        }
    }

    static func available(in detail: ItemDetail) -> Available {
        let fields = detail.copyableFields
        let ids = Set(fields.map(\.id))
        return Available(username: ids.contains(CopyableField.username), password: ids.contains(CopyableField.password),
                         code: ids.contains(CopyableField.totp), website: detail.launchURL != nil,
                         primary: primaryField(fields) != nil, fields: !fields.isEmpty)
    }

    /// The key hints under the list: only the keys that do something for the selected item.
    static func footer(available: Available?, showingFields: Bool) -> String {
        if showingFields {
            return ["↩ " + String(localized: "Copy"), "← " + String(localized: "Back")].joined(separator: " · ")
        }
        var hints: [String] = []
        if let available {
            if available.primary { hints.append("↩ " + String(localized: "Copy")) }
            if available.username { hints.append("⌘U " + String(localized: "Username")) }
            if available.password { hints.append("⌘P " + String(localized: "Password")) }
            if available.code { hints.append("⌘T " + String(localized: "One-time code")) }
            if available.fields { hints.append("→ " + String(localized: "All Fields")) }
            if available.website { hints.append("⇧⌘O " + String(localized: "Website")) }
        }
        hints.append("⌘O " + String(localized: "Open Vault"))
        return hints.joined(separator: " · ")
    }

    func perform(_ action: Action) async {
        guard vault.phase == .unlocked else {
            switch action {
            case .close: close()
            case .unlock, .primary: await unlock()
            default: break
            }
            return
        }
        message = nil
        switch action {
        case .move(let offset):
            if let fields {
                fieldIndex = min(max(fieldIndex + offset, 0), max(fields.count - 1, 0))
            } else if !results.isEmpty {
                let current = results.firstIndex { $0.id == selectedID } ?? 0
                selectedID = results[min(max(current + offset, 0), results.count - 1)].id
            }
        case .close:
            if fields != nil { fields = nil } else { close() }
        case .back:
            fields = nil
        case .unlock:
            break
        case .showFields:
            guard let detail = await loadDetail() else { return }
            let copyable = detail.copyableFields
            if copyable.isEmpty {
                message = String(localized: "Nothing to copy.")
                fields = nil
            } else {
                fields = copyable
                fieldIndex = 0
            }
        case .primary:
            if let fields, fields.indices.contains(fieldIndex) {
                guard let detail = await loadDetail() else { return }
                await copy(fields[fieldIndex], from: detail)
                return
            }
            guard let detail = await loadDetail() else { return }
            if let field = Self.primaryField(detail.copyableFields) {
                await copy(field, from: detail)
            } else {
                openInVault(detail.id)
                close()
            }
        case .copyUsername: await copyField(CopyableField.username)
        case .copyPassword: await copyField(CopyableField.password)
        case .copyCode: await copyField(CopyableField.totp)
        case .openWebsite:
            guard let detail = await loadDetail() else { return }
            if let url = detail.launchURL {
                NSWorkspace.shared.open(url)
                close()
            } else {
                NSSound.beep()
            }
        case .openInVault:
            openInVault(selectedID)
            close()
        }
    }

    /// What Return copies: the password, else the first secret, code or plain value.
    static func primaryField(_ fields: [CopyableField]) -> CopyableField? {
        fields.first { $0.id == CopyableField.password }
            ?? fields.first { $0.kind == .secret }
            ?? fields.first { $0.kind == .totp }
            ?? fields.first { $0.kind == .text }
    }

    private func unlock() async {
        guard !busy else { return }
        if vault.phase == .locked, vault.biometricEnabled {
            busy = true
            await vault.unlockBiometrics()
            busy = false
            if let error = vault.errorMessage {
                message = error
                vault.errorMessage = nil
            }
            if vault.phase == .unlocked {
                refresh()
                regainFocus()
            }
        } else if vault.phase == .locked || vault.phase == .loggedOut {
            openInVault(nil)
            close()
        }
    }

    private func copyField(_ id: String) async {
        guard let detail = await loadDetail() else { return }
        guard let field = detail.copyableFields.first(where: { $0.id == id }) else {
            NSSound.beep()
            return
        }
        await copy(field, from: detail)
    }

    private func copy(_ field: CopyableField, from detail: ItemDetail) async {
        if field.kind == .totp {
            busy = true
            defer { busy = false }
            guard let code = try? await vault.totpCode(detail.id), vault.phase == .unlocked else {
                message = String(localized: "Couldn’t read the item.")
                return
            }
            SecureClipboard.copy(code.code, hidesApp: false)
        } else {
            SecureClipboard.copy(field.value, hidesApp: false)
        }
        close()
    }

    /// The selected item's detail, after its master password re-prompt when it has one.
    private func loadDetail() async -> ItemDetail? {
        guard let id = selectedID, !busy else { return nil }
        busy = true
        defer { busy = false }
        guard let detail = try? await SDKClient.shared.item(id: id), vault.phase == .unlocked, selectedID == id else {
            if vault.phase == .unlocked { message = String(localized: "Couldn’t read the item.") }
            return nil
        }
        if detail.item.reprompt, repromptPassedID != id {
            guard await Reprompt.authenticate(detail.item.name), vault.phase == .unlocked, selectedID == id
            else { return nil }
            repromptPassedID = id
            regainFocus()
        }
        return detail
    }
}

/// The bar's keys. Arrow keys come with `.numericPad` and `.function`, which are ignored.
enum QuickAccessKeys {
    static func action(for event: NSEvent, caretAtEnd: Bool, showingFields: Bool) -> QuickAccessModel.Action? {
        let flags = event.modifierFlags.intersection([.command, .option, .control, .shift])
        if flags.isEmpty {
            switch event.keyCode {
            case 125: return .move(1)
            case 126: return .move(-1)
            case 36, 76: return .primary
            case 53: return .close
            case 124: return caretAtEnd && !showingFields ? .showFields : nil
            case 123: return showingFields ? .back : nil
            default: return nil
            }
        }
        let character = event.charactersIgnoringModifiers?.lowercased()
        if flags == .command {
            switch character {
            case "u": return .copyUsername
            case "p": return .copyPassword
            case "t": return .copyCode
            case "o": return .openInVault
            default: return nil
            }
        }
        if flags == [.command, .shift], character == "o" { return .openWebsite }
        return nil
    }
}

struct QuickAccessView: View {
    @Bindable var model: QuickAccessModel
    @FocusState private var searchFocused: Bool

    var body: some View {
        VStack(spacing: 0) {
            card
            Spacer(minLength: 0)
        }
        .padding(24)
    }

    private var card: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "magnifyingglass")
                    .font(.title2)
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                TextField("Search Keywarden", text: $model.query)
                    .textFieldStyle(.plain)
                    .font(.title2)
                    .focused($searchFocused)
                    .accessibilityIdentifier("quickAccessSearch")
                    .disabled(model.vault.phase != .unlocked)
                if model.busy {
                    ProgressView().controlSize(.small)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            Divider()
            content
            if let message = model.message {
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 6)
            }
            if model.vault.phase == .unlocked {
                Divider()
                Text(verbatim: footer)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
            }
        }
        .frame(width: 640)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .shadow(color: .black.opacity(0.3), radius: 18, y: 8)
        .onChange(of: model.focusToken, initial: true) { searchFocused = true }
        .onChange(of: model.vault.items) { model.vaultChanged(keepSelection: true) }
        .onChange(of: model.vault.phase) { model.vaultChanged(keepSelection: false) }
    }

    @ViewBuilder private var content: some View {
        switch model.vault.phase {
        case .unlocked:
            if let fields = model.fields {
                fieldList(fields)
            } else if model.results.isEmpty, !model.query.trimmingCharacters(in: .whitespaces).isEmpty {
                ContentUnavailableView.search(text: model.query)
                    .frame(height: 180)
            } else {
                resultList
            }
        case .locked:
            VStack(spacing: 8) {
                Image("MenuBarLocked")
                    .accessibilityHidden(true)
                Text("Vault Locked").font(.headline)
                Text(verbatim: model.vault.email).foregroundStyle(.secondary)
                Button(model.vault.biometricEnabled ? "Unlock with Touch ID" : "Open Keywarden to Unlock") {
                    Task { await model.perform(.unlock) }
                }
                .keyboardShortcut(.defaultAction)
            }
            .padding(24)
            .frame(maxWidth: .infinity)
        case .loggedOut:
            VStack(spacing: 8) {
                Text("Signed out").font(.headline)
                Button("Open Keywarden to Sign In") { Task { await model.perform(.unlock) } }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(24)
            .frame(maxWidth: .infinity)
        case .loading:
            ProgressView()
                .padding(24)
                .frame(maxWidth: .infinity)
        }
    }

    private var resultList: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(model.results) { item in
                        ItemRow(item: item, iconURL: model.vault.iconURL(item.iconHost))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 2)
                            .background(highlight(item.id == model.selectedID))
                            .contentShape(Rectangle())
                            .onTapGesture {
                                model.select(item.id)
                                Task { await model.perform(.primary) }
                            }
                            .id(item.id)
                    }
                }
                .padding(8)
                // Rebuilt per query rather than diffed: diffing rows froze the vault list.
                .id(model.query)
            }
            .frame(maxHeight: 352)
            .fixedSize(horizontal: false, vertical: true)
            .onChange(of: model.selectedID) { _, id in
                if let id { proxy.scrollTo(id) }
            }
        }
    }

    private func fieldList(_ fields: [CopyableField]) -> some View {
        ScrollView {
            LazyVStack(spacing: 0) {
                ForEach(Array(fields.enumerated()), id: \.offset) { index, field in
                    HStack {
                        Text(verbatim: field.label)
                            .foregroundStyle(.secondary)
                            .frame(width: 160, alignment: .leading)
                        Text(verbatim: field.kind == .secret || field.kind == .totp ? "••••••••" : field.value)
                            .lineLimit(1)
                        Spacer(minLength: 0)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(highlight(index == model.fieldIndex))
                }
            }
            .padding(8)
        }
        .frame(maxHeight: 352)
        .fixedSize(horizontal: false, vertical: true)
    }

    private func highlight(_ selected: Bool) -> some View {
        RoundedRectangle(cornerRadius: 6, style: .continuous)
            .fill(selected ? Color.accentColor.opacity(0.18) : .clear)
    }

    private var footer: String {
        QuickAccessModel.footer(available: model.available, showingFields: model.fields != nil)
    }
}

/// Owns the Quick Access panel: where it appears, its keys, and when it goes away.
@MainActor
final class QuickAccessController: NSObject, NSWindowDelegate {
    let model: QuickAccessModel
    private let settings: AppSettings
    private let panel: FloatingPanel
    private var monitor: Any?
    private static let size = NSSize(width: 688, height: 520)

    init(vault: VaultModel, settings: AppSettings, openInVault: @escaping (String?) -> Void) {
        let model = QuickAccessModel(vault: vault)
        self.model = model
        self.settings = settings
        let host = NSHostingView(rootView: QuickAccessView(model: model))
        host.frame = NSRect(origin: .zero, size: Self.size)
        panel = FloatingPanel(identifier: "quickAccess", level: .floating, content: host)
        panel.setContentSize(Self.size)
        super.init()
        panel.delegate = self
        model.close = { [weak self] in self?.hide() }
        model.openInVault = openInVault
        model.regainFocus = { [weak self] in self?.regain() }
        model.busyEnded = { [weak self] in self?.regain() }
    }

    var isVisible: Bool { panel.isVisible }

    #if DEBUG
    var panelForTesting: NSPanel { panel }
    #endif

    func toggle() {
        if isVisible { hide() } else { show() }
    }

    func show() {
        model.reset()
        let mouse = NSEvent.mouseLocation
        if let screen = NSScreen.screens.first(where: { NSMouseInRect(mouse, $0.frame, false) }) ?? NSScreen.main {
            let frame = screen.visibleFrame
            panel.setFrameTopLeftPoint(NSPoint(x: frame.midX - Self.size.width / 2, y: frame.maxY - frame.height * 0.2))
        }
        model.isOpen = true
        panel.makeKeyAndOrderFront(nil)
        installMonitor()
        if model.vault.phase == .locked, model.vault.biometricEnabled, settings.autoTouchID {
            Task { await model.perform(.unlock) }
        }
    }

    func hide() {
        model.isOpen = false
        if let monitor { NSEvent.removeMonitor(monitor) }
        monitor = nil
        panel.orderOut(nil)
        model.clearOnClose()
    }

    /// Puts the bar back in front after a dialog it waited on closed; a bar hidden meanwhile stays hidden.
    private func regain() {
        guard model.isOpen, panel.isVisible else { return }
        installMonitor()
        if !panel.isKeyWindow { panel.makeKeyAndOrderFront(nil) }
    }

    func windowDidResignKey(_ notification: Notification) {
        // Touch ID and the re-prompt dialog take key focus while the model waits on them;
        // `busyEnded` brings the bar back (or leaves it hidden) once they're done.
        if !model.busy { hide() }
    }

    private func installMonitor() {
        guard monitor == nil else { return }
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            let target = event.window
            // The panel's state, read on the main actor; the event itself can't cross into it.
            let state: (caretAtEnd: Bool, showingFields: Bool)? = MainActor.assumeIsolated {
                guard let self, target === self.panel else { return nil }
                var caretAtEnd = true
                if let editor = self.panel.firstResponder as? NSTextView {
                    let range = editor.selectedRange()
                    caretAtEnd = range.length == 0 && range.location == (editor.string as NSString).length
                }
                return (caretAtEnd, self.model.fields != nil)
            }
            guard let state, let action = QuickAccessKeys.action(
                for: event, caretAtEnd: state.caretAtEnd, showingFields: state.showingFields) else { return event }
            MainActor.assumeIsolated {
                guard let model = self?.model else { return }
                Task { await model.perform(action) }
            }
            return nil
        }
    }
}
