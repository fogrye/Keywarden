import AppKit
import Carbon.HIToolbox
import Observation

/// A global shortcut: a Carbon virtual key plus modifier mask, and the label shown for the key.
struct KeyCombo: Codable, Equatable, Sendable {
    let keyCode: UInt32
    let modifiers: UInt32
    let keyLabel: String

    /// ⌥⇧K (K for Keywarden): ⇧⌘Space belongs to 1Password.
    static let quickAccessDefault = KeyCombo(
        keyCode: UInt32(kVK_ANSI_K), modifiers: UInt32(optionKey | shiftKey), keyLabel: "K")

    init(keyCode: UInt32, modifiers: UInt32, keyLabel: String) {
        self.keyCode = keyCode
        self.modifiers = modifiers
        self.keyLabel = keyLabel
    }

    /// The key code and modifiers identify a shortcut; the label depends on the keyboard layout.
    static func == (lhs: KeyCombo, rhs: KeyCombo) -> Bool {
        lhs.keyCode == rhs.keyCode && lhs.modifiers == rhs.modifiers
    }

    /// The combo a key-down event spells, or nil when it would hijack typing: a global shortcut
    /// needs ⌘, ⌥ or ⌃, or must be a function key.
    init?(event: NSEvent) {
        let flags = event.modifierFlags.intersection([.command, .option, .control, .shift])
        let code = UInt32(event.keyCode)
        let isFunctionKey = Self.functionKeys[code] != nil
        guard !flags.isDisjoint(with: [.command, .option, .control]) || isFunctionKey else { return nil }
        var mask: UInt32 = 0
        if flags.contains(.command) { mask |= UInt32(cmdKey) }
        if flags.contains(.option) { mask |= UInt32(optionKey) }
        if flags.contains(.control) { mask |= UInt32(controlKey) }
        if flags.contains(.shift) { mask |= UInt32(shiftKey) }
        let label: String
        if let named = Self.namedKeys[code] ?? Self.functionKeys[code] {
            label = named
        } else if let typed = event.characters(byApplyingModifiers: [])?.uppercased(), !typed.isEmpty {
            label = typed
        } else {
            label = "#\(code)"
        }
        self.init(keyCode: code, modifiers: mask, keyLabel: label)
    }

    /// "⇧⌘Space": modifiers in the order macOS menus use, then the key.
    var display: String {
        var text = ""
        if modifiers & UInt32(controlKey) != 0 { text += "⌃" }
        if modifiers & UInt32(optionKey) != 0 { text += "⌥" }
        if modifiers & UInt32(shiftKey) != 0 { text += "⇧" }
        if modifiers & UInt32(cmdKey) != 0 { text += "⌘" }
        return text + keyLabel
    }

    private static let namedKeys: [UInt32: String] = [
        UInt32(kVK_Space): "Space", UInt32(kVK_Return): "↩", UInt32(kVK_Tab): "⇥",
        UInt32(kVK_Delete): "⌫", UInt32(kVK_ForwardDelete): "⌦", UInt32(kVK_Escape): "⎋",
        UInt32(kVK_LeftArrow): "←", UInt32(kVK_RightArrow): "→",
        UInt32(kVK_DownArrow): "↓", UInt32(kVK_UpArrow): "↑",
    ]

    private static let functionKeys: [UInt32: String] = {
        let codes = [kVK_F1, kVK_F2, kVK_F3, kVK_F4, kVK_F5, kVK_F6, kVK_F7, kVK_F8, kVK_F9, kVK_F10,
                     kVK_F11, kVK_F12, kVK_F13, kVK_F14, kVK_F15, kVK_F16, kVK_F17, kVK_F18, kVK_F19, kVK_F20]
        return Dictionary(uniqueKeysWithValues: codes.enumerated().map { (UInt32($1), "F\($0 + 1)") })
    }()
}

/// Registers Carbon hot keys, which work in every app without Accessibility permission.
@MainActor @Observable
final class GlobalHotkeys {
    enum Action: UInt32, CaseIterable, Sendable { case quickAccess = 1, showVault = 2 }

    @ObservationIgnored var onPress: ((Action) -> Void)?
    /// Actions macOS refused to register, because another app owns the combination.
    private(set) var failed: Set<Action> = []

    @ObservationIgnored private var refs: [Action: EventHotKeyRef] = [:]
    @ObservationIgnored private var combos: [Action: KeyCombo] = [:]
    @ObservationIgnored private var handlerRef: EventHandlerRef?
    @ObservationIgnored private var suspended = false

    func set(_ combo: KeyCombo?, for action: Action) {
        combos[action] = combo
        unregister(action)
        failed.remove(action)
        guard !suspended, let combo else { return }
        register(combo, for: action)
    }

    /// Frees every combination while the user records a new one, so the old shortcut doesn't fire.
    func suspend() {
        suspended = true
        for action in Action.allCases { unregister(action) }
    }

    func resume() {
        suspended = false
        for action in Action.allCases {
            failed.remove(action)
            if let combo = combos[action] { register(combo, for: action) }
        }
    }

    private func register(_ combo: KeyCombo, for action: Action) {
        installHandler()
        var ref: EventHotKeyRef?
        let id = EventHotKeyID(signature: OSType(0x4B57484B), id: action.rawValue)
        let status = RegisterEventHotKey(combo.keyCode, combo.modifiers, id, GetEventDispatcherTarget(), 0, &ref)
        if status == noErr, let ref { refs[action] = ref } else { failed.insert(action) }
    }

    private func unregister(_ action: Action) {
        if let ref = refs.removeValue(forKey: action) { UnregisterEventHotKey(ref) }
    }

    private func installHandler() {
        guard handlerRef == nil else { return }
        var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        let callback: EventHandlerUPP = { _, event, context in
            guard let event, let context else { return OSStatus(eventNotHandledErr) }
            var id = EventHotKeyID()
            let status = GetEventParameter(
                event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID),
                nil, MemoryLayout<EventHotKeyID>.size, nil, &id)
            guard status == noErr, let action = Action(rawValue: id.id) else { return OSStatus(eventNotHandledErr) }
            let hotkeys = Unmanaged<GlobalHotkeys>.fromOpaque(context).takeUnretainedValue()
            MainActor.assumeIsolated { hotkeys.onPress?(action) }
            return noErr
        }
        // The delegate owns this object for the life of the process, so the unretained pointer stays valid.
        InstallEventHandler(GetEventDispatcherTarget(), callback, 1, &spec,
                            Unmanaged.passUnretained(self).toOpaque(), &handlerRef)
    }
}
