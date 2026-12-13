import AppKit

/// A borderless panel that floats over other apps without activating Keywarden, so the app the
/// user is working in stays frontmost. It can still take key focus for typing.
final class FloatingPanel: NSPanel {
    init(identifier: String, level: NSWindow.Level, content: NSView) {
        super.init(contentRect: content.frame, styleMask: [.borderless, .nonactivatingPanel, .fullSizeContentView],
                   backing: .buffered, defer: true)
        isFloatingPanel = true
        self.level = level
        hidesOnDeactivate = false
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient, .ignoresCycle]
        backgroundColor = .clear
        isOpaque = false
        // The SwiftUI card draws its own shadow.
        hasShadow = false
        isReleasedWhenClosed = false
        self.identifier = NSUserInterfaceItemIdentifier(identifier)
        contentView = content
    }

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}
