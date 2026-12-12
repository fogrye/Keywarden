import Darwin
import Foundation

/// Serves `kw` over a per-user Unix socket. Only a process whose kernel audit token validates as
/// the signed `kw` helper is answered; everything else is closed without a reply.
final class CLIService: @unchecked Sendable {
    private static let simultaneousConnections = 8
    private static let ioSeconds = 5

    private let listener: NativeSocketListener
    private let team: String
    private let identifier: String
    private let handle: @Sendable (CLIRequest, CLICaller) async -> CLIResponse
    private let capacity = DispatchSemaphore(value: CLIService.simultaneousConnections)
    private let lock = NSLock()
    private var started = false
    private var stopped = false

    init(listener: NativeSocketListener, team: String, identifier: String = PeerIdentity.cliID,
         handle: @escaping @Sendable (CLIRequest, CLICaller) async -> CLIResponse) {
        self.listener = listener
        self.team = team
        self.identifier = identifier
        self.handle = handle
    }

    func start() {
        lock.lock()
        defer { lock.unlock() }
        guard !started, !stopped else { return }
        started = true
        DispatchQueue.global(qos: .userInitiated).async { [self] in acceptLoop() }
    }

    func stop() {
        lock.lock()
        stopped = true
        lock.unlock()
        listener.stop()
    }

    private var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private func acceptLoop() {
        while true {
            let fd: Int32
            do {
                fd = try listener.acceptConnection()
            } catch {
                if isStopped { return }
                // A connection that reset before it was accepted, or a momentary shortage of
                // descriptors, must not end the service.
                usleep(50_000)
                continue
            }
            admit(fd)
        }
    }

    /// Verifies the peer on the accept thread, so an impostor never occupies a slot.
    private func admit(_ fd: Int32) {
        let pid: pid_t
        do {
            pid = try PeerIdentity.verifyPeer(fd, identifier: identifier, team: team)
        } catch {
            Self.reject(fd)
            return
        }
        guard capacity.wait(timeout: .now()) == .success else {
            Self.reject(fd)
            return
        }
        DispatchQueue.global(qos: .userInitiated).async { [self] in serve(fd, pid: pid) }
    }

    private static func reject(_ fd: Int32) {
        // Shutting down first discards anything the peer already sent, so it sees a clean end of
        // stream instead of a reset.
        _ = shutdown(fd, SHUT_RDWR)
        Darwin.close(fd)
    }

    private struct Version: Decodable { let v: Int? }

    private func serve(_ fd: Int32, pid: pid_t) {
        let connection = Connection(fd: fd) { [capacity] in capacity.signal() }
        var noSignal: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: Self.ioSeconds, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        let frame: Data
        do {
            guard let read = try NativeFrames.readFrame(fd) else {
                connection.finish()
                return
            }
            frame = read
        } catch {
            connection.send(CLIResponse(ok: false, error: .invalidRequest))
            connection.finish()
            return
        }
        let request: CLIRequest
        do {
            request = try JSONDecoder().decode(CLIRequest.self, from: frame)
        } catch {
            // A newer kw may speak operations this app does not know.
            let version = (try? JSONDecoder().decode(Version.self, from: frame))?.v
            let failure: CLIResponse.Failure = version != nil && version != CLIProtocol.version
                ? .unsupportedVersion : .invalidRequest
            connection.send(CLIResponse(ok: false, error: failure))
            connection.finish()
            return
        }

        let caller = CLICaller.of(pid)
        // Watching starts before the work does, so a hang-up is never missed.
        connection.watch()
        let work = Task { [handle] in
            let response = await handle(request, caller)
            if !Task.isCancelled { connection.send(response) }
            connection.finish()
        }
        connection.setWork(work)
    }
}

/// One accepted socket. The descriptor is closed exactly once, after the request's work is over
/// and the hang-up watcher (if any) has stopped using it.
private final class Connection: @unchecked Sendable {
    let fd: Int32
    private let onClosed: () -> Void
    private let lock = NSLock()
    /// Parties still using `fd`: the request itself, plus the watcher while one runs.
    private var holders = 1
    private var watcher: DispatchSourceRead?
    private var work: Task<Void, Never>?
    private var hungUp = false

    init(fd: Int32, onClosed: @escaping () -> Void) {
        self.fd = fd
        self.onClosed = onClosed
    }

    /// Cancels the request's work when the peer closes its end (a Ctrl-C in the terminal).
    func watch() {
        lock.lock()
        defer { lock.unlock() }
        guard holders > 0, watcher == nil else { return }
        holders += 1
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .global(qos: .userInitiated))
        source.setEventHandler { [weak self] in self?.peerActivity() }
        source.setCancelHandler { [self] in release() }
        watcher = source
        source.resume()
    }

    func setWork(_ task: Task<Void, Never>) {
        lock.lock()
        work = task
        let hungUp = hungUp
        lock.unlock()
        if hungUp { task.cancel() }
    }

    func send(_ response: CLIResponse) {
        var data = (try? JSONEncoder().encode(response)) ?? Data()
        if data.isEmpty || data.count > NativeFrames.maximum {
            let tooLarge = CLIResponse.Failure(code: "tooLarge", message: "The answer is too large for one message. Narrow the query.")
            data = (try? JSONEncoder().encode(CLIResponse(ok: false, error: tooLarge))) ?? Data()
        }
        try? NativeFrames.writeFrame(fd, data)
    }

    /// The request is over: stop watching and let go of the descriptor.
    func finish() {
        stopWatching()
        release()
    }

    private func peerActivity() {
        var byte: UInt8 = 0
        let count = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT)
        if count < 0, errno == EAGAIN || errno == EINTR { return }
        stopWatching()
        // Bytes after the request are a protocol violation to ignore; no bytes is a hang-up.
        guard count <= 0 else { return }
        lock.lock()
        hungUp = true
        let task = work
        lock.unlock()
        task?.cancel()
    }

    private func stopWatching() {
        lock.lock()
        let source = watcher
        watcher = nil
        lock.unlock()
        source?.cancel()
    }

    private func release() {
        lock.lock()
        holders -= 1
        let last = holders == 0
        lock.unlock()
        if last {
            Darwin.close(fd)
            onClosed()
        }
    }
}
