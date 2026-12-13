import AppKit
import Darwin

/// Who is behind a `kw` connection, read from the kernel for the verified `kw` pid.
struct CLICaller: Equatable, Sendable {
    let app: String
    let appPID: pid_t?
    /// Process names between the app and `kw`, outermost first.
    let chain: [String]
    /// Scope of remembered approvals.
    let session: String
    /// The working directory of `kw`, read from the kernel; nil when it can't be read.
    var cwd: String? = nil

    private struct Proc {
        var pid: pid_t
        var ppid: pid_t
        var name: String
        var tty: UInt32
        var leader: Bool
        var hasTTY: Bool
        var start: UInt64
    }

    private nonisolated static func info(_ pid: pid_t) -> Proc? {
        var bsd = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        if proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, size) == size {
            let name = withUnsafePointer(to: &bsd.pbi_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) * 2 + 2) { String(cString: $0) }
            }
            return Proc(pid: pid, ppid: pid_t(bsd.pbi_ppid), name: name, tty: bsd.e_tdev,
                        leader: bsd.pbi_flags & UInt32(PROC_FLAG_SLEADER) != 0,
                        hasTTY: bsd.pbi_flags & UInt32(PROC_FLAG_CTTY) != 0,
                        start: bsd.pbi_start_tvsec * 1_000_000 + bsd.pbi_start_tvusec)
        }
        // Short read: fall back to sysctl, which gives the parent and name but no tty facts.
        var kinfo = kinfo_proc()
        var kinfoSize = MemoryLayout<kinfo_proc>.size
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &kinfo, &kinfoSize, nil, 0) == 0, kinfoSize > 0 else { return nil }
        let name = withUnsafePointer(to: &kinfo.kp_proc.p_comm) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXCOMLEN) + 1) { String(cString: $0) }
        }
        return Proc(pid: pid, ppid: kinfo.kp_eproc.e_ppid, name: name, tty: 0, leader: false, hasTTY: false, start: 0)
    }

    /// The current directory of `pid` as the kernel records it.
    private nonisolated static func workingDirectory(_ pid: pid_t) -> String? {
        var info = proc_vnodepathinfo()
        let size = Int32(MemoryLayout<proc_vnodepathinfo>.size)
        guard proc_pidinfo(pid, PROC_PIDVNODEPATHINFO, 0, &info, size) == size else { return nil }
        let path = withUnsafePointer(to: &info.pvi_cdir.vip_path) {
            $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXPATHLEN)) { String(cString: $0) }
        }
        return path.isEmpty ? nil : path
    }

    nonisolated static func of(_ pid: pid_t) -> CLICaller {
        guard let kw = info(pid) else {
            return CLICaller(app: String(localized: "an unidentified app"), appPID: nil, chain: [],
                             session: "proc:\(pid)")
        }
        var ancestors: [Proc] = []   // nearest first
        var appName: String?
        var appPID: pid_t?
        var next = kw.ppid
        for _ in 0..<32 {
            guard next > 1, let parent = info(next) else { break }
            if let running = NSRunningApplication(processIdentifier: next), running.activationPolicy == .regular {
                appName = running.localizedName ?? parent.name
                appPID = next
                break
            }
            ancestors.append(parent)
            next = parent.ppid
        }
        let chain = ancestors.reversed().map(\.name)

        let app = appName ?? chain.first ?? String(localized: "an unidentified app")
        let parent = ancestors.first
        let session: String
        if kw.hasTTY, kw.start != 0 {
            let leader = ancestors.first { $0.leader && $0.tty == kw.tty }
                ?? parent
                ?? Proc(pid: kw.ppid, ppid: 0, name: "", tty: 0, leader: false, hasTTY: false, start: 0)
            session = "tty:\(kw.tty):\(leader.pid):\(leader.start)"
        } else if kw.start != 0 {
            let p = parent ?? info(kw.ppid)
            session = "proc:\(kw.ppid):\(p?.start ?? 0)"
        } else {
            session = "proc:\(kw.ppid)"
        }
        return CLICaller(app: app, appPID: appPID, chain: Array(chain), session: session,
                         cwd: workingDirectory(pid))
    }
}
