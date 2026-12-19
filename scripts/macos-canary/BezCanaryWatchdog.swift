import Foundation
import Darwin
import CryptoKit
import SystemConfiguration

typealias Object = [String: Any]
struct Failure: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
let fm = FileManager.default
let userID = getuid()
let userHome = fm.homeDirectoryForCurrentUser
let guardRoot = userHome.appendingPathComponent("Library/Application Support/BezCanary")
let appRoot = userHome.appendingPathComponent("Library/Application Support/BezVPN")
let cliPath = userHome.appendingPathComponent(".local/bin/bez").path
let rootHelper = "/Library/PrivilegedHelperTools/com.bezrabotnyi.bez"
let stopURL = guardRoot.appendingPathComponent("STOP.json")
let guardLabel = "com.bezrabotnyi.bez-canary-watchdog"
let userLabels = ["com.bezrabotnyi.bez-auto-update", "com.bezrabotnyi.bez-web", "com.bezrabotnyi.bez-tray", "com.bezrabotnyi.bez"]
let rootLabels = ["com.bezrabotnyi.bez-smart-dns.health", "com.bezrabotnyi.bez-smart-dns", "com.bezrabotnyi.bez-vpn"]
let domain = "gui/\(userID)"
let guardPlist = userHome.appendingPathComponent("Library/LaunchAgents/\(guardLabel).plist")
let proxyGroups: [Set<String>] = ["HTTP", "HTTPS", "SOCKS"].map { Set([$0 + "Enable", $0 + "Proxy", $0 + "Port"]) } + [Set(["ProxyAutoConfigEnable", "ProxyAutoConfigURLString"]), Set(["ProxyAutoDiscoveryEnable"])]

struct Lease: Codable {
    var schema = "bez.canary.watchdog.v1"
    var leaseId: String
    var uid: UInt32
    var phase = "armed"
    var ttl: Double
    var createdEpoch: Double
    var createdUptime: Double
    var deadlineEpoch: Double
    var deadlineUptime: Double
    var absoluteDeadlineEpoch: Double
    var absoluteDeadlineUptime: Double
    var lastEpoch: Double
    var candidates: [String]
    var watchdogPID: Int32 = 0
    var forced = false
    var tokenDigest = ""
    var stopReason: String? = nil
    var expiredAt: Double? = nil
    var expiredAtUptime: Double? = nil
    var durableProxyRequired: Bool? = nil
    var packagedWatchdogSHA256: String? = nil
}
struct Clock {
    var epoch: Double
    var uptime: Double
    static var now: Clock { Clock(epoch: Date().timeIntervalSince1970, uptime: ProcessInfo.processInfo.systemUptime) }
}
func remaining(_ lease: Lease, _ now: Clock) -> Double {
    if lease.phase != "armed" || now.uptime < lease.createdUptime - 1 || now.epoch < lease.lastEpoch - 2 { return 0 }
    return max(0, min(lease.deadlineEpoch - now.epoch, lease.deadlineUptime - now.uptime,
                      lease.absoluteDeadlineEpoch - now.epoch, lease.absoluteDeadlineUptime - now.uptime))
}
func renewed(_ lease: Lease, _ now: Clock) throws -> Lease {
    guard remaining(lease, now) > 0 else { throw Failure("Lease expired; a heartbeat cannot restart Bez") }
    var next = lease
    next.deadlineEpoch = min(now.epoch + lease.ttl, lease.absoluteDeadlineEpoch)
    next.deadlineUptime = min(now.uptime + lease.ttl, lease.absoluteDeadlineUptime)
    next.lastEpoch = now.epoch
    return next
}
func writeData(_ data: Data, _ url: URL, mode: Int = 0o600) throws {
    try data.write(to: url, options: .atomic)
    try fm.setAttributes([.posixPermissions: mode], ofItemAtPath: url.path)
}
func writeObject(_ object: Object, _ url: URL) throws {
    try writeData(JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), url)
}
func object(_ url: URL) throws -> Object {
    guard let value = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? Object else { throw Failure("Invalid state file") }
    return value
}
func fileInfo(_ path: String) throws -> stat {
    var value = stat()
    guard lstat(path, &value) == 0 else { throw Failure("Cannot inspect " + path) }
    return value
}
func pathEntryExists(_ path: String) -> Bool { (try? fileInfo(path)) != nil }
func protectedFile(_ path: String, owner: UInt32 = userID, executable: Bool = false) throws {
    let value = try fileInfo(path)
    guard value.st_uid == owner, value.st_mode & 0o022 == 0,
          value.st_mode & S_IFMT == S_IFREG, !executable || value.st_mode & 0o111 != 0 else {
        throw Failure("Unsafe file ownership or permissions: " + path)
    }
}
func privateDirectory(_ directory: URL, create: Bool = false) throws {
    guard directory.path.hasPrefix(guardRoot.path + "/"), directory.standardizedFileURL.path == directory.path,
          directory.resolvingSymlinksInPath().path == directory.path else { throw Failure("Canary directory must be inside " + guardRoot.path) }
    if create { try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700]) }
    var current = directory
    while current.path.hasPrefix(guardRoot.path) {
        let value = try fileInfo(current.path)
        guard value.st_uid == userID, value.st_mode & 0o077 == 0, value.st_mode & S_IFMT == S_IFDIR else { throw Failure("Canary directory must be private") }
        if current == guardRoot { break }
        current.deleteLastPathComponent()
    }
}
func withControlLock<T>(_ body: () throws -> T) throws -> T {
    let descriptor = open(guardRoot.appendingPathComponent("control.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
    guard descriptor >= 0 else { throw Failure("Cannot open watchdog control lock") }
    defer { close(descriptor) }
    guard flock(descriptor, LOCK_EX) == 0 else { throw Failure("Cannot lock watchdog control") }
    defer { flock(descriptor, LOCK_UN) }
    return try body()
}
func decodedLease(_ path: URL) throws -> Lease {
    try protectedFile(path.path)
    let bytes = try Data(contentsOf: path)
    guard bytes.count <= 65536 else { throw Failure("Watchdog state is too large") }
    let value = try JSONDecoder().decode(Lease.self, from: bytes)
    guard value.schema == "bez.canary.watchdog.v1", value.uid == userID, (5...180).contains(value.ttl) else { throw Failure("Invalid watchdog state") }
    return value
}
func enrollment(_ directory: URL) throws -> Lease { try decodedLease(directory.appendingPathComponent("enrollment.json")) }
func state(_ directory: URL) throws -> Lease {
    let value = try decodedLease(directory.appendingPathComponent("state.json")), origin = try enrollment(directory)
    guard value.leaseId == origin.leaseId, value.uid == origin.uid, value.ttl == origin.ttl,
          value.createdEpoch == origin.createdEpoch, value.createdUptime == origin.createdUptime,
          value.absoluteDeadlineEpoch == origin.absoluteDeadlineEpoch, value.absoluteDeadlineUptime == origin.absoluteDeadlineUptime,
          value.candidates == origin.candidates, value.tokenDigest == origin.tokenDigest,
          value.durableProxyRequired == origin.durableProxyRequired,
          value.packagedWatchdogSHA256 == origin.packagedWatchdogSHA256,
          value.deadlineEpoch <= origin.absoluteDeadlineEpoch, value.deadlineUptime <= origin.absoluteDeadlineUptime,
          ["armed", "expired", "disarmed", "recovered", "arm-failed"].contains(value.phase) else {
        throw Failure("Mutable lease does not match immutable enrollment")
    }
    return value
}
func digest(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
func invalidLeaseFallback(_ previous: Lease, _ now: Clock) -> Lease {
    var lease = previous
    lease.phase = "expired"; lease.expiredAt = lease.expiredAt ?? now.epoch
    lease.stopReason = "lease-state-invalid"; lease.watchdogPID = getpid()
    return lease
}
func save(_ lease: Lease, _ directory: URL) throws {
    let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
    try writeData(encoder.encode(lease), directory.appendingPathComponent("state.json"))
}
struct CommandResult {
    var code: Int32
    var output: String
    var timedOut: Bool = false
    var truncated: Bool = false
    var processID: Int32 = 0
    var processAlive: Bool = false
    var json: Object { ["code": Int(code), "timedOut": timedOut, "truncated": truncated, "pid": Int(processID), "stillRunning": processAlive] }
}
func execute(_ executable: String, _ arguments: [String], timeout: Double = 5, maximumOutput: Int = 32768, input: Data? = nil) -> CommandResult {
    return autoreleasepool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable); process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"]
        let pipe = Pipe()
        let reader = pipe.fileHandleForReading, writer = pipe.fileHandleForWriting
        // FileHandle/Pipe autoreleases otherwise accumulate in the long watch loop.
        // Close both ends even when Process.run throws, or a child times out.
        defer { try? writer.close(); try? reader.close() }
        process.standardOutput = pipe; process.standardError = pipe
        if let input {
            guard input.count <= 256 else { return CommandResult(code: 126, output: "input too large") }
            let request = Pipe()
            do {
                try request.fileHandleForWriting.write(contentsOf: input)
                try request.fileHandleForWriting.close()
            } catch { return CommandResult(code: 126, output: "could not prepare bounded input") }
            process.standardInput = request
        } else { process.standardInput = FileHandle.nullDevice }
        do { try process.run() } catch { return CommandResult(code: 127, output: error.localizedDescription) }
        try? writer.close() // The spawned child owns its duplicated output descriptor.
        let descriptor = reader.fileDescriptor
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        var output = Data(), truncated = false
        func drain() {
            var buffer = [UInt8](repeating: 0, count: 4096)
            // Bound each drain even when a stuck child continuously writes to its pipe.
            for _ in 0..<32 {
                let count = read(descriptor, &buffer, buffer.count)
                if count <= 0 { break }
                if output.count + count > maximumOutput { truncated = true }
                if output.count < maximumOutput { output.append(contentsOf: buffer.prefix(min(count, maximumOutput - output.count))) }
            }
        }
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline { drain(); Thread.sleep(forTimeInterval: 0.02) }
        let timedOut = process.isRunning
        if timedOut {
            process.terminate()
            let stop = ProcessInfo.processInfo.systemUptime + 0.3
            while process.isRunning && ProcessInfo.processInfo.systemUptime < stop { drain(); Thread.sleep(forTimeInterval: 0.02) }
            if process.isRunning { _ = kill(process.processIdentifier, SIGKILL) }
            let killed = ProcessInfo.processInfo.systemUptime + 0.3
            while process.isRunning && ProcessInfo.processInfo.systemUptime < killed { drain(); Thread.sleep(forTimeInterval: 0.02) }
        }
        drain()
        if !process.isRunning { process.waitUntilExit() }
        return CommandResult(code: timedOut ? 124 : process.terminationStatus, output: String(decoding: output, as: UTF8.self), timedOut: timedOut, truncated: truncated, processID: process.processIdentifier, processAlive: process.isRunning)
    }
}
let proxyControlPath = "/Library/Application Support/BezVPN/bez-network-control"
struct DurableProxyProof {
    var action: String
    var generation: Int
    var workerTimeoutSeconds: Double
    var state: String
    var verified: Bool
    var writerStopped: Bool
    var remainingOwnedGroups: Int
    var uncertainGenerations: Int
    var blocker: String?
    var available: Bool { verified && writerStopped && blocker == nil }
    var offClean: Bool { verified && writerStopped && state == "off" && remainingOwnedGroups == 0 }
    var summary: Object {
        var result: Object = ["available": available, "action": action, "generation": generation, "state": state,
                              "verified": verified, "durableRestore": true, "writerStopped": writerStopped,
                              "remainingOwnedGroups": remainingOwnedGroups, "uncertainGenerations": uncertainGenerations,
                              "workerTimeoutSeconds": workerTimeoutSeconds]
        if blocker != nil { result["blocked"] = true }
        return result
    }
}
func nonnegativeInteger(_ value: Any?) -> Int? {
    guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID(),
          number.doubleValue.isFinite, number.int64Value >= 0,
          Double(number.int64Value) == number.doubleValue else { return nil }
    return Int(number.int64Value)
}
func exactBoolean(_ value: Any?) -> Bool? {
    guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
    return number.boolValue
}
func decodedProxyProof(_ result: CommandResult, action: String) throws -> DurableProxyProof {
    guard ["proxy-capabilities", "proxy-off"].contains(action), inventoryOutputValid(result),
          let bytes = result.output.data(using: .utf8),
          let value = try? JSONSerialization.jsonObject(with: bytes) as? Object,
          value["schema"] as? String == "bez.proxy-control.v1", value["action"] as? String == action,
          exactBoolean(value["ok"]) == true, value["code"] as? String == "ok", value["stage"] is String,
          let requestId = value["requestId"] as? String, UUID(uuidString: requestId) != nil,
          nonnegativeInteger(value["uid"]) == Int(userID), exactBoolean(value["durableRestore"]) == true,
          let generation = nonnegativeInteger(value["generation"]),
          let remaining = nonnegativeInteger(value["remainingOwnedGroups"]),
          let uncertain = nonnegativeInteger(value["uncertainGenerations"]),
          let verified = exactBoolean(value["verified"]), let stopped = exactBoolean(value["writerStopped"]),
          let state = value["state"] as? String, ["off", "active", "drift", "pending"].contains(state),
          let budget = value["workerTimeoutSeconds"] as? NSNumber,
          CFGetTypeID(budget) != CFBooleanGetTypeID(), budget.doubleValue > 0, budget.doubleValue <= 8,
          value["blocker"] == nil || value["blocker"] is String else {
        let reason = result.timedOut ? "timed out" : "was not verified"
        throw Failure(action + " " + reason)
    }
    return DurableProxyProof(action: action, generation: generation, workerTimeoutSeconds: budget.doubleValue, state: state, verified: verified,
                             writerStopped: stopped, remainingOwnedGroups: remaining,
                             uncertainGenerations: uncertain, blocker: value["blocker"] as? String)
}
func requireProxyControlTrust() throws {
    for path in ["/", "/Library", "/Library/PrivilegedHelperTools",
                 "/Library/Application Support", "/Library/Application Support/BezVPN"] {
        let value = try fileInfo(path)
        guard value.st_uid == 0, value.st_mode & 0o022 == 0, value.st_mode & S_IFMT == S_IFDIR else {
            throw Failure("Untrusted durable proxy directory")
        }
    }
    try protectedFile(rootHelper, owner: 0, executable: true)
    try protectedFile(proxyControlPath, owner: 0, executable: true)
    guard try fileInfo(proxyControlPath).st_nlink == 1 else { throw Failure("Untrusted durable proxy executable") }
}
func proxyProof(_ action: String) throws -> DurableProxyProof {
    guard ["proxy-capabilities", "proxy-off"].contains(action) else { throw Failure("Unsupported fixed proxy action") }
    try requireProxyControlTrust()
    // Empty stdin uses the fixed helper's installed UID binding, never a user-supplied UID or path.
    let result = execute("/usr/bin/sudo", ["-k", "-n", rootHelper, action], timeout: 12, maximumOutput: 16384)
    return try decodedProxyProof(result, action: action)
}
func proxyControlInstalled() throws -> Bool {
    var info = stat()
    if lstat(proxyControlPath, &info) == 0 { return true }
    if errno == ENOENT { return false }
    throw Failure("Durable proxy installation could not be inspected")
}
func observedProxyControl(_ lease: Lease, installed: Bool? = nil,
                          probe: () throws -> DurableProxyProof = { try proxyProof("proxy-capabilities") }) throws -> DurableProxyProof? {
    let present = try installed ?? proxyControlInstalled()
    if lease.durableProxyRequired != true && !present { return nil }
    // An installed but unsafe/broken component is never treated as the old no-component case.
    return try probe()
}
func performProxyOff(required: Bool, installed: Bool,
                     fence: () throws -> Void, command: () throws -> DurableProxyProof) throws -> Object {
    if !required && !installed { return ["required": false, "available": false, "requested": false, "legacyCompatibility": true] }
    try fence()
    let proof = try command()
    guard proof.action == "proxy-off", proof.offClean else { throw Failure("proxy-off did not verify owned settings off") }
    var result = proof.summary
    result["required"] = required; result["requested"] = true
    return result
}
func stopDurableProxy(_ lease: Lease, _ directory: URL) throws -> Object {
    try performProxyOff(required: lease.durableProxyRequired == true, installed: proxyControlInstalled(),
                        fence: { try requireNetworkRestoreFence(directory) }, command: { try proxyProof("proxy-off") })
}
func requireProxyQuiescenceForExit(_ lease: Lease, installed: Bool? = nil,
                                  probe: () throws -> DurableProxyProof = { try proxyProof("proxy-capabilities") }) throws {
    if let proof = try observedProxyControl(lease, installed: installed, probe: probe) {
        guard proof.offClean, proof.uncertainGenerations == 0 else {
            throw Failure("Durable proxy cleanup or late-writer uncertainty still requires watchdog monitoring")
        }
    }
}

struct OwnedProcess: Equatable {
    var pid: Int32
    var uid: UInt32
    var birth: String
    var executable: String
    var args: [String]
    var kind: String
    var json: Object { ["pid": Int(pid), "kind": kind] }
}
func processArguments(_ pid: Int32) -> (String, [String])? {
    var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
    var count = 0
    guard sysctl(&mib, 3, nil, &count, nil, 0) == 0, count > 4, count <= 1048576 else { return nil }
    var bytes = [UInt8](repeating: 0, count: count)
    guard sysctl(&mib, 3, &bytes, &count, nil, 0) == 0 else { return nil }
    let argc = Int(bytes.withUnsafeBytes { $0.loadUnaligned(as: Int32.self) })
    guard argc > 0 && argc < 4096 else { return nil }
    var index = 4
    func readString() -> String {
        let start = index
        while index < count && bytes[index] != 0 { index += 1 }
        let value = String(decoding: bytes[start..<index], as: UTF8.self)
        if index < count { index += 1 }
        return value
    }
    let executable = readString()
    while index < count && bytes[index] == 0 { index += 1 }
    var args: [String] = []
    for _ in 0..<argc { guard index < count else { return nil }; args.append(readString()) }
    return (executable, args)
}
let nativeRuntimeNames = Set(["bez", "bez-tray", "bez-native-xray", "bez-native-dns"])
let nativeRootRunner = "/Library/Application Support/BezVPN/runtime/bez-native-xray"
func trustedNativeExecutable(_ path: String, _ owner: UInt32, _ home: String) -> Bool {
    guard path.hasPrefix("/"), URL(fileURLWithPath: path).standardizedFileURL.path == path,
          URL(fileURLWithPath: path).resolvingSymlinksInPath().path == path,
          let info = try? fileInfo(path), info.st_nlink == 1,
          (try? protectedFile(path, owner: owner, executable: true)) != nil else { return false }
    var directory = URL(fileURLWithPath: path).deletingLastPathComponent()
    let boundary = owner == 0 ? "/" : home
    guard owner == 0 || path.hasPrefix(home + "/") else { return false }
    while true {
        guard let value = try? fileInfo(directory.path), value.st_uid == owner,
              value.st_mode & S_IFMT == S_IFDIR, value.st_mode & 0o022 == 0 else { return false }
        if directory.path == boundary { return true }
        guard directory.path != "/" else { return false }
        directory.deleteLastPathComponent()
    }
}
func trustedNativeAlias(_ path: String, home: String) -> Bool {
    var current = URL(fileURLWithPath: path)
    while current.path.hasPrefix(home + "/") {
        guard let value = try? fileInfo(current.path), value.st_uid == userID else { return false }
        if value.st_mode & S_IFMT == S_IFLNK {
            let allowed = [home + "/.local/bin/bez", home + "/.local/lib/bez-rust/current"]
            guard allowed.contains(current.path) else { return false }
        } else {
            guard value.st_mode & 0o022 == 0,
                  value.st_mode & S_IFMT == S_IFDIR || value.st_mode & S_IFMT == S_IFREG else { return false }
        }
        current.deleteLastPathComponent()
    }
    guard current.path == home, let value = try? fileInfo(home) else { return false }
    return value.st_uid == userID && value.st_mode & S_IFMT == S_IFDIR && value.st_mode & 0o022 == 0
}
func nativeReleaseDirectories(_ candidates: [String], home: String) -> Set<String> {
    let releases = home + "/.local/lib/bez-rust/releases/"
    return Set(candidates.compactMap { candidate in
        let url = URL(fileURLWithPath: candidate), parent = url.deletingLastPathComponent().path
        guard nativeRuntimeNames.contains(url.lastPathComponent), parent.hasPrefix(releases),
              !parent.dropFirst(releases.count).isEmpty, !parent.dropFirst(releases.count).contains("/"),
              trustedNativeExecutable(candidate, userID, home) else { return nil }
        return parent
    })
}
func nativeRuntimeName(_ executable: String, candidates: [String], home: String) -> String? {
    guard executable.hasPrefix("/"), URL(fileURLWithPath: executable).standardizedFileURL.path == executable else { return nil }
    let canonical = URL(fileURLWithPath: executable).resolvingSymlinksInPath()
    let name = canonical.lastPathComponent
    guard nativeRuntimeNames.contains(name),
          nativeReleaseDirectories(candidates, home: home).contains(canonical.deletingLastPathComponent().path),
          trustedNativeExecutable(canonical.path, userID, home) else { return nil }
    if executable != canonical.path {
        guard executable == home + "/.local/lib/bez-rust/current/" + name ||
                (name == "bez" && executable == home + "/.local/bin/bez"),
              trustedNativeAlias(executable, home: home) else { return nil }
    }
    return name
}
func nativeRunnerArguments(_ args: [String], app: String) -> Bool {
    if args.count == 4 { return Array(args.dropFirst()) == ["run", app + "/bin/xray", app + "/config.json"] }
    return args.count == 5 && args[1] == "run-guarded" && args[2] == app + "/bin/xray" && args[3] == app + "/config.json" &&
        args[4].range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil
}
func nativePreparedConfig(_ path: String, app: String) -> Bool {
    let prefix = app + "/.native-rust-", suffix = ".json"
    guard path.hasPrefix(prefix), path.hasSuffix(suffix) else { return false }
    let pid = path.dropFirst(prefix.count).dropLast(suffix.count)
    return !pid.isEmpty && pid.count <= 10 && pid.allSatisfy({ $0.isASCII && $0.isNumber }) && (Int32(pid) ?? 0) > 0
}
func nativeRuntimeNamespace(_ executable: String, home: String) -> Bool {
    executable == home + "/.local/bin/bez" || executable.hasPrefix(home + "/.local/lib/bez-rust/") || executable == nativeRootRunner
}
func ownedKind(executable: String, args: [String], uid: UInt32, candidates: [String], home: String,
               rootTrust: (String, UInt32, String) -> Bool = trustedNativeExecutable) -> String? {
    guard uid == userID else { return nil }
    let app = home + "/Library/Application Support/BezVPN", cli = home + "/.local/bin/bez"
    if executable == nativeRootRunner, nativeRunnerArguments(args, app: app), rootTrust(executable, 0, home) { return "native-vpn" }
    if let name = nativeRuntimeName(executable, candidates: candidates, home: home) {
        if name == "bez-tray" { return "tray" }
        if name == "bez-native-xray" { return nativeRunnerArguments(args, app: app) ? "native-vpn" : nil }
        return "candidate"
    }
    // Enrollment accepts an exact regular candidate, including a standalone native test worker.
    if candidates.contains(executable), !nativeRuntimeNamespace(executable, home: home), URL(fileURLWithPath: executable).resolvingSymlinksInPath().path == executable,
       (try? protectedFile(executable, executable: true)) != nil { return "candidate" }
    if executable == app + "/bin/xray", args.count == 4, args[1] == "run", args[2] == "-config",
       args[3] == app + "/config.json" || nativePreparedConfig(args[3], app: app) {
        return nativePreparedConfig(args[3], app: app) ? "native-vpn-engine" : "xray"
    }
    if executable == app + "/bez-tray" { return "tray" }
    if executable == app + "/network-services", args.count > 1, ["proxy", "proxy-global", "dns"].contains(args[1]) { return "network-settings" }
    let name = URL(fileURLWithPath: executable).lastPathComponent.lowercased()
    let shell = ["bash", "zsh", "sh"].contains(name), python = name == "python" || name.hasPrefix("python3")
    guard shell || python, !args.dropFirst().contains("-c"), !args.dropFirst().contains("-m") else { return nil }
    guard let index = args.indices.dropFirst().first(where: { !args[$0].hasPrefix("-") }) else { return nil }
    let script = args[index]
    if python && script == app + "/web-ui.py" { return "dashboard" }
    if python && script == "/Library/Application Support/BezVPN/native-xray.py" &&
        Array(args.dropFirst(index + 1)) == ["run", app + "/bin/xray", app + "/config.json"] { return "native-vpn" }
    if candidates.contains(script) { return "candidate" }
    if script == cli && args.count > index + 1 {
        let safe = ["version", "--version", "status", "logs", "help", "off", "unproxy"]
        if !safe.contains(args[index + 1]) { return "cli-mutation" }
    }
    return nil
}
struct ProcessInventory {
    var processes: [OwnedProcess]
    var errors: [String]
}
func potentiallyOwnedExecutable(_ executable: String, candidates: [String] = [], home: String = userHome.path) -> Bool {
    if candidates.contains(executable) || nativeRuntimeNamespace(executable, home: home) { return true }
    if executable == appRoot.appendingPathComponent("bin/xray").path || executable == appRoot.appendingPathComponent("bez-tray").path || executable == appRoot.appendingPathComponent("network-services").path { return true }
    let name = URL(fileURLWithPath: executable).lastPathComponent.lowercased()
    return ["bash", "zsh", "sh", "python"].contains(name) || name.hasPrefix("python3")
}
func inventoryOutputValid(_ result: CommandResult) -> Bool { result.code == 0 && !result.timedOut && !result.truncated && !result.processAlive }
func processInventory(_ lease: Lease) -> ProcessInventory {
    let listing = execute("/bin/ps", ["-U", String(userID), "-o", "pid=,uid=,lstart="], maximumOutput: 1048576)
    guard inventoryOutputValid(listing) else { return ProcessInventory(processes: [], errors: ["process inventory failed or was truncated"]) }
    var result: [OwnedProcess] = [], errors: [String] = []
    for line in listing.output.split(separator: "\n") {
        let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
        guard fields.count >= 7, let pid = Int32(fields[0]), let uid = UInt32(fields[1]) else {
            errors.append("unparsed process inventory row"); continue
        }
        if uid != userID || pid == getpid() { continue }
        guard let (executable, args) = processArguments(pid) else {
            if kill(pid, 0) != 0 && errno == ESRCH { continue }
            let command = execute("/bin/ps", ["-p", String(pid), "-o", "comm="], maximumOutput: 8192)
            if !inventoryOutputValid(command) || potentiallyOwnedExecutable(command.output.trimmingCharacters(in: .whitespacesAndNewlines), candidates: lease.candidates) {
                errors.append("live potentially owned process could not be inspected: \(pid)")
            }
            continue
        }
        guard let kind = ownedKind(executable: executable, args: args, uid: uid, candidates: lease.candidates, home: userHome.path) else {
            if nativeRuntimeNamespace(executable, home: userHome.path) { errors.append("native runtime ownership is not verified: \(pid)") }
            continue
        }
        result.append(OwnedProcess(pid: pid, uid: uid, birth: fields.dropFirst(2).joined(separator: " "), executable: executable, args: args, kind: kind))
    }
    return ProcessInventory(processes: result, errors: errors)
}
func ownedProcesses(_ lease: Lease) -> [OwnedProcess] { processInventory(lease).processes }
func stopOwnedProcesses(_ lease: Lease) -> [Int32] {
    let processes = ownedProcesses(lease)
    var stopped: [Int32] = []
    for process in processes {
        guard ownedProcesses(lease).contains(process) else { continue }
        if kill(process.pid, SIGTERM) == 0 { stopped.append(process.pid) }
    }
    if !stopped.isEmpty { Thread.sleep(forTimeInterval: 0.3) }
    for process in processes where ownedProcesses(lease).contains(process) { _ = kill(process.pid, SIGKILL) }
    return stopped
}

func userJobArgumentsOwned(_ label: String, _ arguments: [String], candidates: [String], home: String,
                           rootTrust: (String, UInt32, String) -> Bool = trustedNativeExecutable) -> Bool {
    guard userLabels.contains(label), let executable = arguments.first,
          let kind = ownedKind(executable: executable, args: arguments, uid: userID, candidates: candidates, home: home, rootTrust: rootTrust) else { return false }
    switch label {
    case "com.bezrabotnyi.bez": return ["xray", "native-vpn"].contains(kind)
    case "com.bezrabotnyi.bez-tray": return kind == "tray"
    case "com.bezrabotnyi.bez-web":
        if kind == "dashboard" { return true }
        guard kind == "candidate", arguments.count >= 2, arguments[1] == "serve" else { return false }
        if arguments.count == 2 { return true }
        return arguments.count == 4 && arguments[2] == "--port" && (Int(arguments[3]).map { (1024...65535).contains($0) } ?? false)
    case "com.bezrabotnyi.bez-auto-update":
        if kind == "candidate", Array(arguments.dropFirst()) == ["auto-update", "run"] { return true }
        guard kind == "cli-mutation", let index = arguments.firstIndex(of: home + "/.local/bin/bez") else { return false }
        return Array(arguments.dropFirst(index + 1)) == ["auto-update", "run"]
    default: return false
    }
}
// These are identity observations only. They are included in the already
// digest-bound setup baseline; no consumer is ever launched by enrollment.
func loadedJobMatches(_ result: CommandResult, arguments: [String]) -> Bool {
    guard inventoryOutputValid(result), let executable = arguments.first else { return false }
    var programs: [String] = [], blocks: [[String]] = [], block: [String]? = nil
    for line in result.output.split(separator: "\n") {
        let value = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if let current = block {
            if value == "}" { blocks.append(current); block = nil }
            else { block = current + [value] }
        } else if value == "arguments = {" { block = [] }
        else if value.hasPrefix("program = ") { programs.append(String(value.dropFirst("program = ".count))) }
    }
    return block == nil && programs.count == 1 && blocks == [arguments] &&
        [executable, URL(fileURLWithPath: executable).resolvingSymlinksInPath().path].contains(programs[0])
}
func userJobOwned(_ label: String, candidates: [String]) -> Bool {
    guard userLabels.contains(label) else { return false }
    let path = userHome.appendingPathComponent("Library/LaunchAgents/\(label).plist")
    guard (try? protectedFile(path.path)) != nil, let data = try? Data(contentsOf: path),
          let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? Object,
          plist["Label"] as? String == label, let arguments = plist["ProgramArguments"] as? [String],
          userJobArgumentsOwned(label, arguments, candidates: candidates, home: userHome.path) else { return false }
    let loaded = execute("/bin/launchctl", ["print", domain + "/" + label])
    return serviceAbsent(loaded) || loadedJobMatches(loaded, arguments: arguments)
}
func userJobOwnershipErrors(_ candidates: [String], ownedLabels: [String]) -> [String] {
    userLabels.filter { !ownedLabels.contains($0) }.compactMap { label in
        let plist = userHome.appendingPathComponent("Library/LaunchAgents/\(label).plist")
        if pathEntryExists(plist.path) || !serviceAbsent(execute("/bin/launchctl", ["print", domain + "/" + label])) {
            return "fixed user job ownership is not verified: " + label
        }
        return nil
    }
}
func serviceAbsent(_ result: CommandResult) -> Bool {
    !result.timedOut && !result.truncated && !result.processAlive && result.code != 0 && (result.output.contains("Could not find service") || result.output.contains("Could not find specified service") || result.output.contains("No such process"))
}
func loadedRootJobs() -> [String] {
    rootLabels.compactMap { label in
        let result = execute("/bin/launchctl", ["print", "system/" + label])
        if result.code == 0 { return label }
        return serviceAbsent(result) ? nil : label + " (status unknown)"
    }
}
func disableUserJobs(_ candidates: [String]) -> [String] {
    var disabled: [String] = []
    for label in userLabels where userJobOwned(label, candidates: candidates) {
        if execute("/bin/launchctl", ["disable", domain + "/" + label]).code == 0 { disabled.append(label) }
        _ = execute("/bin/launchctl", ["bootout", domain + "/" + label])
    }
    return disabled
}
func networkPreferences() throws -> SCPreferences {
    guard let prefs = SCPreferencesCreate(nil, "Bez canary watchdog" as CFString, nil) else {
        throw Failure("Cannot read network preferences")
    }
    return prefs
}
func networkSnapshot() throws -> [String: Object] {
    let prefs = try networkPreferences()
    var result: [String: Object] = [:]
    guard let services = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService] else { throw Failure("Could not enumerate network services") }
    for service in services {
        guard let id = SCNetworkServiceGetServiceID(service) as String? else { continue }
        var row: Object = [:]
        for (name, type) in [("proxy", kSCNetworkProtocolTypeProxies), ("dns", kSCNetworkProtocolTypeDNS)] {
            if let proto = SCNetworkServiceCopyProtocol(service, type) { row[name] = SCNetworkProtocolGetConfiguration(proto) as? Object ?? [:] }
        }
        result[id] = row
    }
    return result
}
func savedProxyRecords(_ url: URL) throws -> [String: [String: Object]] {
    guard fm.fileExists(atPath: url.path) else { return [:] }
    guard let records = try PropertyListSerialization.propertyList(from: Data(contentsOf: url), format: nil) as? [String: [String: Object]] else { throw Failure("Invalid proxy ownership snapshot") }
    return records
}
func equalGroup(_ left: Object, _ right: Object, _ keys: Set<String>) -> Bool {
    NSDictionary(dictionary: left.filter { keys.contains($0.key) }).isEqual(to: right.filter { keys.contains($0.key) })
}
func restoredProxy(_ current: Object, _ records: [[String: Object]]) -> (Object, Int, Int) {
    var next = current, restored = 0, foreign = 0
    for keys in proxyGroups {
        let matching = records.first { record in record["applied"].map { equalGroup(current, $0, keys) } ?? false }
        if let record = matching, let original = record["original"], !equalGroup(current, original, keys) {
            for key in keys { next[key] = original[key] }
            restored += 1
        } else if matching == nil && records.contains(where: { $0["applied"] != nil }) { foreign += 1 }
    }
    return (next, restored, foreign)
}
struct NetworkInputs {
    var baseline: [String: Object]
    var live: [String: [String: Object]]
    var before: [String: [String: Object]]
}
struct NetworkPlan {
    var proxies: [String: Object] = [:]
    var dns: [String: Object] = [:]
    var restored = 0
    var skippedForeign = 0
    var dnsRestored = 0
    var changes: Int { restored + dnsRestored }
    func result(writeSkipped: Bool) -> Object {
        ["restored": restored, "skippedForeign": skippedForeign, "dnsRestored": dnsRestored,
         "changes": changes, "writeSkipped": writeSkipped]
    }
}
func networkInputs(_ directory: URL) throws -> NetworkInputs {
    let path = directory.appendingPathComponent("network-before.plist")
    try protectedFile(path.path)
    guard let baseline = try PropertyListSerialization.propertyList(from: Data(contentsOf: path), format: nil) as? [String: Object] else {
        throw Failure("Invalid network ownership snapshot")
    }
    return NetworkInputs(baseline: baseline,
                         live: try savedProxyRecords(appRoot.appendingPathComponent("service-proxies.plist")),
                         before: try savedProxyRecords(directory.appendingPathComponent("proxy-before.plist")))
}
func networkPlan(_ current: [String: Object], _ inputs: NetworkInputs, dnsOwned: Bool) -> NetworkPlan {
    var plan = NetworkPlan()
    for (id, row) in current {
        if let proxy = row["proxy"] as? Object {
            let (next, count, skipped) = restoredProxy(proxy, [inputs.live[id], inputs.before[id]].compactMap { $0 })
            if count > 0 { plan.proxies[id] = next; plan.restored += count }
            plan.skippedForeign += skipped
        }
        if dnsOwned, var dns = row["dns"] as? Object, let original = inputs.baseline[id]?["dns"] as? Object,
           dns["ServerAddresses"] as? [String] == ["127.0.0.1"], dns["ServerPort"] as? Int == 28153,
           !(original["ServerAddresses"] as? [String] == ["127.0.0.1"] && original["ServerPort"] as? Int == 28153) {
            dns["ServerAddresses"] = original["ServerAddresses"]; dns["ServerPort"] = original["ServerPort"]
            plan.dns[id] = dns; plan.dnsRestored += 1
        }
    }
    return plan
}
func restoreIfNeeded(_ inputs: NetworkInputs, dnsOwned: Bool,
                     read: () throws -> [String: Object], write: (NetworkPlan) throws -> Object) throws -> Object {
    let plan = networkPlan(try read(), inputs, dnsOwned: dnsOwned)
    // No authorization session or write-side SCPreferences IPC for an already-off network.
    if plan.changes == 0 { return plan.result(writeSkipped: true) }
    return try write(plan)
}
func matchingStopOwner(_ lease: Lease, _ directory: URL, _ latch: Object) -> Bool {
    latch["schema"] as? String == "bez.canary.stop.v1" &&
        latch["leaseId"] as? String == lease.leaseId && latch["directory"] as? String == directory.path
}
func matchingStop(_ lease: Lease, _ directory: URL, _ latch: Object) -> Bool {
    lease.phase == "expired" && matchingStopOwner(lease, directory, latch)
}
func requireNetworkRestoreFence(_ directory: URL) throws {
    try protectedFile(stopURL.path)
    guard matchingStop(try state(directory), directory, try object(stopURL)) else {
        throw Failure("Network restoration requires the matching expired lease and stop latch")
    }
}
func restoreNetwork(_ directory: URL, dnsOwned: Bool) throws -> Object {
    let inputs = try networkInputs(directory)
    return try restoreIfNeeded(inputs, dnsOwned: dnsOwned, read: { try networkSnapshot() }) { _ in
        try requireNetworkRestoreFence(directory)
        // Root-owned proxy state is restored independently by the fixed root helper.
        // This user snapshot cannot grant that helper authority over legacy settings.
        throw Failure("legacy_proxy_restore_unverified: owned user proxy settings remain after root cleanup")
    }
}
struct NetworkWorkerResult {
    var value: Object?
    var error: String?
    var command: CommandResult
}
func decodedNetworkWorker(_ result: CommandResult, operation: String) -> NetworkWorkerResult {
    guard inventoryOutputValid(result), let data = result.output.data(using: .utf8),
          let value = try? JSONSerialization.jsonObject(with: data) as? Object, value["ok"] as? Bool == true else {
        let reason = result.timedOut ? "timed out" :
            (result.output.contains("durable_restore_unavailable") ? "durable_restore_unavailable" :
                (result.output.contains("legacy_proxy_restore_unverified") ? "legacy_proxy_restore_unverified" : "failed or returned an invalid result"))
        return NetworkWorkerResult(value: nil, error: operation + " " + reason, command: result)
    }
    return NetworkWorkerResult(value: value, error: nil, command: result)
}
func boundedNetwork(_ directory: URL, restore: Bool, dnsOwned: Bool = false) -> NetworkWorkerResult {
    let binary = directory.appendingPathComponent("watchdog")
    do { try protectedFile(binary.path, executable: true) }
    catch { return NetworkWorkerResult(value: nil, error: "network worker is not trusted", command: CommandResult(code: 126, output: "")) }
    let operation = restore ? "network-restore" : "network-check"
    var arguments = [operation, "--dir", directory.path]
    if dnsOwned { arguments.append("--dns-owned") }
    return decodedNetworkWorker(execute(binary.path, arguments, timeout: 8, maximumOutput: 16384), operation: operation)
}
func networkWorker(_ directory: URL, restore: Bool, dnsOwned: Bool) throws -> Object {
    let binary = directory.appendingPathComponent("watchdog")
    try protectedFile(binary.path, executable: true)
    guard URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path == binary.path else {
        throw Failure("Network worker must be the enrolled private binary")
    }
    _ = try state(directory)
    if restore {
        // The parent owns control.lock; taking it here would deadlock its bounded child.
        try requireNetworkRestoreFence(directory)
        var result = try restoreNetwork(directory, dnsOwned: dnsOwned); result["ok"] = true
        return result
    }
    let inputs = try networkInputs(directory)
    let plan = networkPlan(try networkSnapshot(), inputs, dnsOwned: dnsOwned)
    return ["ok": true, "remainingOwnedProxy": plan.restored, "remainingOwnedDNS": plan.dnsRestored,
            "skippedForeign": plan.skippedForeign]
}
func remainingOwnedProxy(_ directory: URL) -> Int {
    boundedNetwork(directory, restore: false).value?["remainingOwnedProxy"] as? Int ?? -1
}
// Publish a complete latch only when the name is absent. In particular a
// dangling symlink or explicit external STOP remains an activation fence.
func publishStopIfAbsent(_ latch: Object, _ url: URL) throws {
    let staged = url.deletingLastPathComponent().appendingPathComponent(".stop-" + UUID().uuidString)
    defer { try? fm.removeItem(at: staged) }
    try writeObject(latch, staged)
    guard link(staged.path, url.path) == 0 || errno == EEXIST else {
        throw Failure("Could not publish watchdog STOP without overwriting an existing latch")
    }
}
func setStop(_ lease: Lease, _ directory: URL) throws {
    try publishStopIfAbsent(["schema": "bez.canary.stop.v1", "leaseId": lease.leaseId, "directory": directory.path,
                             "expiredAt": lease.expiredAt ?? Clock.now.epoch, "reason": lease.stopReason ?? (lease.forced ? "forced-control-loss" : "control-contact-lost")], stopURL)
}

func knownPorts(_ directory: URL) -> [Int] {
    var ports = Set([28110])
    for url in [directory.appendingPathComponent("ports-before"), appRoot.appendingPathComponent("ports")] {
        if let content = try? String(contentsOf: url, encoding: .utf8) {
            for line in content.split(separator: "\n") {
                let pair = line.split(separator: "=", maxSplits: 1).map(String.init)
                if pair.count == 2, ["socks", "http", "web", "api", "SOCKS_PORT", "HTTP_PORT", "WEB_PORT", "API_PORT"].contains(pair[0]), let port = Int(pair[1]), (1024...65535).contains(port) { ports.insert(port) }
            }
        }
    }
    return ports.sorted()
}
func listenerInventory(_ lease: Lease, _ directory: URL, _ processes: ProcessInventory) -> ([Object], [String]) {
    let ports = knownPorts(directory).map(String.init).joined(separator: ",")
    let result = execute("/usr/sbin/lsof", ["-nP", "-iTCP:" + ports, "-sTCP:LISTEN", "-F", "pn"], maximumOutput: 1048576)
    if result.code == 1 && result.output.isEmpty && !result.timedOut && !result.truncated { return ([], []) }
    guard inventoryOutputValid(result) else { return ([], ["listener inventory failed or was truncated"]) }
    let owned = Set(processes.processes.map(\.pid))
    var pid: Int32?, listeners: [Object] = [], errors: [String] = []
    for row in result.output.split(separator: "\n") {
        if row.hasPrefix("p") { pid = Int32(row.dropFirst()) }
        else if row.hasPrefix("n"), let pid = pid {
            if owned.contains(pid) { listeners.append(["pid": Int(pid), "endpoint": String(row.dropFirst())]); continue }
            let identity = execute("/bin/ps", ["-p", String(pid), "-o", "uid=,comm="], maximumOutput: 8192)
            let fields = identity.output.trimmingCharacters(in: .whitespacesAndNewlines).split(maxSplits: 1, whereSeparator: \.isWhitespace).map(String.init)
            if !inventoryOutputValid(identity) || fields.count != 2 {
                if kill(pid, 0) == 0 || errno != ESRCH { errors.append("listener ownership could not be verified: \(pid)") }
                continue
            }
            guard let uid = UInt32(fields[0]) else { errors.append("listener uid could not be verified"); continue }
            if uid != userID { continue }
            if let (executable, args) = processArguments(pid) {
                if ownedKind(executable: executable, args: args, uid: uid, candidates: lease.candidates, home: userHome.path) != nil {
                    listeners.append(["pid": Int(pid), "endpoint": String(row.dropFirst())])
                }
            } else if potentiallyOwnedExecutable(fields[1], candidates: lease.candidates) { errors.append("listener argv could not be verified: \(pid)") }
        } else { errors.append("unparsed listener inventory row") }
    }
    return (listeners, errors)
}

func disabledLabelState(_ result: CommandResult, _ label: String) -> Bool? {
    guard !label.isEmpty, label.utf8.allSatisfy({ $0 < 128 }), inventoryOutputValid(result) else { return nil }
    let text = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !text.contains("\0"),
          text.hasPrefix("disabled services = {"), text.hasSuffix("}") else { return nil }
    let body = String(text.dropFirst("disabled services = {".count).dropLast())
    let row = try! NSRegularExpression(pattern: #"^\s*"([^"]*)"\s*=>\s*(true|false|disabled|enabled)\s*$"#)
    var values: [String: Bool] = [:]
    for line in body.split(separator: "\n") {
        if line.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { continue }
        let value = String(line), range = NSRange(value.startIndex..<value.endIndex, in: value)
        guard let match = row.firstMatch(in: value, range: range),
              let nameRange = Range(match.range(at: 1), in: value),
              let stateRange = Range(match.range(at: 2), in: value) else { return nil }
        let name = String(value[nameRange]), state = String(value[stateRange])
        // Native launchd can print invalid UTF-8 or an empty name for foreign labels.
        // Only this exact ASCII label contributes to its ownership proof; decoded
        // collisions between foreign names cannot hide or duplicate this label.
        if name != label { continue }
        guard values[name] == nil else { return nil }
        values[name] = state == "true" || state == "disabled"
    }
    // No override in a complete map means launchd's normal enabled state.
    return values[label] ?? false
}
func disabledLabelsVerified(_ result: CommandResult, _ labels: [String]) -> Bool {
    labels.allSatisfy { disabledLabelState(result, $0) == true } &&
        disabledLabelState(result, guardLabel) != nil
}
func readOnlyOffState(_ lease: Lease, _ directory: URL) -> Object {
    var errors: [String] = []
    do {
        try protectedFile(stopURL.path)
        let latch = try object(stopURL)
        if latch["schema"] as? String != "bez.canary.stop.v1" || latch["leaseId"] as? String != lease.leaseId || latch["directory"] as? String != directory.path {
            errors.append("matching persistent stop latch is missing")
        }
    } catch { errors.append("persistent stop latch could not be verified") }
    let inventory = processInventory(lease)
    errors += inventory.errors
    let (listeners, listenerErrors) = listenerInventory(lease, directory, inventory)
    errors += listenerErrors
    let ownedLabels = userLabels.filter { userJobOwned($0, candidates: lease.candidates) }
    errors += userJobOwnershipErrors(lease.candidates, ownedLabels: ownedLabels)
    let jobs = ownedLabels.filter { !serviceAbsent(execute("/bin/launchctl", ["print", domain + "/" + $0])) }
    let roots = loadedRootJobs()
    if !disabledLabelsVerified(execute("/bin/launchctl", ["print-disabled", domain]), ownedLabels) {
        errors.append("owned launchd autostart is not verified disabled")
    }
    do {
        let update = appRoot.appendingPathComponent("auto-update")
        try protectedFile(update.path)
        if try Data(contentsOf: update) != Data("enabled=0\n".utf8) { errors.append("auto-update is not disabled") }
    } catch { errors.append("auto-update disabled state could not be verified") }
    if !listeners.isEmpty { errors.append("owned listeners remain") }
    if !roots.isEmpty { errors.append("owned root services still loaded: " + roots.joined(separator: ", ")) }
    if !jobs.isEmpty { errors.append("owned user services still loaded: " + jobs.joined(separator: ", ")) }
    if !inventory.processes.isEmpty { errors.append("owned client processes remain") }
    let network = boundedNetwork(directory, restore: false)
    if let error = network.error { errors.append(error) }
    if network.value?["remainingOwnedProxy"] as? Int != 0 { errors.append("owned proxy settings remain or could not be verified") }
    var proxyControl: Object = ["required": lease.durableProxyRequired == true, "available": false]
    do {
        if let proof = try observedProxyControl(lease) {
            proxyControl.merge(proof.summary, uniquingKeysWith: { _, next in next })
            if !proof.offClean { errors.append("durable proxy off state is not verified") }
        } else { proxyControl["legacyCompatibility"] = true }
    } catch { errors.append("durable proxy capability readback failed") }
    if dnsArtifacts.contains(where: pathEntryExists) { errors.append("owned DNS artifacts remain") }
    if vpnArtifacts.contains(where: pathEntryExists) { errors.append("owned VPN artifacts remain") }
    if guardianArtifacts.contains(where: pathEntryExists) { errors.append("owned native recovery artifacts remain") }
    return ["errors": errors, "remainingOwnedProcesses": inventory.processes.map(\.json), "remainingOwnedListeners": listeners,
            "remainingOwnedRootLabels": roots, "remainingOwnedUserLabels": jobs, "safeOff": errors.isEmpty,
            "observedAt": Clock.now.epoch, "monitoring": true, "proxyControl": proxyControl]
}
func cleanupProgress(_ lease: Lease, _ directory: URL, phase: String, errors: [String], stoppedLabels: [String]) throws {
    var receipt = (try? object(directory.appendingPathComponent("receipt.json"))) ?? [:]
    let previousLabels = receipt["stoppedLabels"] as? [String] ?? []
    receipt.merge(["expiredAt": lease.expiredAt ?? Clock.now.epoch, "forced": lease.forced,
                   "cleanupPhase": phase, "observedAt": Clock.now.epoch, "safeOff": false,
                   "stoppedLabels": Array(Set(previousLabels + stoppedLabels)).sorted(), "errors": errors],
                  uniquingKeysWith: { _, next in next })
    try writeObject(receipt, directory.appendingPathComponent("receipt.json"))
}
func offPass(_ lease: Lease, _ directory: URL) -> Object {
    var errors: [String] = [], disabled: [String] = []
    func progress(_ phase: String) {
        do { try cleanupProgress(lease, directory, phase: phase, errors: errors, stoppedLabels: disabled) }
        catch { errors.append("cleanup progress receipt could not be saved") }
    }
    progress("disable-user-jobs")
    disabled = disableUserJobs(lease.candidates)
    progress("stop-owned-processes")
    let killed = stopOwnedProcesses(lease)
    do { try writeData(Data("enabled=0\n".utf8), appRoot.appendingPathComponent("auto-update")) }
    catch { errors.append("auto-update latch: " + error.localizedDescription) }
    progress("root-service-inventory")
    let rootsBefore = loadedRootJobs()
    let dnsOwned = rootsBefore.contains("com.bezrabotnyi.bez-smart-dns") || pathEntryExists("/Library/Application Support/BezVPN/smart-dns-network.plist")
    let requests = rootCleanupRequests(rootsBefore)
    let dnsRequested = requests.dns, vpnRequested = requests.vpn
    progress("root-proxy-off")
    var durableProxy: Object = ["requested": lease.durableProxyRequired == true, "available": false]
    do { durableProxy = try stopDurableProxy(lease, directory) }
    catch { errors.append("durable proxy cleanup failed: " + error.localizedDescription) }
    progress("network-restore")
    let network = boundedNetwork(directory, restore: true, dnsOwned: dnsOwned)
    if let error = network.error { errors.append(error) }
    var proxy = network.value ?? [:]; proxy["worker"] = network.command.json
    let commands = rootOffCommands(dns: dnsRequested, vpn: vpnRequested, progress: progress)
    let dns = commands.dns, vpn = commands.vpn
    progress("verify-user-jobs")
    disabled = Array(Set(disabled + disableUserJobs(lease.candidates))).sorted()
    _ = stopOwnedProcesses(lease)
    progress("verify-off-state")
    var receipt = readOnlyOffState(lease, directory)
    errors += receipt["errors"] as? [String] ?? []
    if !inventoryOutputValid(dns) { errors.append("dns-off did not finish cleanly (code \(dns.code))") }
    if !inventoryOutputValid(vpn) { errors.append("vpn-off did not finish cleanly (code \(vpn.code))") }
    let roots = receipt["remainingOwnedRootLabels"] as? [String] ?? []
    var dnsResult = dns.json; dnsResult["requested"] = dnsRequested
    dnsResult["verifiedOff"] = !roots.contains(where: { $0.contains("smart-dns") }) && !(dnsArtifacts + guardianArtifacts).contains(where: pathEntryExists)
    var vpnResult = vpn.json; vpnResult["requested"] = vpnRequested
    vpnResult["verifiedOff"] = !roots.contains(where: { $0.contains("bez-vpn") }) && !vpnArtifacts.contains(where: pathEntryExists)
    receipt.merge(["expiredAt": lease.expiredAt ?? Clock.now.epoch, "forced": lease.forced, "stoppedLabels": disabled,
                   "stoppedPIDs": killed.map(Int.init), "proxy": proxy, "proxyControlOff": durableProxy, "dns": dnsResult, "vpn": vpnResult,
                   "cleanupPhase": "complete", "errors": errors, "safeOff": errors.isEmpty], uniquingKeysWith: { _, next in next })
    return receipt
}
func authenticate(_ directory: URL, _ supplied: String?) throws {
    let expected = directory.appendingPathComponent("lease.key")
    guard supplied == expected.path else { throw Failure("Exact lease token file required") }
    try protectedFile(expected.path)
    let key = try Data(contentsOf: expected)
    guard key.count >= 32, digest(key) == (try enrollment(directory)).tokenDigest else { throw Failure("Invalid lease token") }
}
// Read enrollment artifacts without following symlinks or accepting unbounded data.
func setupEnrollmentBytes(_ url: URL, max: Int, privateRequired: Bool = false) throws -> Data {
    let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
    guard descriptor >= 0 else { throw Failure("Could not open guarded setup input") }
    let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
    defer { try? file.close() }
    var metadata = stat()
    guard fstat(descriptor, &metadata) == 0, metadata.st_uid == userID, metadata.st_nlink == 1,
          metadata.st_mode & S_IFMT == S_IFREG,
          metadata.st_mode & (privateRequired ? 0o077 : 0o022) == 0,
          metadata.st_size >= 0, metadata.st_size <= Int64(max) else {
        throw Failure("Invalid ownership or bound for guarded setup input")
    }
    let data = try file.read(upToCount: max + 1) ?? Data()
    let observed = try fileInfo(url.path)
    guard data.count == Int(metadata.st_size), observed.st_dev == metadata.st_dev, observed.st_ino == metadata.st_ino,
          observed.st_uid == metadata.st_uid, observed.st_size == metadata.st_size, observed.st_mode == metadata.st_mode,
          observed.st_mtimespec.tv_sec == metadata.st_mtimespec.tv_sec,
          observed.st_mtimespec.tv_nsec == metadata.st_mtimespec.tv_nsec else {
        throw Failure("Guarded setup input changed during observation")
    }
    return data
}

let setupFileReplaySHA256 = "dd72631a36c81b4879fb361181ceb018427c6ef3a0b773034e97f2397bd82700"

func setupPreimageCandidate(_ bytes: Data, uid: UInt32) throws -> String {
    guard bytes.last == 0, String(data: bytes, encoding: .utf8) != nil else {
        throw Failure("Invalid guarded setup preimage")
    }
    let fields = bytes.dropLast().split(separator: 0, omittingEmptySubsequences: false)
        .map { String(decoding: $0, as: UTF8.self) }
    guard fields.count >= 15, fields.count <= 396, (fields.count - 12) % 3 == 0,
          fields[0] == "bez.setup.preimage.v1", fields[1] == String(uid),
          fields[2].range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
          fields[3..<10].allSatisfy({ $0 == "0" || $0 == "1" }) else {
        throw Failure("Guarded setup preimage header is invalid")
    }
    return fields[2]
}

func fixedNetworkWitness(_ action: String, bindingSHA: String, timeout: Double) throws -> CommandResult {
    guard ["native-watchdog-enroll", "native-watchdog-readback",
           "native-watchdog-resolver-admission", "native-watchdog-resolver-apply",
           "native-watchdog-resolver-undo", "native-watchdog-resolver-undo-receipt"].contains(action),
          bindingSHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
          timeout > 0 else { throw Failure("Invalid guarded network witness request") }
    try requireProxyControlTrust()
    return execute("/usr/bin/sudo", ["-k", "-n", rootHelper, action], timeout: timeout,
                   maximumOutput: 4096, input: Data((bindingSHA + "\n").utf8))
}
func bindSetup(_ directory: URL, token: String?, nonce: String?, preimageSHA: String?, candidatePath: String?,
               networkWitness: Bool = false) throws -> String {
    try authenticate(directory, token)
    return try withControlLock {
        let lease = try state(directory)
        guard lease.phase == "armed", remaining(lease, Clock.now) >= 15,
              !pathEntryExists(stopURL.path), try status(directory)["watchdogAlive"] as? Bool == true,
              let nonce, nonce.range(of: "^[.]bez-setup[.][a-zA-Z0-9]{8}$", options: .regularExpression) != nil,
              let preimageSHA, preimageSHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              let candidatePath, lease.candidates.contains(candidatePath) else {
            throw Failure("Guarded setup lease unavailable, stopped or mismatch")
        }
        let baselineURL = directory.appendingPathComponent("baseline.json")
        let baselineData = try setupEnrollmentBytes(baselineURL, max: 65536, privateRequired: true)
        guard let baseline = try JSONSerialization.jsonObject(with: baselineData) as? Object,
              baseline["setupCandidatePath"] as? String == candidatePath,
              let expectedCandidate = baseline["setupCandidateSHA256"] as? String,
              digest(try setupEnrollmentBytes(URL(fileURLWithPath: candidatePath), max: 16 * 1024 * 1024)) == expectedCandidate else {
            throw Failure("Guarded setup candidate is not the exact enrolled file")
        }
        let stage = userHome.appendingPathComponent(".local/bin").appendingPathComponent(nonce)
        let stageInfo = try fileInfo(stage.path)
        guard stage.resolvingSymlinksInPath().path == stage.path, stageInfo.st_uid == userID,
              stageInfo.st_mode & S_IFMT == S_IFDIR, stageInfo.st_mode & 0o077 == 0 else {
            throw Failure("Guarded setup stage is not private")
        }
        let preimage = try setupEnrollmentBytes(stage.appendingPathComponent("preimage-v1"), max: 65536, privateRequired: true)
        guard digest(preimage) == preimageSHA, try setupPreimageCandidate(preimage, uid: userID) == expectedCandidate else {
            throw Failure("Guarded setup preimage does not match the candidate")
        }
        let replay = try setupEnrollmentBytes(stage.appendingPathComponent("setup-replay.py"), max: 65536, privateRequired: true)
        guard digest(replay) == setupFileReplaySHA256 else { throw Failure("Unknown guarded setup replay implementation") }
        let network = try setupEnrollmentBytes(directory.appendingPathComponent("network-before.plist"), max: 1024 * 1024, privateRequired: true)
        let proxies = try setupEnrollmentBytes(directory.appendingPathComponent("proxy-before.plist"), max: 1024 * 1024, privateRequired: true)
        let binding = directory.appendingPathComponent("setup-binding.json")
        guard remaining(lease, Clock.now) >= 15, !pathEntryExists(stopURL.path), !pathEntryExists(binding.path) else {
            throw Failure("Guarded setup is already bound, expired or stopped")
        }
        try writeObject(["schema":"bez.canary.setup-binding.v1", "leaseId":lease.leaseId,
                         "nonce":nonce, "preimageSHA256":preimageSHA, "candidatePath":candidatePath,
                         "candidateSHA256":expectedCandidate, "baselineSHA256":digest(baselineData),
                         "networkBeforeSHA256":digest(network), "proxyBeforeSHA256":digest(proxies),
                         "networkWitnessRequested":networkWitness], binding)
        if networkWitness {
            let bindingSHA = digest(try setupEnrollmentBytes(binding, max: 65536, privateRequired: true))
            let result = try fixedNetworkWitness("native-watchdog-enroll", bindingSHA: bindingSHA, timeout: 12)
            guard inventoryOutputValid(result), result.output == "native-watchdog-enrollment-bound\n",
                  !pathEntryExists(stopURL.path), remaining(try state(directory), Clock.now) >= 10 else {
                throw Failure("Guarded root network witness did not acknowledge setup")
            }
        }
        return "setup-bound:" + nonce + ":" + preimageSHA
    }
}

// Read the actual restored plist and current native pointer after replay,
/// not the backup alone. Identity evidence can never authorize launch on its own.
func expiredSetupFileReplay(_ lease: Lease, _ directory: URL) throws -> Object? {
    let descriptor = directory.appendingPathComponent("setup-binding.json")
    guard pathEntryExists(descriptor.path) else { return nil }
    guard lease.phase == "expired", lease.forced == false, lease.stopReason == nil,
          let expiredAtUptime = lease.expiredAtUptime else { return ["status":"unverified-expiry"] }
    let stop = try setupEnrollmentBytes(stopURL, max: 4096, privateRequired: true)
    guard let latch = try JSONSerialization.jsonObject(with: stop) as? Object,
          matchingStop(lease, directory, latch), latch["reason"] as? String == "control-contact-lost" else {
        return ["status":"external-stop-preserved"]
    }
    let record = try setupEnrollmentBytes(descriptor, max: 65536, privateRequired: true)
    guard let binding = try JSONSerialization.jsonObject(with: record) as? Object,
          binding["schema"] as? String == "bez.canary.setup-binding.v1",
          binding["leaseId"] as? String == lease.leaseId,
          let nonce = binding["nonce"] as? String,
          nonce.range(of: "^[.]bez-setup[.][a-zA-Z0-9]{8}$", options: .regularExpression) != nil,
          let preimageSHA = binding["preimageSHA256"] as? String,
          preimageSHA.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
        throw Failure("Guarded setup replay binding is invalid")
    }
    for (key, name, size) in [("baselineSHA256","baseline.json",65536),
        ("networkBeforeSHA256","network-before.plist",1048576), ("proxyBeforeSHA256","proxy-before.plist",1048576)] {
        let captured = try setupEnrollmentBytes(directory.appendingPathComponent(name), max: size, privateRequired: true)
        guard binding[key] as? String == digest(captured) else { throw Failure("Guarded setup baseline changed") }
    }
    let homeBin = userHome.appendingPathComponent(".local/bin")
    let stage = homeBin.appendingPathComponent(nonce)
    let stageInfo = try fileInfo(stage.path)
    guard stage.resolvingSymlinksInPath().path == stage.path, stageInfo.st_uid == userID,
          stageInfo.st_mode & S_IFMT == S_IFDIR, stageInfo.st_mode & 0o077 == 0 else {
        throw Failure("Guarded setup replay stage is not private")
    }
    let preimage = try setupEnrollmentBytes(stage.appendingPathComponent("preimage-v1"), max: 65536, privateRequired: true)
    let bytes = try setupEnrollmentBytes(stage.appendingPathComponent("setup-replay.py"), max: 65536, privateRequired: true)
    guard digest(preimage) == preimageSHA, digest(bytes) == setupFileReplaySHA256,
          let code = String(data: bytes, encoding: .utf8) else { throw Failure("Guarded setup replay bytes changed") }
    let now = Clock.now.uptime
    let budget = min(10, expiredAtUptime + 100 - now - 1)
    guard now >= expiredAtUptime, budget > 0 else { return ["status":"rollback-window-expired"] }
    let result = execute("/usr/bin/python3", ["-I", "-c", code, "recover-expired", stopURL.path, digest(stop), lease.leaseId, directory.path,
        homeBin.path, appRoot.path, nonce, preimageSHA, homeBin.appendingPathComponent("bez").path,
        appRoot.appendingPathComponent("config.json").path, appRoot.appendingPathComponent("config-base.json").path,
        userHome.appendingPathComponent("Library/LaunchAgents/com.bezrabotnyi.bez-web.plist").path,
        userHome.appendingPathComponent("Library/LaunchAgents/com.bezrabotnyi.bez-tray.plist").path], timeout: budget)
    guard inventoryOutputValid(result), !result.processAlive,
          let replay = try? JSONSerialization.jsonObject(with: Data(result.output.utf8)) as? Object,
          replay["servicesRestarted"] as? Bool == false,
          let restored = replay["restored"] as? Int, restored >= 0,
          let before = replay["alreadyBefore"] as? Int, before >= 0,
          let pending = replay["unacknowledged"] as? Int, pending >= 0,
          restored + before + pending == 5 else {
        return ["status":"file-replay-not-verified","worker":result.json]
    }
    var receipt: Object = ["status":pending == 0 ? "acknowledged-files-restored" : "partial-file-replay",
                           "restored":restored, "alreadyBefore":before, "unacknowledged":pending, "servicesRestarted":false]
    if pending == 0, exactBoolean(binding["networkWitnessRequested"]) == true {
        do {
            let remainingBudget = min(12, expiredAtUptime + 100 - Clock.now.uptime - 1)
            guard digest(try setupEnrollmentBytes(stopURL, max: 4096, privateRequired: true)) == digest(stop)
            else { throw Failure("STOP changed before guarded root readback") }
            let result = try fixedNetworkWitness("native-watchdog-readback", bindingSHA: digest(record), timeout: remainingBudget)
            guard inventoryOutputValid(result),
                  let proof = try JSONSerialization.jsonObject(with: Data(result.output.utf8)) as? Object,
                  proof["schema"] as? String == "bez.native-watchdog-network-readback.v1",
                  exactBoolean(proof["activationPermitted"]) == false,
                  digest(try setupEnrollmentBytes(stopURL, max: 4096, privateRequired: true)) == digest(stop)
            else { throw Failure("Guarded root readback was not verified") }
            var witness: Object = ["status":"root-readback-observed",
                "routePreimageMatches":exactBoolean(proof["routePreimageMatches"]) == true,
                "dnsPreimageMatches":exactBoolean(proof["dnsPreimageMatches"]) == true,
                "activationPermitted":false]
            // Relay actual root claims, never synthesize missing evidence.
            for key in ["guardedRouteCheckpointVerified", "guardedDNSCheckpointVerified"] {
                if let observed = exactBoolean(proof[key]) { witness[key] = observed }
            }
            receipt["guardedNetworkWitness"] = witness
        } catch { receipt["guardedNetworkWitness"] = ["status":"root-readback-unverified","activationPermitted":false] }
    }
    return receipt
}

func projectedProxyControl(_ receipt: Object, baseline: Object, now: Double) -> Object {
    let fromReceipt = receipt["proxyControl"] as? Object
    let source = fromReceipt ?? (baseline["proxyControl"] as? Object) ?? [:]
    let observed = (fromReceipt == nil ? baseline["proxyControlObservedAt"] : receipt["observedAt"]) as? Double
    let keys = Set(["available", "action", "generation", "state", "verified", "durableRestore", "writerStopped",
                    "remainingOwnedGroups", "uncertainGenerations", "workerTimeoutSeconds", "blocked", "legacyCompatibility"])
    var result = source.filter { keys.contains($0.key) }
    result["cached"] = true
    result["source"] = fromReceipt == nil ? "enrollment" : "cleanup-readback"
    if let observed = observed, observed.isFinite, observed > 0, observed <= now + 1 {
        result["observedAt"] = observed; result["ageSeconds"] = max(0, now - observed)
        result["available"] = exactBoolean(source["available"]) == true
    } else { result["available"] = false }
    return result
}
func proxyEnrollmentBaseline(_ directory: URL) -> Object {
    let path = directory.appendingPathComponent("baseline.json")
    do {
        try protectedFile(path.path)
        guard try fileInfo(path.path).st_size <= 65536 else { return [:] }
        return try object(path)
    } catch { return [:] }
}
func status(_ directory: URL) throws -> Object {
    let lease = try state(directory), now = Clock.now
    let receipt = (try? object(directory.appendingPathComponent("receipt.json"))) ?? [:]
    // Status and heartbeat callers have a four-second budget. Fresh privileged
    // checks belong to enrollment, cleanup verification and explicit recovery.
    let proxy = projectedProxyControl(receipt, baseline: proxyEnrollmentBaseline(directory), now: now.epoch)
    let process = lease.watchdogPID > 0 ? processArguments(lease.watchdogPID) : nil
    return ["schema": lease.schema, "leaseId": lease.leaseId,
            "phase": lease.phase == "armed" && remaining(lease, now) == 0 ? "expired" : lease.phase,
            "remainingSeconds": Int(ceil(remaining(lease, now))),
            "maxRemainingSeconds": Int(ceil(max(0, min(lease.absoluteDeadlineEpoch - now.epoch, lease.absoluteDeadlineUptime - now.uptime)))),
            "deadlineEpoch": lease.deadlineEpoch, "absoluteDeadlineEpoch": lease.absoluteDeadlineEpoch,
            "manualStop": pathEntryExists(stopURL.path), "watchdogAlive": process?.0 == directory.appendingPathComponent("watchdog").path,
            "safeOff": receipt["safeOff"] as? Bool == true, "receipt": receipt,
            "globalRecoveryAvailable": exactBoolean(proxy["available"]) == true,
            "proxyRecoveryRequired": lease.durableProxyRequired == true,
            "proxyControl": proxy]
}
func requireHelper() throws {
    for path in ["/Library", "/Library/PrivilegedHelperTools"] {
        let value = try fileInfo(path)
        guard value.st_uid == 0, value.st_mode & 0o022 == 0, value.st_mode & S_IFMT == S_IFDIR else { throw Failure("Untrusted privileged helper directory") }
    }
    try protectedFile(rootHelper, owner: 0, executable: true)
    let policy = execute("/usr/bin/sudo", ["-k", "-n", "-l"], timeout: 5)
    guard policy.code == 0, policy.output.contains("NOPASSWD:"),
          ["dns-off", "vpn-off"].allSatisfy({ policy.output.contains(rootHelper + " " + $0) }) else {
        throw Failure("The existing fixed DNS/VPN helper must be allowed without a password")
    }
}

let dnsArtifacts = [
    "/Library/LaunchDaemons/com.bezrabotnyi.bez-smart-dns.plist",
    "/Library/Application Support/BezVPN/smart-dns-network.plist",
    "/Library/Application Support/BezVPN/smart-dns-pending.json",
    "/Library/Application Support/BezVPN/smart-dns-hosts",
    "/Library/Application Support/BezVPN/smart-dns-global",
    "/Library/Application Support/BezVPN/smart-dns-health-start",
    "/Library/Application Support/BezVPN/smart-dns-health-next",
    "/Library/Application Support/BezVPN/smart-dns.json"
]
let vpnArtifacts = [
    "/Library/LaunchDaemons/com.bezrabotnyi.bez-vpn.plist",
    "/Library/Application Support/BezVPN/vpn-tun.json",
    "/Library/Application Support/BezVPN/native-fallback-owner.json",
    "/Library/Application Support/BezVPN/native-fallback-pending.json"
]
let guardianArtifacts = [
    "/Library/LaunchDaemons/com.bezrabotnyi.bez-smart-dns.health.plist",
    "/Library/Application Support/BezVPN/native-hosts-pending.json"
]
let rootArtifacts = dnsArtifacts + vpnArtifacts + guardianArtifacts
func rootCleanupRequests(_ roots: [String], exists: (String) -> Bool = pathEntryExists) -> (dns: Bool, vpn: Bool) {
    // The shared DNS controller recovers pending hosts/fallback journals under STOP.
    let dns = roots.contains { $0.hasPrefix("com.bezrabotnyi.bez-smart-dns") } ||
        (dnsArtifacts + guardianArtifacts).contains(where: exists)
    let vpn = roots.contains { $0.hasPrefix("com.bezrabotnyi.bez-vpn") } || vpnArtifacts.contains(where: exists)
    return (dns, vpn)
}
let rootCleanupTimeout = 60.0
let rootCleanupVPNReserve = 18.0
let rootCleanupTerminationReserve = 1.0
func rootOffCommands(dns: Bool, vpn: Bool,
                     progress: (String) -> Void,
                     run: (String, Double) -> CommandResult = { action, timeout in
                         execute("/usr/bin/sudo", ["-k", "-n", rootHelper, action], timeout: timeout)
                     },
                     now: () -> Double = { ProcessInfo.processInfo.systemUptime }) -> (dns: CommandResult, vpn: CommandResult) {
    // The pair shares one monotonic budget. Reserve time for the second
    // action and for bounded process termination; a timeout is not proof
    // that an already submitted privileged mutation stopped.
    let started = now()
    let deadline = started + rootCleanupTimeout
    var lastObserved = started
    func attempt(_ action: String, required: Bool, reserve: Double) -> CommandResult {
        progress(action)
        guard required else { return CommandResult(code: 0, output: "") }
        let observed = now()
        let budget = deadline - observed - reserve - rootCleanupTerminationReserve
        guard observed.isFinite, observed >= lastObserved, budget.isFinite, budget > 0 else {
            return CommandResult(code: 124, output: "shared root cleanup deadline unavailable or exhausted", timedOut: true)
        }
        lastObserved = observed
        return run(action, budget)
    }
    let dnsResult = attempt("dns-off", required: dns, reserve: vpn ? rootCleanupVPNReserve : 0)
    let vpnResult = attempt("vpn-off", required: vpn, reserve: 0)
    return (dnsResult, vpnResult)
}
struct OffStability {
    var passes = 0
    var cleanSince: Double? = nil
    var lastUptime: Double? = nil
    mutating func observe(clean: Bool, uptime: Double, quietSeconds: Double) -> Bool {
        guard clean, uptime.isFinite, lastUptime.map({ uptime >= $0 }) ?? true else {
            passes = 0; cleanSince = nil; lastUptime = uptime; return false
        }
        lastUptime = uptime
        if cleanSince == nil { cleanSince = uptime }
        passes += 1
        return passes >= 3 && uptime - (cleanSince ?? uptime) >= quietSeconds
    }
}
func nativeQuietSeconds(_ candidates: [String], home: String) -> Double {
    // Native lend has an 18-second lifetime, a bounded in-flight route command,
    // and up to 5 seconds for rollback. Its root FD must settle after the user runner stops.
    (pathEntryExists(nativeRootRunner) || candidates.contains { nativeRuntimeNamespace($0, home: home) }) ? 30 : 0
}
func durableRestoreUnavailable() -> Failure {
    Failure("durable_restore_unavailable: Global canary requires verified durable proxy restoration through the fixed root helper")
}
@discardableResult
func requireDurableProxyRestore(probe: () throws -> DurableProxyProof = { try proxyProof("proxy-capabilities") }) throws -> DurableProxyProof {
    let proof: DurableProxyProof
    do { proof = try probe() } catch { throw durableRestoreUnavailable() }
    guard proof.action == "proxy-capabilities", proof.offClean, proof.blocker == nil, proof.uncertainGenerations == 0 else {
        throw durableRestoreUnavailable()
    }
    return proof
}
let installedWatchdogPath = "/Library/Application Support/BezVPN/runtime/bez-canary-watchdog"

func installedWatchdogDigest() throws -> String {
    for directory in ["/Library", "/Library/Application Support", "/Library/Application Support/BezVPN",
                      "/Library/Application Support/BezVPN/runtime"] {
        let metadata = try fileInfo(directory)
        guard metadata.st_uid == 0, metadata.st_mode & S_IFMT == S_IFDIR, metadata.st_mode & 0o022 == 0
        else { throw Failure("Installed watchdog has an untrusted ancestor") }
    }
    func bytes(_ path: String, mode: mode_t, length: Int) throws -> Data {
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw Failure("Installed watchdog artifact unavailable") }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var metadata = stat()
        guard fstat(fd, &metadata) == 0, metadata.st_uid == 0, metadata.st_gid == 0,
              metadata.st_mode & S_IFMT == S_IFREG, metadata.st_mode & 0o777 == mode,
              metadata.st_nlink == 1, metadata.st_size > 0, metadata.st_size <= off_t(length),
              let data = try file.read(upToCount: length + 1), off_t(data.count) == metadata.st_size
        else { throw Failure("Installed watchdog artifact identity is untrusted") }
        return data
    }
    let marker = try bytes(installedWatchdogPath + ".sha256", mode: 0o644, length: 65)
    let actual = digest(try bytes(installedWatchdogPath, mode: 0o755, length: 8 * 1024 * 1024))
    guard marker.count == 65, let expected = String(data: marker.dropLast(), encoding: .utf8),
          marker.last == 10, actual == expected
    else { throw Failure("Installed watchdog differs from package receipt") }
    return actual
}
func arm(_ directory: URL, ttl: Double, maximum: Double, candidates: [String], clearStop: Bool, setupCandidate: String? = nil,
         proxyProbe: () throws -> DurableProxyProof = { try proxyProof("proxy-capabilities") }) throws -> Object {
    guard userID >= 500, (5...180).contains(ttl), maximum >= ttl, maximum <= 3600, !candidates.isEmpty else { throw Failure("Invalid canary lease parameters") }
    // Global is enrolled only after the installed fixed root component proves a clean, durable restore path.
    let recovery = try requireDurableProxyRestore(probe: proxyProbe)
    let recoveryObservedAt = Clock.now.epoch
    try privateDirectory(directory, create: true)
    var output: Object = try withControlLock {
        guard !fm.fileExists(atPath: directory.appendingPathComponent("state.json").path),
              !fm.fileExists(atPath: guardPlist.path) else { throw Failure("Disarm the previous watchdog before arming another lease") }
        guard serviceAbsent(execute("/bin/launchctl", ["print", domain + "/" + guardLabel])) else { throw Failure("An existing watchdog service is still loaded") }
        if pathEntryExists(stopURL.path) {
            let note = clearStop ? "Arming cannot clear STOP; " : ""
            throw Failure(note + "manual stop is latched; recover the exact owning lease first")
        }
        guard loadedRootJobs().isEmpty, !rootArtifacts.contains(where: pathEntryExists) else {
            throw Failure("Canary enrollment requires root DNS/VPN off and no pending native recovery artifacts")
        }
        try requireHelper()
        for path in candidates {
            guard path.hasPrefix("/"), URL(fileURLWithPath: path).resolvingSymlinksInPath().path == path else { throw Failure("Candidate must be an exact regular-file path") }
            try protectedFile(path)
        }
        let ownedLabels = userLabels.filter { userJobOwned($0, candidates: candidates) }
        guard userJobOwnershipErrors(candidates, ownedLabels: ownedLabels).isEmpty else {
            throw Failure("Cannot enroll while a fixed client job has unverified ownership")
        }
        let marker = appRoot.appendingPathComponent("proxy-state")
        if let bytes = try? Data(contentsOf: marker), !bytes.isEmpty,
           String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) != "# bez-proxy-managed-v3" {
            throw Failure("Legacy global proxy ownership must be migrated before this canary")
        }
        if fm.fileExists(atPath: appRoot.appendingPathComponent("ports").path) { try writeData(Data(contentsOf: appRoot.appendingPathComponent("ports")), directory.appendingPathComponent("ports-before")) }
        let snapshot = try networkSnapshot()
        try writeData(PropertyListSerialization.data(fromPropertyList: snapshot, format: .binary, options: 0), directory.appendingPathComponent("network-before.plist"))
        let proxies = try savedProxyRecords(appRoot.appendingPathComponent("service-proxies.plist"))
        try writeData(PropertyListSerialization.data(fromPropertyList: proxies, format: .binary, options: 0), directory.appendingPathComponent("proxy-before.plist"))
        let update = appRoot.appendingPathComponent("auto-update")
        if fm.fileExists(atPath: update.path) { try writeData(Data(contentsOf: update), directory.appendingPathComponent("auto-update-before")) }
        let disabled = execute("/bin/launchctl", ["print-disabled", domain])
        guard disabled.code == 0 else { throw Failure("Could not snapshot launchd enable state") }
        guard userLabels.allSatisfy({ disabledLabelState(disabled, $0) != nil }) else { throw Failure("Could not parse launchd enable state") }
        let previouslyDisabled = userLabels.filter { disabledLabelState(disabled, $0) == true }
        var baseline: Object = ["previouslyDisabled": previouslyDisabled, "proxyControl": recovery.summary,
                              "proxyControlObservedAt": recoveryObservedAt]
        if let setupCandidate {
            guard candidates.contains(setupCandidate) else { throw Failure("Guarded setup candidate must be an exact lease candidate") }
            baseline["setupCandidatePath"] = setupCandidate
            baseline["setupCandidateSHA256"] = digest(try setupEnrollmentBytes(URL(fileURLWithPath: setupCandidate), max: 16 * 1024 * 1024))
        }
        let binary = directory.appendingPathComponent("watchdog")
        let invokedURL = URL(fileURLWithPath: CommandLine.arguments[0])
        let original = invokedURL.resolvingSymlinksInPath()
        var packagedDigest: String?
        if original.path == installedWatchdogPath {
            guard CommandLine.arguments[0] == installedWatchdogPath, invokedURL.path == installedWatchdogPath
            else { throw Failure("Installed watchdog must be invoked by its canonical package path") }
            packagedDigest = try installedWatchdogDigest()
        } else {
            try protectedFile(original.path, executable: true)
        }
        try fm.copyItem(at: original, to: binary); try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: binary.path)
        if let packagedDigest = packagedDigest {
            guard try installedWatchdogDigest() == packagedDigest,
                  digest(try setupEnrollmentBytes(binary, max: 8 * 1024 * 1024, privateRequired: true)) == packagedDigest
            else { throw Failure("Installed watchdog changed while enrolling lease") }
            baseline["packagedWatchdogSHA256"] = packagedDigest
        }
        try writeObject(baseline, directory.appendingPathComponent("baseline.json"))
        let now = Clock.now
        var lease = Lease(leaseId: UUID().uuidString, uid: userID, ttl: ttl, createdEpoch: now.epoch, createdUptime: now.uptime,
                          deadlineEpoch: now.epoch + ttl, deadlineUptime: now.uptime + ttl,
                          absoluteDeadlineEpoch: now.epoch + maximum, absoluteDeadlineUptime: now.uptime + maximum,
                          lastEpoch: now.epoch, candidates: candidates)
        lease.durableProxyRequired = true
        lease.packagedWatchdogSHA256 = packagedDigest
        let enrollmentInventory = processInventory(lease)
        guard enrollmentInventory.errors.isEmpty else { throw Failure("Process inventory is not complete") }
        guard enrollmentInventory.processes.allSatisfy({ !$0.kind.hasPrefix("native-vpn") }) else { throw Failure("Canary enrollment requires native VPN off") }
        let key = Data((UUID().uuidString + UUID().uuidString).utf8)
        lease.tokenDigest = digest(key)
        try writeData(JSONEncoder().encode(lease), directory.appendingPathComponent("enrollment.json"))
        try save(lease, directory)
        try writeData(key, directory.appendingPathComponent("lease.key"))
        let plist: Object = ["Label": guardLabel, "ProgramArguments": [binary.path, "watch", "--dir", directory.path],
                             "RunAtLoad": true, "KeepAlive": ["SuccessfulExit": false], "ThrottleInterval": 2,
                             "ProcessType": "Background", "StandardOutPath": directory.appendingPathComponent("watchdog.log").path,
                             "StandardErrorPath": directory.appendingPathComponent("watchdog.log").path]
        try fm.createDirectory(at: guardPlist.deletingLastPathComponent(), withIntermediateDirectories: true)
        try writeData(PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0), guardPlist)
        _ = execute("/bin/launchctl", ["enable", domain + "/" + guardLabel])
        let launched = execute("/bin/launchctl", ["bootstrap", domain, guardPlist.path])
        if launched.code != 0 {
            var failed = lease; failed.phase = "arm-failed"; try save(failed, directory)
            try? fm.removeItem(at: guardPlist)
            throw Failure("Watchdog did not start; client unchanged")
        }
        return ["tokenFile": directory.appendingPathComponent("lease.key").path, "plistPath": guardPlist.path, "watchdogBinary": binary.path]
    }
    let deadline = ProcessInfo.processInfo.systemUptime + 3
    while ProcessInfo.processInfo.systemUptime < deadline {
        let current = try status(directory)
        if current["watchdogAlive"] as? Bool == true {
            guard !pathEntryExists(stopURL.path) else {
                throw Failure("STOP appeared during enrollment; client remains stopped")
            }
            output.merge(try status(directory), uniquingKeysWith: { _, next in next })
            return output
        }
        Thread.sleep(forTimeInterval: 0.05)
    }
    try withControlLock { var failed = try state(directory); failed.phase = "arm-failed"; try save(failed, directory) }
    _ = execute("/bin/launchctl", ["bootout", domain + "/" + guardLabel])
    try? fm.removeItem(at: guardPlist)
    throw Failure("Watchdog startup was not verified; client unchanged")
}
// No packaged default installs this root-owned per-lease lab request or
// grants its sudo commands. The root witness is the only activation authority.
let guardedLabResolverRequest = "/Library/Application Support/BezVPN/native-watchdog-lab-resolver-request"
let guardedLabResolverBinary = "/Library/Application Support/BezVPN/runtime/bez-smart-dns-go"
let guardedLabResolverConfig = "/Library/Application Support/BezVPN/native-watchdog-lab-resolver.json"

func guardedLabResolverRequested(_ lease: Lease) -> Bool {
    guard let metadata = try? fileInfo(guardedLabResolverRequest), metadata.st_uid == 0,
          metadata.st_mode & S_IFMT == S_IFREG, metadata.st_mode & 0o777 == 0o644,
          metadata.st_nlink == 1, metadata.st_size > 0, metadata.st_size <= 128,
          let data = try? Data(contentsOf: URL(fileURLWithPath: guardedLabResolverRequest)) else { return false }
    return data == Data("bez.native-watchdog-lab-resolver-request.v1\n\(lease.uid)\n\(lease.leaseId)\n".utf8)
}

final class GuardedLabResolver {
    private let child: Process
    private let bindingSHA: String
    private let admission: Object
    private var applyRequested = false
    private var complete = false

    static func start(_ lease: Lease, _ directory: URL) throws -> GuardedLabResolver? {
        guard guardedLabResolverRequested(lease), !pathEntryExists(stopURL.path),
              remaining(lease, Clock.now) >= 12 else { return nil }
        let setup = directory.appendingPathComponent("setup-binding.json")
        guard pathEntryExists(setup.path) else { return nil }
        let setupBytes = try setupEnrollmentBytes(setup, max: 65536, privateRequired: true)
        guard let setupProof = try JSONSerialization.jsonObject(with: setupBytes) as? Object,
              setupProof["leaseId"] as? String == lease.leaseId,
              setupProof["networkWitnessRequested"] as? Bool == true
        else { throw Failure("No exact guarded lab setup binding") }
        let bindingPA = digest(setupBytes)
        let result = try fixedNetworkWitness("native-watchdog-resolver-admission", bindingSHA: bindingPA, timeout: 7)
        guard inventoryOutputValid(result), let bytes = result.output.data(using: .utf8),
              let receipt = try JSONSerialization.jsonObject(with: bytes) as? Object,
              receipt["schema"] as? String == "bez.native-watchdog-lab-resolver-admission.v1",
              receipt["ownerUid"] as? UInt32 == lease.uid, receipt["port"] as? Int == 28153,
              exactBoolean(receipt["labExecutionPermitted"]) == true,
              exactBoolean(receipt["activationPermitted"]) == false,
              let binarySHA = receipt["resolverSha256"] as? String,
              let configSHA = receipt["configSha256"] as? String else {
            throw Failure("No root-verified isolated resolver admission")
        }
        try protectedFile(guardedLabResolverBinary, owner: 0, executable: true)
        try protectedFile(guardedLabResolverConfig, owner: 0)
        let binary = try fileInfo(guardedLabResolverBinary), config = try fileInfo(guardedLabResolverConfig)
        guard binary.st_size > 0, binary.st_size <= 64 * 1024 * 1024, binary.st_nlink == 1,
              config.st_size > 0, config.st_size <= 4096, config.st_nlink == 1,
              digest(try Data(contentsOf: URL(fileURLWithPath: guardedLabResolverBinary))) == binarySHA,
              digest(try Data(contentsOf: URL(fileURLWithPath: guardedLabResolverConfig))) == configSHA,
              !pathEntryExists(stopURL.path) else { throw Failure("Guarded resolver artifacts changed") }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: guardedLabResolverBinary)
        process.environment = ["SMART_DNS_CONFIG":guardedLabResolverConfig,
            "SMARTDNS_STATE_DIR":directory.appendingPathComponent("guarded-resolver-state").path,
            "SMARTDNS_CACHE_FILE":directory.appendingPathComponent("guarded-resolver-cache").path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        return GuardedLabResolver(process, binding: bindingPA, admission: receipt)
    }

    private init(_ process: Process, binding: String, admission: Object) {
        child = process
        bindingSHA = binding
        self.admission = admission
    }

    func applyOnce() throws {
        guard !applyRequested, child.isRunning, !pathEntryExists(stopURL.path) else { return }
        let deadline = ProcessInfo.processInfo.systemUptime + 3
        while ProcessInfo.processInfo.systemUptime < deadline, child.isRunning, !pathEntryExists(stopURL.path) {
            let probe = execute("/usr/bin/dig", ["@127.0.0.1", "-p", "28153", "+short", "+time=1",
                "+tries=1", "bez-smart-dns.invalid", "A"], timeout: 1.5)
            if inventoryOutputValid(probe), probe.output == "127.0.0.1\n" {
                applyRequested = true // a timeout does not prove that root did not write
                let result = try fixedNetworkWitness("native-watchdog-resolver-apply", bindingSHA: bindingSHA, timeout: 12)
                guard inventoryOutputValid(result) else { throw Failure("Scoped root DNS apply not verified") }
                return
            }
        }
        throw Failure("Owned lab resolver readiness unavailable")
    }

    func restoreAndStop() throws {
        if complete { return }
        if applyRequested {
            let undone = try fixedNetworkWitness("native-watchdog-resolver-undo", bindingSHA: bindingSHA, timeout: 12)
            guard inventoryOutputValid(undone) else { throw Failure("Scoped root DNS undo not verified") }
            let proof = try fixedNetworkWitness("native-watchdog-resolver-undo-receipt", bindingSHA: bindingSHA, timeout: 9)
            guard inventoryOutputValid(proof), let bytes = proof.output.data(using: .utf8),
                  let receipt = try JSONSerialization.jsonObject(with: bytes) as? Object,
                  receipt["schema"] as? String == "bez.native-watchdog-lab-resolver-undo.v1",
                  exactBoolean(receipt["restored"]) == true,
                  exactBoolean(receipt["activationPermitted"]) == false,
                  (["generation","dnsPreimageSha256","resolverSha256","configSha256"].allSatisfy {
                      receipt[$0] as? String == admission[$0] as? String && receipt[$0] != nil
                  }),
                  receipt["ownerUid"] as? UInt32 == admission["ownerUid"] as? UInt32
            else { throw Failure("Exact guarded resolver undo receipt was not proven") }
        }
        // Only this original live handle can be stopped; no PID is read from disk.
        if child.isRunning { child.terminate() }
        let deadline = ProcessInfo.processInfo.systemUptime + 2
        while child.isRunning && ProcessInfo.processInfo.systemUptime < deadline { Thread.sleep(forTimeInterval: 0.02) }
        guard !child.isRunning else { throw Failure("Owned resolver did not exit after scoped undo") }
        complete = true
    }
}

func watch(_ directory: URL) throws {
    let descriptor = open(directory.appendingPathComponent("watch.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
    guard descriptor >= 0 else { throw Failure("Cannot create watchdog singleton lock") }
    defer { close(descriptor) }
    guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else { return }
    // Enrollment is written once before launchd. A restart cannot renew its budget.
    var lease = try enrollment(directory)
    if let digestFromArm = lease.packagedWatchdogSHA256 {
        let baselineURL = directory.appendingPathComponent("baseline.json")
        let baselineBytes = try setupEnrollmentBytes(baselineURL, max: 65536, privateRequired: true)
        let fixed = directory.appendingPathComponent("watchdog")
        guard let baseline = try JSONSerialization.jsonObject(with: baselineBytes) as? Object,
              baseline["packagedWatchdogSHA256"] as? String == digestFromArm,
              CommandLine.arguments[0] == fixed.path,
              try installedWatchdogDigest() == digestFromArm,
              digest(try setupEnrollmentBytes(fixed, max: 8 * 1024 * 1024, privateRequired: true)) == digestFromArm
        else { throw Failure("Packaged watchdog lease executable identity changed") }
    }
    var stability = OffStability(), settled = false
    var guardedResolver: GuardedLabResolver? = nil
    var guardedLabAttempted = false
    let quietSeconds = nativeQuietSeconds(lease.candidates, home: userHome.path)
    var allDisabled = Set(((try? object(directory.appendingPathComponent("receipt.json")))?["stoppedLabels"] as? [String]) ?? [])
    while true {
        do {
            lease = try withControlLock {
                var value = try state(directory)
                if ["disarmed", "recovered", "arm-failed"].contains(value.phase) { return value }
                let now = Clock.now
                value.watchdogPID = getpid()
                if value.phase != "armed" || remaining(value, now) <= 0 {
                    value.phase = "expired"; value.expiredAt = value.expiredAt ?? now.epoch
                    value.expiredAtUptime = value.expiredAtUptime ?? now.uptime
                    try setStop(value, directory)
                }
                value.lastEpoch = now.epoch
                try save(value, directory)
                return value
            }
        } catch {
            // Corrupt/missing mutable state must trigger cleanup, not a crash loop.
            lease = invalidLeaseFallback(lease, Clock.now)
            try? setStop(lease, directory)
            try? withControlLock { try save(lease, directory) }
        }
        if ["disarmed", "recovered", "arm-failed"].contains(lease.phase) { return }
        if lease.phase == "expired" {
            var waitTime = 1.0
            try withControlLock {
                // Recovery/disarm and expired cleanup share the same lock.
                lease = try state(directory)
                guard lease.phase == "expired" else { return }
                if guardedResolver == nil && guardedLabResolverRequested(lease) &&
                    pathEntryExists("/Library/Application Support/BezVPN/native-watchdog-lab-resolver-owner") {
                    try cleanupProgress(lease, directory, phase: "scoped-resolver-owner-lost",
                                        errors: ["Original guarded resolver handle no longer available"], stoppedLabels: [])
                    return
                }
                do { try guardedResolver?.restoreAndStop() }
                catch {
                    try cleanupProgress(lease, directory, phase: "scoped-resolver-undo",
                                        errors: ["Owned resolver retained: scoped DNS undo not verified"], stoppedLabels: [])
                    return
                }
                var receipt: Object
                if stability.passes > 0 {
                    let observed = readOnlyOffState(lease, directory)
                    receipt = (try? object(directory.appendingPathComponent("receipt.json"))) ?? [:]
                    receipt.merge(observed, uniquingKeysWith: { _, next in next })
                    if observed["safeOff"] as? Bool != true {
                        _ = stability.observe(clean: false, uptime: Clock.now.uptime, quietSeconds: quietSeconds)
                        settled = false
                        receipt = offPass(lease, directory)
                    }
                } else { receipt = offPass(lease, directory) }
                allDisabled.formUnion(receipt["stoppedLabels"] as? [String] ?? [])
                receipt["stoppedLabels"] = allDisabled.sorted()
                if let reason = lease.stopReason { receipt["stopReason"] = reason }
                let uptime = Clock.now.uptime
                settled = stability.observe(clean: receipt["safeOff"] as? Bool == true, uptime: uptime, quietSeconds: quietSeconds)
                receipt["stablePasses"] = stability.passes
                receipt["requiredQuietSeconds"] = quietSeconds
                receipt["quietSeconds"] = stability.cleanSince.map { max(0, uptime - $0) } ?? 0
                receipt["safeOff"] = settled
                if settled, receipt["setupFileReplay"] == nil {
                    do { receipt["setupFileReplay"] = try expiredSetupFileReplay(lease, directory) }
                    catch { receipt["setupFileReplay"] = ["status":"file-replay-not-verified"] }
                }
                do { try writeObject(receipt, directory.appendingPathComponent("receipt.json")) }
                catch { stability = OffStability(); settled = false }
                if settled { waitTime = 3 }
            }
            Thread.sleep(forTimeInterval: waitTime)
        } else {
            if !guardedLabAttempted && guardedLabResolverRequested(lease) {
                do {
                    guardedResolver = try GuardedLabResolver.start(lease, directory)
                    if let resolver = guardedResolver {
                        guardedLabAttempted = true
                        try resolver.applyOnce()
                    }
                } catch {
                    guardedLabAttempted = true
                    // No retry or restart. The exact live child, if created, is
                    // kept until expiry can independently prove scoped undo.
                }
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
    }
}
func recover(_ directory: URL, token: String?, acknowledge: Bool) throws -> Object {
    guard acknowledge else { throw Failure("Local recovery requires --ack-manual; it never reconnects Bez") }
    try authenticate(directory, token)
    return try withControlLock {
        var lease = try state(directory)
        let receipt = try object(directory.appendingPathComponent("receipt.json"))
        let finalProcesses = processInventory(lease)
        let finalListeners = listenerInventory(lease, directory, finalProcesses)
        guard finalProcesses.errors.isEmpty, finalProcesses.processes.isEmpty, finalListeners.0.isEmpty, finalListeners.1.isEmpty else {
            throw Failure("Current process/listener off state is not verified")
        }
        guard lease.phase == "expired" || lease.phase == "disarmed", receipt["safeOff"] as? Bool == true,
              processInventory(lease).errors.isEmpty, ownedProcesses(lease).isEmpty, loadedRootJobs().isEmpty, remainingOwnedProxy(directory) == 0,
              matchingStopOwner(lease, directory, try object(stopURL)) else { throw Failure("Safe off and a matching stop latch are required") }
        guard readOnlyOffState(lease, directory)["safeOff"] as? Bool == true else { throw Failure("Fresh complete off readback is required") }
        try requireProxyQuiescenceForExit(lease)
        let previous = (try object(directory.appendingPathComponent("baseline.json")))["previouslyDisabled"] as? [String] ?? []
        let disabled = receipt["stoppedLabels"] as? [String] ?? []
        for label in disabled where !previous.contains(label) && userJobOwned(label, candidates: lease.candidates) {
            guard execute("/bin/launchctl", ["enable", domain + "/" + label]).code == 0 else { throw Failure("Could not restore launchd enable state") }
        }
        let update = appRoot.appendingPathComponent("auto-update")
        if (try? Data(contentsOf: update)) == Data("enabled=0\n".utf8) {
            let before = directory.appendingPathComponent("auto-update-before")
            if fm.fileExists(atPath: before.path) { try writeData(Data(contentsOf: before), update) }
            else { try? fm.removeItem(at: update) }
        }
        try protectedFile(stopURL.path)
        guard matchingStopOwner(lease, directory, try object(stopURL)) else {
            throw Failure("STOP ownership changed during manual recovery")
        }
        try fm.removeItem(at: stopURL)
        lease.phase = "recovered"; try save(lease, directory)
        return ["schema": lease.schema, "leaseId": lease.leaseId, "phase": "recovered", "safeOff": true, "manualStop": false, "reconnected": false]
    }
}
func emit(_ value: Object) throws { print(String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)) }
func main() throws {
    _ = umask(0o077)
    let arguments = Array(CommandLine.arguments.dropFirst())
    guard let command = arguments.first else { throw Failure("arm|heartbeat|status|expire|disarm|recover|watch required") }
    func option(_ name: String) -> String? { guard let index = arguments.firstIndex(of: name), arguments.count > index + 1 else { return nil }; return arguments[index + 1] }
    guard let path = option("--dir"), path.hasPrefix("/") else { throw Failure("--dir requires an absolute private canary directory") }
    let directory = URL(fileURLWithPath: path).standardizedFileURL
    if command == "arm" {
        var candidates: [String] = []
        for index in arguments.indices where arguments[index] == "--candidate" && index + 1 < arguments.count { candidates.append(arguments[index + 1]) }
        try emit(arm(directory, ttl: Double(option("--ttl") ?? "90") ?? 0, maximum: Double(option("--max-seconds") ?? "900") ?? 0,
                     candidates: candidates, clearStop: arguments.contains("--clear-stop"), setupCandidate: option("--setup-candidate"))); return
    }
    try privateDirectory(directory)
    switch command {
    case "network-check": try emit(networkWorker(directory, restore: false, dnsOwned: arguments.contains("--dns-owned")))
    case "network-restore": try emit(networkWorker(directory, restore: true, dnsOwned: arguments.contains("--dns-owned")))
    case "bind-setup": print(try bindSetup(directory, token: option("--token-file"), nonce: option("--nonce"),
                                            preimageSHA: option("--preimage-sha"), candidatePath: option("--candidate"),
                                            networkWitness: option("--network-witness") == "1"))
    case "watch": try watch(directory)
    case "status": try emit(status(directory))
    case "heartbeat":
        try authenticate(directory, option("--token-file"))
        // An expired caller need not wait behind a bounded cleanup pass.
        guard !pathEntryExists(stopURL.path), remaining(try state(directory), Clock.now) > 0 else { throw Failure("Lease is expired or stopped") }
        try withControlLock {
            guard !pathEntryExists(stopURL.path) else { throw Failure("Manual stop is latched") }
            try save(renewed(state(directory), Clock.now), directory)
        }
        try emit(status(directory))
    case "expire":
        try authenticate(directory, option("--token-file"))
        try withControlLock {
            var lease = try state(directory)
            guard lease.phase == "armed" else { throw Failure("Lease is not armed") }
            lease.deadlineEpoch = 0; lease.deadlineUptime = 0; lease.forced = true
            lease.phase = "expired"; lease.expiredAt = Clock.now.epoch
            try setStop(lease, directory); try save(lease, directory)
        }
        try emit(status(directory))
    case "disarm":
        try authenticate(directory, option("--token-file"))
        try withControlLock {
            var lease = try state(directory)
            let finalProcesses = processInventory(lease)
            let finalListeners = listenerInventory(lease, directory, finalProcesses)
            guard finalProcesses.errors.isEmpty, finalProcesses.processes.isEmpty, finalListeners.0.isEmpty, finalListeners.1.isEmpty else {
                throw Failure("Current process/listener off state is not verified")
            }
            guard lease.phase == "expired" || lease.phase == "recovered",
                  try object(directory.appendingPathComponent("receipt.json"))["safeOff"] as? Bool == true,
                  processInventory(lease).errors.isEmpty, ownedProcesses(lease).isEmpty, loadedRootJobs().isEmpty, !rootArtifacts.contains(where: pathEntryExists), remainingOwnedProxy(directory) == 0 else { throw Failure("Disarm requires verified safe off") }
            if lease.phase == "expired" && readOnlyOffState(lease, directory)["safeOff"] as? Bool != true { throw Failure("Fresh complete off readback is required") }
            try requireProxyQuiescenceForExit(lease)
            guard let data = try? Data(contentsOf: guardPlist),
                  let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? Object,
                  plist["Label"] as? String == guardLabel,
                  plist["ProgramArguments"] as? [String] == [directory.appendingPathComponent("watchdog").path, "watch", "--dir", directory.path] else {
                throw Failure("The installed watchdog belongs to another lease")
            }
            _ = execute("/bin/launchctl", ["bootout", domain + "/" + guardLabel])
            guard serviceAbsent(execute("/bin/launchctl", ["print", domain + "/" + guardLabel])) else { throw Failure("Watchdog unload was not verified") }
            try fm.removeItem(at: guardPlist)
            lease.phase = "disarmed"; try save(lease, directory)
        }
        try emit(status(directory))
    case "recover": try emit(recover(directory, token: option("--token-file"), acknowledge: arguments.contains("--ack-manual")))
    default: throw Failure("Unknown watchdog command")
    }
}

#if BEZ_CANARY_FIXTURES
func openFixtureDescriptors(_ limit: Int) -> Int {
    (0..<limit).reduce(0) { count, descriptor in
        count + (fcntl(Int32(descriptor), F_GETFD) >= 0 ? 1 : 0)
    }
}
func descriptorLifetimeFixture(_ kind: String) throws -> Object {
    guard ["success", "spawn-error", "timeout"].contains(kind) else { throw Failure("Unknown FD fixture mode") }
    // Initialize Foundation's child bookkeeping before lowering this private
    // fixture process's limit. No launchd/client process inherits the limit.
    for _ in 0..<2 {
        let warm = execute("/usr/bin/printf", ["fd-lifetime-output"], timeout: 1)
        guard warm.code == 0 && warm.output == "fd-lifetime-output" else { throw Failure("FD fixture warmup failed") }
    }
    var saved = rlimit()
    guard getrlimit(Int32(RLIMIT_NOFILE), &saved) == 0 else { throw Failure("FD fixture getrlimit failed") }
    var restricted = saved
    restricted.rlim_cur = min(saved.rlim_cur, rlim_t(64))
    guard restricted.rlim_cur >= 32 && setrlimit(Int32(RLIMIT_NOFILE), &restricted) == 0 else {
        throw Failure("FD fixture could not set its private soft limit")
    }
    defer { _ = setrlimit(Int32(RLIMIT_NOFILE), &saved) }
    let baseline = openFixtureDescriptors(Int(restricted.rlim_cur)), iterations = 64
    let missing = "/private/bez-canary-missing-" + UUID().uuidString
    for index in 0..<iterations {
        let result: CommandResult
        switch kind {
        case "success":
            result = execute("/usr/bin/printf", ["fd-lifetime-output"], timeout: 1)
            guard result.code == 0 && result.output == "fd-lifetime-output" && !result.processAlive && !result.timedOut else {
                throw Failure("FD lifetime regression [success]: output lost at iteration " + String(index))
            }
        case "spawn-error":
            result = execute(missing, [], timeout: 1)
            guard result.code == 127 && !result.output.isEmpty && !result.processAlive && !result.timedOut else {
                throw Failure("FD lifetime regression [spawn-error]: wrong result at iteration " + String(index))
            }
        default:
            result = execute("/bin/sleep", ["1"], timeout: 0.02)
            guard result.code == 124 && result.timedOut && !result.processAlive && result.processID > 0 &&
                  kill(result.processID, 0) != 0 && errno == ESRCH else {
                throw Failure("FD lifetime regression [timeout]: child did not stop at iteration " + String(index))
            }
        }
        let current = openFixtureDescriptors(Int(restricted.rlim_cur))
        guard current <= baseline + 2 else {
            throw Failure("FD lifetime regression [" + kind + "]: descriptors " + String(baseline) + " -> " + String(current) + " at iteration " + String(index))
        }
    }
    let final = openFixtureDescriptors(Int(restricted.rlim_cur))
    var observed = rlimit()
    guard getrlimit(Int32(RLIMIT_NOFILE), &observed) == 0 && observed.rlim_cur == restricted.rlim_cur else {
        throw Failure("FD fixture soft limit changed unexpectedly")
    }
    guard final == baseline else { throw Failure("FD lifetime regression [" + kind + "]: final descriptor count grew") }
    return ["ok": true, "mode": kind, "iterations": iterations, "baselineFDs": baseline,
            "finalFDs": final, "softLimit": Int(restricted.rlim_cur), "networkMutations": 0]
}
func descriptorLifetimeFixtures(_ selfPath: String) throws -> Int {
    for kind in ["success", "spawn-error", "timeout"] {
        let result = execute(selfPath, ["--fixture-fd-lifetime", kind], timeout: 90)
        guard result.code == 0 && !result.timedOut && !result.processAlive,
              let data = result.output.data(using: .utf8),
              let value = try? JSONSerialization.jsonObject(with: data) as? Object,
              value["ok"] as? Bool == true, value["iterations"] as? Int == 64,
              value["baselineFDs"] as? Int == value["finalFDs"] as? Int,
              value["softLimit"] as? Int == 64 else {
            throw Failure("FD lifetime fixture " + kind + " failed: " + String(result.output.prefix(500)))
        }
    }
    return 3
}

func durableProxyFixtures(_ original: Lease, _ directory: URL) throws -> Int {
    var checks = 0
    func check(_ ok: Bool, _ label: String) throws {
        checks += 1
        if !ok { throw Failure("Durable proxy fixture failed: " + label) }
    }
    func rejects(_ body: () throws -> Void) -> Bool {
        do { try body(); return false } catch { return true }
    }
    func result(_ value: Object, code: Int32 = 0, timedOut: Bool = false, truncated: Bool = false) throws -> CommandResult {
        CommandResult(code: code, output: String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self),
                      timedOut: timedOut, truncated: truncated)
    }
    var value: Object = ["schema": "bez.proxy-control.v1", "action": "proxy-capabilities",
                         "requestId": UUID().uuidString, "ok": true, "code": "ok", "stage": "verify",
                         "uid": Int(userID), "generation": 4, "state": "off", "verified": true,
                         "durableRestore": true, "writerStopped": true, "remainingOwnedGroups": 0,
                         "uncertainGenerations": 0, "workerTimeoutSeconds": 8]
    let clean = try decodedProxyProof(result(value), action: "proxy-capabilities")
    do { try requireDurableProxyRestore(probe: { clean }) }
    catch { throw Failure("Regression: verified durable proxy helper could not pass enrollment") }
    try check(clean.available && clean.offClean, "verified clean capability accepted")
    let invalid: [(String, Any)] = [
        ("schema", "foreign.schema"), ("action", "proxy-off"), ("uid", Int(userID) + 1),
        ("uid", true), ("generation", -1), ("generation", true), ("requestId", "not-a-uuid"),
        ("ok", 1), ("ok", false), ("code", "permission_denied"), ("durableRestore", false),
        ("writerStopped", 1), ("remainingOwnedGroups", -1), ("uncertainGenerations", -1),
        ("workerTimeoutSeconds", 9), ("workerTimeoutSeconds", true), ("blocker", NSNull())
    ]
    for (key, bad) in invalid {
        var changed = value; changed[key] = bad
        try check(rejects { _ = try decodedProxyProof(result(changed), action: "proxy-capabilities") }, "reject " + key)
    }
    for command in [try result(value, code: 1), try result(value, timedOut: true), try result(value, truncated: true),
                    CommandResult(code: 0, output: "{\"ok\":true}"),
                    CommandResult(code: 0, output: "{}", processAlive: true)] {
        try check(rejects { _ = try decodedProxyProof(command, action: "proxy-capabilities") }, "failed or incomplete command")
    }
    let enrolled: Object = ["proxyControl": clean.summary, "proxyControlObservedAt": 1000.0]
    let projected = projectedProxyControl([:], baseline: enrolled, now: 1001)
    try check(projected["available"] as? Bool == true && projected["cached"] as? Bool == true &&
              projected["ageSeconds"] as? Double == 1, "fast status exposes timestamped verified capability")
    let failedReadback: Object = ["proxyControl": ["available": false], "observedAt": 1002.0]
    let failedProjection = projectedProxyControl(failedReadback, baseline: enrolled, now: 1003)
    try check(failedProjection["available"] as? Bool == false &&
              failedProjection["source"] as? String == "cleanup-readback", "new failed readback overrides enrollment")
    let missingProjection = projectedProxyControl([:], baseline: [:], now: 1001)
    try check(missingProjection["available"] as? Bool == false, "missing cache cannot claim recovery capability")
    let future: Object = ["proxyControl": clean.summary, "observedAt": 2000.0]
    try check(projectedProxyControl(future, baseline: enrolled, now: 1001)["available"] as? Bool == false,
              "invalid projection clock cannot claim capability")
    var active = clean; active.state = "active"; active.remainingOwnedGroups = 2
    var blocked = clean; blocked.blocker = "unmanaged_loopback"
    var uncertain = clean; uncertain.uncertainGenerations = 1
    var writer = clean; writer.writerStopped = false
    var unverified = clean; unverified.verified = false
    for proof in [active, blocked, uncertain, writer, unverified] {
        try check(rejects { try requireDurableProxyRestore(probe: { proof }) }, "unclean fresh enrollment")
    }
    var required = original; required.durableProxyRequired = true
    // A foreign loopback proxy blocks a new Global lease, but is not an owned-off failure.
    var blockedWire = value
    blockedWire["blocker"] = "unmanaged_loopback"
    let blockedCapability = try decodedProxyProof(result(blockedWire), action: "proxy-capabilities")
    guard blockedCapability.offClean && !blockedCapability.available else {
        throw Failure("Regression: foreign proxy blocker prevented verified owned-off proof")
    }
    try check(rejects { try requireDurableProxyRestore(probe: { blockedCapability }) }, "foreign blocker rejects fresh arm")
    let foreignReadback = try observedProxyControl(required, installed: true, probe: { blockedCapability })
    try check(foreignReadback?.offClean == true, "foreign proxy preserves valid owned-off readback")
    blockedWire["action"] = "proxy-off"
    let blockedOff = try decodedProxyProof(result(blockedWire), action: "proxy-off")
    let foreignStop = try performProxyOff(required: true, installed: true, fence: {}, command: { blockedOff })
    try check(foreignStop["verified"] as? Bool == true && foreignStop["remainingOwnedGroups"] as? Int == 0,
              "foreign proxy does not prevent verified root off")
    try requireProxyQuiescenceForExit(required, installed: true, probe: { blockedCapability })
    try check(true, "settled owned-off permits manual exit while foreign proxy remains")
    var blockedUncertain = blockedCapability; blockedUncertain.uncertainGenerations = 1
    try check(rejects {
        try requireProxyQuiescenceForExit(required, installed: true, probe: { blockedUncertain })
    }, "foreign proxy cannot bypass late-writer uncertainty")
    try save(required, directory)
    try check((try? state(directory)) == nil, "mutable lease cannot add or remove the recovery requirement")
    try save(original, directory)
    var probes = 0
    let legacy = try observedProxyControl(original, installed: false, probe: { probes += 1; return clean })
    try check(legacy == nil && probes == 0, "old no-component lease stays read-only")
    try check(rejects {
        _ = try observedProxyControl(required, installed: false, probe: { throw Failure("missing component") })
    }, "required component cannot disappear")
    try check(rejects {
        _ = try observedProxyControl(original, installed: true, probe: { throw Failure("unsafe component") })
    }, "unsafe installed component cannot use legacy fallback")
    let drift = try observedProxyControl(required, installed: true, probe: { active })
    try check(drift?.offClean == false && drift?.remainingOwnedGroups == 2, "root journal checked independently of user snapshot")

    var off = clean; off.action = "proxy-off"
    var calls = 0
    let legacyOff = try performProxyOff(required: false, installed: false, fence: { throw Failure("must not fence no-op") },
                                       command: { calls += 1; return off })
    try check(legacyOff["requested"] as? Bool == false && calls == 0, "old absent helper never called")
    try check(rejects {
        _ = try performProxyOff(required: true, installed: true, fence: { throw Failure("wrong stop latch") },
                               command: { calls += 1; return off })
    } && calls == 0, "expired lease fence precedes root off")
    let stopped = try performProxyOff(required: true, installed: true, fence: {},
                                      command: { calls += 1; return off })
    try check(stopped["requested"] as? Bool == true && calls == 1, "fixed off accepted after fence")
    var dishonest = off; dishonest.remainingOwnedGroups = 1
    try check(rejects {
        _ = try performProxyOff(required: true, installed: true, fence: {}, command: { dishonest })
    }, "owned groups cannot be reported off")
    try check(rejects {
        _ = try performProxyOff(required: true, installed: true, fence: {}, command: { clean })
    }, "capability reply cannot substitute for off")
    try check(rejects {
        try requireProxyQuiescenceForExit(required, installed: true, probe: { uncertain })
    }, "uncertainty keeps watchdog alive")
    try check(uncertain.offClean, "uncertainty may be monitored while current state is off")
    try check(rejects {
        try requireProxyQuiescenceForExit(required, installed: true, probe: { active })
    }, "fresh readback catches late root drift")
    try requireProxyQuiescenceForExit(required, installed: true, probe: { clean })
    try check(true, "verified settled off permits manual exit")
    var pacApplied: Object = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 28109,
                              "ProxyAutoConfigEnable": 0, "ProxyAutoConfigURLString": "https://before.invalid/pac"]
    let pacBefore: Object = ["HTTPEnable": 0, "ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "https://before.invalid/pac"]
    let pacRecord = ["original": pacBefore, "applied": pacApplied]
    pacApplied["ProxyAutoConfigURLString"] = "https://changed.invalid/pac"
    let externalStopDirectory = fm.temporaryDirectory.appendingPathComponent("bez-stop-fixture-" + UUID().uuidString)
    try fm.createDirectory(at: externalStopDirectory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: externalStopDirectory) }
    let externalStop = externalStopDirectory.appendingPathComponent("STOP.json")
    let explicit = Data("explicit-stop\n".utf8)
    try writeData(explicit, externalStop)
    try publishStopIfAbsent(["leaseId": "canary"], externalStop)
    let preservedStop = try Data(contentsOf: externalStop)
    try check(preservedStop == explicit, "watchdog replaced explicit STOP contents")
    try fm.removeItem(at: externalStop)
    try fm.createSymbolicLink(atPath: externalStop.path, withDestinationPath: externalStop.path + ".missing")
    try publishStopIfAbsent(["leaseId": "canary"], externalStop)
    let externalInfo = try fileInfo(externalStop.path)
    try check(externalInfo.st_mode & S_IFMT == S_IFLNK, "watchdog replaced a dangling STOP")
    try fm.removeItem(at: externalStop)
    try publishStopIfAbsent(["leaseId": "canary"], externalStop)
    try publishStopIfAbsent(["leaseId": "foreign"], externalStop)
    let publishedStop = try object(externalStop)
    try check(publishedStop["leaseId"] as? String == "canary", "first watchdog STOP did not remain authoritative")

    let (preserved, restored, _) = restoredProxy(pacApplied, [pacRecord])
    try check(restored == 1 && preserved["ProxyAutoConfigEnable"] as? Int == 0 &&
              preserved["ProxyAutoConfigURLString"] as? String == "https://changed.invalid/pac", "PAC URL belongs to the full CAS group")
    value["action"] = "proxy-off"
    let parsedOff = try decodedProxyProof(result(value), action: "proxy-off")
    try check(parsedOff.offClean && parsedOff.action == "proxy-off", "fixed off wire reply accepted")
    return checks
}


func nativeRuntimeFixtures(_ directory: URL) throws -> Int {
    let hash = String(repeating: "a", count: 64)
    let fixtureFields = ["bez.setup.preimage.v1", String(userID), hash, "1", "0", "0", "0", "0", "0", "0",
                         "absent", "", "absent", "", "/fixture/bez"]
    let encoded = fixtureFields.flatMap { Array($0.utf8) + [UInt8(0)] }
    guard try setupPreimageCandidate(Data(encoded), uid: userID) == hash,
          (try? setupPreimageCandidate(Data(encoded.dropLast()), uid: userID)) == nil,
          (try? setupPreimageCandidate(Data(encoded), uid: userID &+ 1)) == nil else {
        throw Failure("guarded setup preimage decoder accepted inconsistent evidence")
    }

    var checks = 0
    func check(_ condition: Bool, _ message: String) throws {
        checks += 1
        if !condition { throw Failure("Native runtime regression: " + message) }
    }
    let home = directory.appendingPathComponent("native-home")
    let release = home.appendingPathComponent(".local/lib/bez-rust/releases/fixture-macos-arm64")
    try fm.createDirectory(at: release, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    let candidate = release.appendingPathComponent("bez")
    let selfPath = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath()
    try fm.copyItem(at: selfPath, to: candidate)
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: candidate.path)
    let tray = release.appendingPathComponent("bez-tray"), runner = release.appendingPathComponent("bez-native-xray")
    for path in [tray, runner] { try writeData(Data("fixture-native-executable\n".utf8), path, mode: 0o700) }
    let candidates = [candidate.path], app = home.path + "/Library/Application Support/BezVPN"
    func kind(_ executable: String, _ arguments: [String], uid: UInt32 = userID) -> String? {
        ownedKind(executable: executable, args: [executable] + arguments, uid: uid, candidates: candidates, home: home.path)
    }
    try check(kind(candidate.path, ["serve", "--port", "28110"]) == "candidate", "enrolled direct Rust CLI is not recognized")
    try check(kind(candidate.path, ["serve"], uid: userID + 1) == nil, "foreign UID accepted")
    try check(kind(tray.path, []) == "tray", "enrolled release tray sibling missing")
    try check(kind(runner.path, ["run", app + "/bin/xray", app + "/config.json"]) == "native-vpn", "enrolled native runner missing")
    try check(kind(runner.path, ["run", "/foreign/xray", app + "/config.json"]) == nil, "foreign engine accepted")
    let current = home.appendingPathComponent(".local/lib/bez-rust/current")
    try fm.createSymbolicLink(atPath: current.path, withDestinationPath: release.path)
    let publicCLI = home.appendingPathComponent(".local/bin/bez")
    try fm.createDirectory(at: publicCLI.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try fm.createSymbolicLink(atPath: publicCLI.path, withDestinationPath: current.appendingPathComponent("bez").path)
    try check(kind(current.appendingPathComponent("bez").path, ["serve"]) == "candidate", "stable current CLI alias missing")
    try check(kind(publicCLI.path, ["serve"]) == "candidate", "public CLI alias missing")
    try check(kind(current.appendingPathComponent("bez-tray").path, []) == "tray", "stable tray alias missing")
    let foreign = home.appendingPathComponent(".local/lib/bez-rust/releases/foreign-macos-arm64")
    try fm.createDirectory(at: foreign, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    try writeData(Data("foreign\n".utf8), foreign.appendingPathComponent("bez"), mode: 0o700)
    try check(kind(foreign.appendingPathComponent("bez").path, ["serve"]) == nil, "unenrolled release accepted")
    try check(nativeRuntimeNamespace(foreign.appendingPathComponent("bez").path, home: home.path), "unknown native release must block complete inventory")
    try check(kind("/bin/echo", [candidate.path]) == nil, "candidate substring in foreign argv accepted")
    try check(kind(home.path + "/foreign/bez-tray", []) == nil, "foreign basename accepted")
    let alias = home.appendingPathComponent("unregistered-alias")
    try fm.createSymbolicLink(atPath: alias.path, withDestinationPath: candidate.path)
    try check(kind(alias.path, ["serve"]) == nil, "arbitrary symlink accepted")
    try fm.removeItem(at: current)
    try fm.createSymbolicLink(atPath: current.path, withDestinationPath: foreign.path)
    try check(kind(publicCLI.path, ["serve"]) == nil, "repointed current alias accepted")
    try check(kind(candidate.path, ["serve"]) == "candidate", "enrolled running release lost after alias drift")
    try fm.removeItem(at: current)
    try fm.createSymbolicLink(atPath: current.path, withDestinationPath: release.path)
    try fm.setAttributes([.posixPermissions: 0o777], ofItemAtPath: tray.path)
    try check(kind(tray.path, []) == nil, "writable native sibling accepted")
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: tray.path)
    try fm.setAttributes([.posixPermissions: 0o777], ofItemAtPath: release.path)
    try check(kind(candidate.path, ["serve"]) == nil, "writable release ancestor accepted")
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: release.path)
    let hardlink = home.appendingPathComponent("extra-hardlink")
    try fm.linkItem(at: candidate, to: hardlink)
    try check(kind(candidate.path, ["serve"]) == nil, "extra native executable hard link accepted")
    try fm.removeItem(at: hardlink)

    let rootArguments = [nativeRootRunner, "run", app + "/bin/xray", app + "/config.json"]
    let trustedRoot: (String, UInt32, String) -> Bool = { $0 == nativeRootRunner && $1 == 0 && $2 == home.path }
    try check(ownedKind(executable: nativeRootRunner, args: rootArguments, uid: userID, candidates: candidates, home: home.path, rootTrust: trustedRoot) == "native-vpn", "trusted root runner invoked as user missing")
    try check(ownedKind(executable: nativeRootRunner, args: rootArguments, uid: userID, candidates: candidates, home: home.path, rootTrust: { _, _, _ in false }) == nil, "untrusted root runner accepted")
    try check(ownedKind(executable: nativeRootRunner, args: rootArguments + ["extra"], uid: userID, candidates: candidates, home: home.path, rootTrust: trustedRoot) == nil, "extra root runner arguments accepted")
    try check(ownedKind(executable: nativeRootRunner, args: rootArguments, uid: userID + 1, candidates: candidates, home: home.path, rootTrust: trustedRoot) == nil, "foreign root runner UID accepted")
    let xray = app + "/bin/xray", prepared = app + "/.native-rust-12345.json"
    try check(kind(xray, ["run", "-config", app + "/config.json"]) == "xray", "direct Go engine missing")
    try check(kind(xray, ["run", "-config", prepared]) == "native-vpn-engine", "owned native Go child missing")
    for path in ["/foreign/.native-rust-12345.json", app + "/.native-rust-other.json", app + "/.native-rust-0.json",
                 app + "/.native-rust-../config.json", app + "/.native-rust-12345.json/extra", app + "/.native-rust-١.json"] {
        try check(kind(xray, ["run", "-config", path]) == nil, "foreign prepared config accepted")
    }
    try check(kind(xray, ["run", "-config", prepared, "extra"]) == nil, "extra Go arguments accepted")
    try check(kind("/foreign/bin/xray", ["run", "-config", prepared]) == nil, "foreign Go executable accepted")

    func job(_ label: String, _ args: [String]) -> Bool {
        userJobArgumentsOwned(label, args, candidates: candidates, home: home.path, rootTrust: trustedRoot)
    }
    let web = [current.appendingPathComponent("bez").path, "serve", "--port", "28110"]
    try check(job("com.bezrabotnyi.bez-web", web), "native web job missing")
    try check(job("com.bezrabotnyi.bez-web", [candidate.path, "serve"]), "default native web job missing")
    try check(job("com.bezrabotnyi.bez-tray", [current.appendingPathComponent("bez-tray").path]), "native tray job missing")
    try check(job("com.bezrabotnyi.bez-auto-update", [publicCLI.path, "auto-update", "run"]), "native updater job missing")
    try check(job("com.bezrabotnyi.bez", rootArguments), "root runner launchd job missing")
    try check(job("com.bezrabotnyi.bez", [runner.path] + Array(rootArguments.dropFirst())), "release runner launchd job missing")
    try check(job("com.bezrabotnyi.bez", [xray, "run", "-config", app + "/config.json"]), "direct Go job missing")
    try check(!job("foreign-label", web), "foreign label accepted")
    try check(!job("com.bezrabotnyi.bez-tray", web), "web executable accepted as tray job")
    try check(!job("com.bezrabotnyi.bez-web", [candidate.path, "setup"]), "mutating CLI accepted as web job")
    try check(!job("com.bezrabotnyi.bez-auto-update", [candidate.path, "auto-update", "now"]), "wrong updater job arguments accepted")
    try check(!job("com.bezrabotnyi.bez-web", [candidate.path, "serve", "--port", "0"]), "invalid web port accepted")
    let loaded = CommandResult(code: 0, output: "program = " + web[0] + "\narguments = {\n" + web.joined(separator: "\n") + "\n}\n")
    try check(loadedJobMatches(loaded, arguments: web), "exact native launchd arguments not recognized")
    var bad = loaded; bad.truncated = true
    try check(!loadedJobMatches(bad, arguments: web), "truncated launchd identity accepted")
    bad = loaded; bad.output = bad.output.replacingOccurrences(of: "program = " + web[0], with: "program = /foreign/bez")
    try check(!loadedJobMatches(bad, arguments: web), "foreign loaded program accepted")
    bad = loaded; bad.output += "arguments = {\n" + web.joined(separator: "\n") + "\n}\n"
    try check(!loadedJobMatches(bad, arguments: web), "duplicate loaded arguments accepted")
    bad = loaded; bad.output = bad.output.replacingOccurrences(of: "\n28110\n", with: "\n9999\n")
    try check(!loadedJobMatches(bad, arguments: web), "loaded argument drift accepted")
    try check(!serviceAbsent(CommandResult(code: 1, output: "Could not find service", timedOut: true)), "timed-out absence accepted")

    for path in rootArtifacts {
        let requests = rootCleanupRequests([], exists: { $0 == path })
        try check(rootArtifacts.contains(where: { $0 == path }) && (requests.dns || requests.vpn), "journal-only root activity skipped")
        if vpnArtifacts.contains(path) { try check(requests.vpn, "fallback pending-only cleanup skipped") }
        else { try check(requests.dns, "DNS/hosts pending-only cleanup skipped") }
    }
    for path in ["smart-dns.lock", "smart-dns-cache.db", "smart-dns-health.json", "smart-dns-last-error",
                 "native-xray.lock", "native-fallback-last-error", "native-fallback-check.json", "tun-template.json"] {
        let requests = rootCleanupRequests([], exists: { $0 == "/Library/Application Support/BezVPN/" + path })
        try check(!requests.dns && !requests.vpn, "permanent policy/history treated as activity")
    }
    try check(rootCleanupRequests(["com.bezrabotnyi.bez-vpn (status unknown)"], exists: { _ in false }).vpn, "unknown root job state skipped")
    var actions: [String] = [], budgets: [Double] = [], progress: [String] = []
    var simulatedNow = 500.0
    let cleanup = rootOffCommands(dns: true, vpn: true, progress: { progress.append($0) }, run: { action, budget in
        actions.append(action); budgets.append(budget)
        simulatedNow += budget + rootCleanupTerminationReserve
        return action == "dns-off" ? CommandResult(code: 124, output: "", timedOut: true) : CommandResult(code: 0, output: "")
    }, now: { simulatedNow })
    try check(actions == ["dns-off", "vpn-off"] && cleanup.dns.timedOut && cleanup.vpn.code == 0, "DNS timeout prevented independent VPN cleanup")
    try check(budgets == [41, 17] && simulatedNow == 560, "root rollback exceeded shared command budget")
    try check(progress == ["dns-off", "vpn-off"], "independent cleanup progress missing")
    var invalidClock = [500.0, 499.0]
    let refused = rootOffCommands(dns: true, vpn: false, progress: { _ in }, run: { _, _ in
        fatalError("invalid cleanup clock activated a command")
    }, now: { invalidClock.removeFirst() })
    try check(refused.dns.timedOut && refused.vpn.code == 0, "backwards monotonic cleanup clock was not refused")
    var stability = OffStability()
    for uptime in [100.0, 101, 129.99] { try check(!stability.observe(clean: true, uptime: uptime, quietSeconds: 30), "native quiescence accepted too early") }
    try check(stability.observe(clean: true, uptime: 130, quietSeconds: 30), "continuous native quiescence not accepted")
    try check(!stability.observe(clean: false, uptime: 131, quietSeconds: 30), "late activity did not reset quiescence")
    for uptime in [132.0, 133] { try check(!stability.observe(clean: true, uptime: uptime, quietSeconds: 30), "reset quiet window accepted too early") }
    try check(stability.observe(clean: true, uptime: 162, quietSeconds: 30), "repeated complete quiet window not accepted")
    try check(!stability.observe(clean: true, uptime: 150, quietSeconds: 30), "monotonic clock rollback accepted")
    var restarted = OffStability()
    try check(!restarted.observe(clean: true, uptime: 200, quietSeconds: 30), "watchdog restart inherited stale safe-off")
    var legacy = OffStability()
    try check(!legacy.observe(clean: true, uptime: 1, quietSeconds: 0) && !legacy.observe(clean: true, uptime: 2, quietSeconds: 0) &&
              legacy.observe(clean: true, uptime: 3, quietSeconds: 0), "three clean passes are not preserved")
    try check(nativeQuietSeconds(candidates, home: home.path) == 30, "installed native lease lacks broker quiescence")

    // KERN_PROCARGS2 must recognize a real native worker. Stop only this fixture child.
    let child = Process(); child.executableURL = candidate; child.arguments = ["--fixture-worker", "hang"]
    child.standardInput = FileHandle.nullDevice; child.standardOutput = FileHandle.nullDevice; child.standardError = FileHandle.nullDevice
    try child.run()
    defer { if child.isRunning { _ = kill(child.processIdentifier, SIGKILL) }; child.waitUntilExit() }
    let deadline = ProcessInfo.processInfo.systemUptime + 2
    var identity: (String, [String])?
    while ProcessInfo.processInfo.systemUptime < deadline {
        if let value = processArguments(child.processIdentifier), value.0 == candidate.path { identity = value; break }
        Thread.sleep(forTimeInterval: 0.01)
    }
    guard let identity = identity else { throw Failure("Native fixture child arguments could not be inspected") }
    try check(ownedKind(executable: identity.0, args: identity.1, uid: userID, candidates: candidates, home: home.path) == "candidate",
              "real native worker was not recognized")
    let rechecked = processArguments(child.processIdentifier)
    try check(rechecked?.0 == identity.0 && rechecked?.1 == identity.1, "fixture child identity changed before termination")
    _ = kill(child.processIdentifier, SIGKILL); child.waitUntilExit()
    try check(!child.isRunning, "isolated native fixture child did not stop")
    return checks
}

func selfTest() throws {
    let original = Lease(leaseId: "fixture", uid: userID, ttl: 90, createdEpoch: 1000, createdUptime: 500,
                         deadlineEpoch: 1090, deadlineUptime: 590, absoluteDeadlineEpoch: 1900, absoluteDeadlineUptime: 1400,
                         lastEpoch: 1000, candidates: ["/private/candidate"])
    assert(!inventoryOutputValid(CommandResult(code: 0, output: "", truncated: true)))
    assert(!inventoryOutputValid(CommandResult(code: 1, output: "")))
    // Captured macOS 26.7.3 map, foreign names sanitized; invalid UTF-8 bytes preserved.
    let capturedMap = String(decoding: Data(base64Encoded: "CglkaXNhYmxlZCBzZXJ2aWNlcyA9IHsKICAgICJmb3JlaWduLTEiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTIiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTMiID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi00IiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tNSIgPT4gZGlzYWJsZWQKICAgICJmb3JlaWduLTYiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTciID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi04IiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tOSIgPT4gZGlzYWJsZWQKICAgICJmb3JlaWduLTEwIiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tMTEiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTEyIiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tMTP/IiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tMTQiID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi0xNSIgPT4gZGlzYWJsZWQKICAgICJmb3JlaWduLTE2IiA9PiBlbmFibGVkCiAgICAiZm9yZWlnbi0xNyIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tMTgiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTE5IiA9PiBlbmFibGVkCiAgICAiZm9yZWlnbi0yMCIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tMjEiID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi0yMiIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tMjMiID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi0yNCIgPT4gZGlzYWJsZWQKICAgICJmb3JlaWduLTI1IiA9PiBlbmFibGVkCiAgICAiZm9yZWlnbi0yNiIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tMjciID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTI4IiA9PiBlbmFibGVkCgkJImNvbS5iZXpyYWJvdG55aS5iZXotd2ViIiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tMjkiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTMwIiA9PiBlbmFibGVkCiAgICAiZm9yZWlnbi0zMSIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tMzIiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTMzIiA9PiBlbmFibGVkCiAgICAiZm9yZWlnbi0zNP8iID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTM1IiA9PiBlbmFibGVkCiAgICAiZm9yZWlnbi0zNiIgPT4gZGlzYWJsZWQKICAgICJmb3JlaWduLTM3IiA9PiBlbmFibGVkCiAgICAiZm9yZWlnbi0zOCIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tMzkiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTQwIiA9PiBkaXNhYmxlZAoJCSJjb20uYmV6cmFib3RueWkuYmV6LWNhbmFyeS13YXRjaGRvZyIgPT4gZW5hYmxlZAoJCSJjb20uYmV6cmFib3RueWkuYmV6IiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tNDEiID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi00MiIgPT4gZGlzYWJsZWQKCQkiY29tLmJlenJhYm90bnlpLmJlei10cmF5IiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tNDMiID0+IGRpc2FibGVkCgkJIiIgPT4gZGlzYWJsZWQKICAgICJmb3JlaWduLTQ1IiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tNDYiID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi00N/8iID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi00OCIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tNDkiID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTUwIiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tNTEiID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi01MiIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tNTMiID0+IGRpc2FibGVkCiAgICAiZm9yZWlnbi01NCIgPT4gZGlzYWJsZWQKICAgICJmb3JlaWduLTU1IiA9PiBlbmFibGVkCiAgICAiZm9yZWlnbi01NiIgPT4gZW5hYmxlZAogICAgImZvcmVpZ24tNTciID0+IGVuYWJsZWQKICAgICJmb3JlaWduLTU4IiA9PiBkaXNhYmxlZAogICAgImZvcmVpZ24tNTkiID0+IGRpc2FibGVkCgl9Cg==")!, as: UTF8.self)
    let captured = CommandResult(code: 0, output: capturedMap)
    let capturedOwned = ["com.bezrabotnyi.bez", "com.bezrabotnyi.bez-web", "com.bezrabotnyi.bez-tray"]
    guard disabledLabelsVerified(captured, capturedOwned) else { throw Failure("Regression: foreign label bytes hid known disabled Bez labels") }
    assert(disabledLabelState(captured, guardLabel) == false)
    assert(disabledLabelState(captured, "com.bezrabotnyi.bez-auto-update") == false)
    assert(!disabledLabelsVerified(CommandResult(code: 0, output: capturedMap, truncated: true), capturedOwned))
    let badOwned = capturedMap.replacingOccurrences(of: "\"com.bezrabotnyi.bez\" => disabled", with: "\"com.bezrabotnyi.bez\" => unknown")
    assert(!disabledLabelsVerified(CommandResult(code: 0, output: badOwned), capturedOwned))
    let duplicateOwned = capturedMap.replacingOccurrences(of: "\"com.bezrabotnyi.bez\" => disabled", with: "\"com.bezrabotnyi.bez\" => disabled\n \"com.bezrabotnyi.bez\" => disabled")
    assert(!disabledLabelsVerified(CommandResult(code: 0, output: duplicateOwned), capturedOwned))
    var collidedForeign = Data("disabled services = {\n \"foreign".utf8)
    collidedForeign.append(0xff); collidedForeign.append(contentsOf: Data("\" => disabled\n \"foreign".utf8))
    collidedForeign.append(0xfe); collidedForeign.append(contentsOf: Data("\" => enabled\n \"com.bezrabotnyi.bez\" => disabled\n}".utf8))
    assert(disabledLabelsVerified(CommandResult(code: 0, output: String(decoding: collidedForeign, as: UTF8.self)), ["com.bezrabotnyi.bez"]))
    let malformedForeign = "disabled services = {\n \"foreign\" => unknown\n \"com.bezrabotnyi.bez\" => disabled\n}"
    assert(!disabledLabelsVerified(CommandResult(code: 0, output: malformedForeign), ["com.bezrabotnyi.bez"]))
    let disabledText = "disabled services = {\n \"com.bezrabotnyi.bez\" => true\n}"
    assert(disabledLabelsVerified(CommandResult(code: 0, output: disabledText), ["com.bezrabotnyi.bez"]))
    assert(!disabledLabelsVerified(CommandResult(code: 0, output: ""), ["com.bezrabotnyi.bez"]))
    assert(!disabledLabelsVerified(CommandResult(code: 1, output: disabledText), ["com.bezrabotnyi.bez"]))
    assert(!disabledLabelsVerified(CommandResult(code: 0, output: disabledText, truncated: true), ["com.bezrabotnyi.bez"]))
    assert(remaining(original, Clock(epoch: 1091, uptime: 591)) == 0)
    assert((try? renewed(original, Clock(epoch: 1091, uptime: 591))) == nil)
    var late = original
    for step in stride(from: 30.0, through: 870.0, by: 30) { late = try renewed(late, Clock(epoch: 1000 + step, uptime: 500 + step)) }
    assert(late.deadlineEpoch == 1900 && late.absoluteDeadlineEpoch == 1900)
    assert(remaining(late, Clock(epoch: 1901, uptime: 1401)) == 0)
    assert(remaining(original, Clock(epoch: 998, uptime: 498)) == 0)
    assert(ownedKind(executable: "/bin/bash", args: ["/bin/bash", "/private/candidate", "setup"], uid: userID, candidates: original.candidates, home: "/fixture") == "candidate")
    assert(ownedKind(executable: "/bin/bash", args: ["/bin/bash", "/private/foreign", "/private/candidate-not"], uid: userID, candidates: original.candidates, home: "/fixture") == nil)
    assert(ownedKind(executable: "/bin/bash", args: ["/bin/bash", "/private/candidate"], uid: userID + 1, candidates: original.candidates, home: "/fixture") == nil)
    let before: Object = ["HTTPEnable": 0, "ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "https://foreign.invalid/pac"]
    let applied: Object = ["HTTPEnable": 1, "HTTPProxy": "127.0.0.1", "HTTPPort": 28109, "ProxyAutoConfigEnable": 0]
    var current = applied; current["ProxyAutoConfigURLString"] = "https://changed.invalid/pac"; current["ProxyAutoConfigEnable"] = 1
    let (restored, count, _) = restoredProxy(current, [["original": before, "applied": applied]])
    assert(restored["HTTPEnable"] as? Int == 0 && count == 1)
    assert(restored["ProxyAutoConfigEnable"] as? Int == 1 && restored["ProxyAutoConfigURLString"] as? String == "https://changed.invalid/pac")
    var foreign = applied; foreign["HTTPProxy"] = "192.0.2.10"
    assert((restoredProxy(foreign, [["original": before, "applied": applied]]).0)["HTTPProxy"] as? String == "192.0.2.10")

    // Corrupt/missing mutable state must recover the old enrollment as expired.
    let directory = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent().appendingPathComponent("fixture-" + UUID().uuidString)
    try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: directory) }
    let nativeCases = try nativeRuntimeFixtures(directory)
    let dangling = directory.appendingPathComponent("dangling-stop")
    try fm.createSymbolicLink(atPath: dangling.path, withDestinationPath: directory.appendingPathComponent("absent").path)
    assert(pathEntryExists(dangling.path) && !fm.fileExists(atPath: dangling.path))
    try writeData(JSONEncoder().encode(original), directory.appendingPathComponent("enrollment.json"))
    try writeData(Data("socks=39108\nhttp=39109\n".utf8), directory.appendingPathComponent("ports-before"))
    assert(knownPorts(directory).contains(39108) && knownPorts(directory).contains(39109))
    if let (path, args) = processArguments(getpid()) {
        assert(path == URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path)
        assert(args.contains("--self-test"))
    } else { throw Failure("Could not inspect native fixture process") }

    try writeData(Data("{bad-json".utf8), directory.appendingPathComponent("state.json"))
    assert((try? state(directory)) == nil)
    let panic = invalidLeaseFallback(try enrollment(directory), Clock(epoch: 1100, uptime: 600))
    assert(panic.phase == "expired" && panic.stopReason == "lease-state-invalid")
    assert(panic.absoluteDeadlineEpoch == original.absoluteDeadlineEpoch && panic.candidates == original.candidates)
    try fm.removeItem(at: directory.appendingPathComponent("state.json"))
    assert((try? state(directory)) == nil)
    var changed = original; changed.absoluteDeadlineEpoch += 900
    try save(changed, directory)
    assert((try? state(directory)) == nil)
    assert(ownedKind(executable: "/bin/bash", args: ["/bin/bash", "/private/foreign", "/private/candidate"], uid: userID, candidates: original.candidates, home: "/fixture") == nil)

    let nativeDisabled = CommandResult(code: 0, output: "disabled services = {\n \"com.bezrabotnyi.bez\" => disabled\n \"com.bezrabotnyi.bez-web\" => enabled\n}\n")
    assert(disabledLabelsVerified(nativeDisabled, ["com.bezrabotnyi.bez"]))
    assert(disabledLabelState(nativeDisabled, "com.bezrabotnyi.bez-web") == false)
    assert(disabledLabelState(nativeDisabled, "com.bezrabotnyi.bez-tray") == false)
    assert(!disabledLabelsVerified(nativeDisabled, ["com.bezrabotnyi.bez-tray"]))
    for bad in ["disabled services = {\n \"com.bezrabotnyi.bez\" => unknown\n}",
                "disabled services = {\n \"com.bezrabotnyi.bez\" => disabled\n",
                "disabled services = {\n \"com.bezrabotnyi.bez\" => true\n \"com.bezrabotnyi.bez\" => false\n}"] {
        assert(disabledLabelState(CommandResult(code: 0, output: bad), "com.bezrabotnyi.bez") == nil)
    }
    let collision = CommandResult(code: 0, output: "disabled services = {\n \"com.bezrabotnyi.bez-other\" => disabled\n}")
    assert(!disabledLabelsVerified(collision, ["com.bezrabotnyi.bez"]))
    assert(disabledLabelState(CommandResult(code: 0, output: nativeDisabled.output, truncated: true), "com.bezrabotnyi.bez") == nil)

    let inputs = NetworkInputs(baseline: [:], live: ["service": ["original": before, "applied": applied]], before: [:])
    var writeCalls = 0
    let noop = try restoreIfNeeded(inputs, dnsOwned: false, read: { ["service": ["proxy": before]] }) { _ in
        writeCalls += 1; throw Failure("No-op must not authorize or lock network preferences")
    }
    assert(noop["writeSkipped"] as? Bool == true && writeCalls == 0)
    var foreignNetwork = before
    foreignNetwork["HTTPEnable"] = 1; foreignNetwork["HTTPProxy"] = "192.0.2.10"; foreignNetwork["HTTPPort"] = 28109
    let foreignOnly = try restoreIfNeeded(inputs, dnsOwned: false, read: { ["service": ["proxy": foreignNetwork]] }) { _ in
        writeCalls += 1; throw Failure("Foreign network settings must not be written")
    }
    assert(foreignOnly["writeSkipped"] as? Bool == true)
    let pending = networkPlan(["service": ["proxy": applied]], inputs, dnsOwned: false)
    assert(pending.changes > 0)
    var failedRestore = false
    do {
        _ = try restoreIfNeeded(inputs, dnsOwned: false, read: { ["service": ["proxy": applied]] }) { _ in
            throw Failure("fixture write denied")
        }
    } catch { failedRestore = true }
    assert(failedRestore)
    // A different owner can change settings between the initial read and lock acquisition.
    let afterRace = networkPlan(["service": ["proxy": foreignNetwork]], inputs, dnsOwned: false)
    assert(afterRace.changes == 0 && afterRace.proxies.isEmpty)

    var expired = original; expired.phase = "expired"
    let latch: Object = ["schema": "bez.canary.stop.v1", "leaseId": expired.leaseId, "directory": directory.path]
    assert(matchingStop(expired, directory, latch))
    assert(!matchingStop(original, directory, latch))
    assert(!matchingStop(expired, directory, ["schema": "bez.canary.stop.v1", "leaseId": "different", "directory": directory.path]))

    let blockedEnrollment = directory.appendingPathComponent("must-not-enroll")
    var enrollmentBlocked = false
    do { _ = try arm(blockedEnrollment, ttl: 90, maximum: 900, candidates: ["/private/candidate"], clearStop: false,
                     proxyProbe: { throw Failure("fixture component unavailable") }) }
    catch { enrollmentBlocked = error.localizedDescription.contains("durable proxy restoration") }
    assert(enrollmentBlocked && !fm.fileExists(atPath: blockedEnrollment.path))

    let selfPath = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
    let started = ProcessInfo.processInfo.systemUptime
    let hung = execute(selfPath, ["--fixture-worker", "hang"], timeout: 0.4)
    assert(hung.code == 124 && hung.timedOut && ProcessInfo.processInfo.systemUptime - started < 2)
    assert(hung.output.contains("fixture-ready"))
    assert(decodedNetworkWorker(hung, operation: "network-restore").error != nil)
    let noisy = execute(selfPath, ["--fixture-worker", "flood"], timeout: 0.4, maximumOutput: 1024)
    assert(noisy.code == 124 && noisy.timedOut && noisy.truncated)
    let unavailable = CommandResult(code: 1, output: "bez canary: durable_restore_unavailable")
    assert(decodedNetworkWorker(unavailable, operation: "network-restore").error?.contains("durable_restore_unavailable") == true)
    let dishonest = CommandResult(code: 124, output: "{\"ok\":true,\"restored\":0}", timedOut: true)
    assert(decodedNetworkWorker(dishonest, operation: "network-restore").value == nil)
    try cleanupProgress(expired, directory, phase: "network-restore", errors: [], stoppedLabels: ["com.bezrabotnyi.bez"])
    let progress = try object(directory.appendingPathComponent("receipt.json"))
    assert(progress["safeOff"] as? Bool == false && progress["cleanupPhase"] as? String == "network-restore")
    try cleanupProgress(expired, directory, phase: "dns-off", errors: ["network-restore timed out"], stoppedLabels: [])
    let continued = try object(directory.appendingPathComponent("receipt.json"))
    assert(continued["cleanupPhase"] as? String == "dns-off" && continued["safeOff"] as? Bool == false)
    assert(continued["stoppedLabels"] as? [String] == ["com.bezrabotnyi.bez"])
    assert(!hung.processAlive && hung.processID > 0 && kill(hung.processID, 0) != 0 && errno == ESRCH)
    assert(!noisy.processAlive && noisy.processID > 0 && kill(noisy.processID, 0) != 0 && errno == ESRCH)
    let fdLifetimeCases = try descriptorLifetimeFixtures(selfPath)
    let durableCases = try durableProxyFixtures(original, directory)
    assert((try? decodedProxyProof(hung, action: "proxy-off")) == nil)
    assert((try? decodedProxyProof(noisy, action: "proxy-capabilities")) == nil)
    try emit(["ok": true, "legacyCases": 25, "boundedCleanupCases": 11, "foreignLabelCases": 4, "durableProxyCases": durableCases, "nativeRuntimeCases": nativeCases, "networkMutations": 0,
              "fixtureChildStops": 67, "nativeFixtureChildStops": 1, "fdLifetimeCases": fdLifetimeCases, "fdLifetimeIterations": 192, "clientProcessStops": 0])

}
if CommandLine.arguments.dropFirst().first == "--fixture-fd-lifetime" {
    do {
        let kind = CommandLine.arguments.count == 3 ? CommandLine.arguments[2] : "invalid"
        try emit(descriptorLifetimeFixture(kind))
    } catch { fputs(error.localizedDescription + "\n", stderr); exit(1) }
    exit(0)
}
if CommandLine.arguments.dropFirst().first == "--fixture-worker" {
    _ = signal(SIGTERM, SIG_IGN)
    let bytes = Array("fixture-ready\n".utf8)
    _ = bytes.withUnsafeBytes { write(STDOUT_FILENO, $0.baseAddress, $0.count) }
    if CommandLine.arguments.last == "flood" {
        let flood = [UInt8](repeating: 120, count: 4096)
        while true { _ = flood.withUnsafeBytes { write(STDOUT_FILENO, $0.baseAddress, $0.count) } }
    }
    while true { pause() }
}
if CommandLine.arguments.dropFirst().first == "--self-test" {
    do { try selfTest() } catch { fputs(error.localizedDescription + "\n", stderr); exit(1) }
    exit(0)
}
#endif
do { try main() }
catch { fputs("bez canary: " + error.localizedDescription + "\n", stderr); exit(1) }
