/** Fixed package-installed root proxy control. */
export const macosNetworkControlSwift = String.raw`import Foundation
import SystemConfiguration
import Darwin

// Installed by the ordinary macOS package. The fixed helper supplies ownerUID;
// stdin never supplies a user, a path, a command, or a network service name.
typealias Fields = [String: Any]
typealias Table = [String: Fields]
let protocolSchema = "bez.proxy-control.v1"
let journalSchema = "bez.proxy-journal.v1"
let supportPath = "/Library/Application Support/BezVPN"
let componentPath = supportPath + "/bez-network-control"
let workerBudget: Double = 8
let groups = [ ["HTTPEnable", "HTTPProxy", "HTTPPort"],
               ["HTTPSEnable", "HTTPSProxy", "HTTPSPort"],
               ["SOCKSEnable", "SOCKSProxy", "SOCKSPort"],
               ["ProxyAutoConfigEnable", "ProxyAutoConfigURLString"], ["ProxyAutoDiscoveryEnable"] ]
let managedKeys = Set(groups.flatMap { $0 })
var cancellationSignal: Int32 = 0
func installSupervisorSignals() {
    _ = signal(SIGTERM) { value in cancellationSignal = value }
    _ = signal(SIGINT) { value in cancellationSignal = value }
    _ = signal(SIGHUP) { value in cancellationSignal = value }
}

struct Failure: Error {
    let code: String
    let stage: String
    let nativeCode: Int?
    init(_ code: String, _ stage: String, _ nativeCode: Int? = nil) {
        self.code = code; self.stage = stage; self.nativeCode = nativeCode
    }
}
func require(_ condition: @autoclosure () -> Bool, _ code: String, _ stage: String) throws {
    if !condition() { throw Failure(code, stage) }
}
func integer(_ value: Any?) -> Int? {
    guard let value = value as? NSNumber, CFGetTypeID(value) != CFBooleanGetTypeID(),
          value.doubleValue.isFinite, value.doubleValue.rounded() == value.doubleValue,
          value.doubleValue >= Double(Int32.min), value.doubleValue <= Double(Int32.max) else { return nil }
    return value.intValue
}
func slice(_ value: Fields, _ keys: [String]) -> Fields {
    value.filter { keys.contains($0.key) }
}
func equal(_ lhs: Fields, _ rhs: Fields, _ keys: [String]) -> Bool {
    NSDictionary(dictionary: slice(lhs, keys)).isEqual(to: slice(rhs, keys))
}
func assign(_ source: Fields, _ keys: [String], _ target: inout Fields) {
    for key in keys { target[key] = source[key] }
}
func filtered(_ value: Fields) -> Fields {
    var result = value.filter { managedKeys.contains($0.key) }
    for key in managedKeys where key.hasSuffix("Enable") {
        if let number = result[key] as? NSNumber { result[key] = number.intValue }
    }
    return result
}
func entryExists(_ path: String) -> Bool {
    var value = stat()
    if lstat(path, &value) == 0 { return true }
    // A denied/unknown lookup cannot authorize a late activation.
    return errno != ENOENT && errno != ENOTDIR
}
func emit(_ value: Fields) {
    if let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) {
        FileHandle.standardOutput.write(data); FileHandle.standardOutput.write(Data([10]))
    }
}
func progress(_ stage: String) {
#if BEZ_NETWORK_CONTROL_FIXTURES
    if CommandLine.arguments.dropFirst().first == "--self-test" { return }
#endif
    emit(["schema": "bez.proxy-worker.progress.v1", "stage": stage])
}
func scFailure(_ stage: String) -> Failure {
    let native = SCError()
    return Failure(native == kSCStatusAccessError ? "permission_denied" : "system_settings_error", stage, Int(native))
}

struct Request {
    let action: String
    let id: String
    let mode: String?
    let port: Int?
    var json: Fields {
        var value: Fields = ["schema": protocolSchema, "requestId": id]
        if let mode = mode { value["mode"] = mode }
        if let port = port { value["port"] = port }
        return value
    }
    static func decode(_ action: String, _ data: Data) throws -> Request {
        try require(["proxy-capabilities", "proxy-on", "proxy-off"].contains(action), "invalid_request", "request")
        if data.isEmpty && action != "proxy-on" {
            return Request(action: action, id: UUID().uuidString, mode: nil, port: nil)
        }
        guard data.count <= 4096, let object = try? JSONSerialization.jsonObject(with: data) as? Fields,
              object["schema"] as? String == protocolSchema,
              let id = object["requestId"] as? String, UUID(uuidString: id) != nil else {
            throw Failure("invalid_request", "request")
        }
        let allowed = action == "proxy-on" ? Set(["schema", "requestId", "mode", "port"]) : Set(["schema", "requestId"])
        try require(Set(object.keys).isSubset(of: allowed), "invalid_request", "request")
        if action == "proxy-on" {
            guard let mode = object["mode"] as? String, ["http", "socks"].contains(mode),
                  let port = integer(object["port"]), (1024...65535).contains(port) else {
                throw Failure("invalid_request", "request")
            }
            return Request(action: action, id: id, mode: mode, port: port)
        }
        return Request(action: action, id: id, mode: nil, port: nil)
    }
}

func readInput(required: Bool, timeout: Double) throws -> Data {
    let start = ProcessInfo.processInfo.systemUptime
    var data = Data(), buffer = [UInt8](repeating: 0, count: 4097)
    if !required && isatty(STDIN_FILENO) != 0 { return data }
    while ProcessInfo.processInfo.systemUptime - start < timeout {
        var descriptor = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN | POLLHUP), revents: 0)
        let ready = poll(&descriptor, 1, 20)
        if ready < 0 { if errno == EINTR { continue }; throw Failure("invalid_request", "stdin", Int(errno)) }
        if ready == 0 { continue }
        let count = read(STDIN_FILENO, &buffer, buffer.count)
        if count == 0 { return data }
        if count < 0 { if errno == EINTR { continue }; throw Failure("invalid_request", "stdin", Int(errno)) }
        data.append(contentsOf: buffer.prefix(count))
        try require(data.count <= 4096, "invalid_request", "stdin")
    }
    if data.isEmpty && !required { return data }
    throw Failure("invalid_request", "stdin_timeout")
}

struct Context {
    let uid: uid_t
    let root: URL
    let fileOwner: uid_t
    let stopPath: String
    var directory: URL { root.appendingPathComponent(String(uid), isDirectory: true) }
    var journal: URL { directory.appendingPathComponent("journal.plist") }
    init(uid: uid_t, root: URL = URL(fileURLWithPath: supportPath + "/proxy-state"),
         fileOwner: uid_t = 0, fixtureHome: String? = nil) throws {
        try require(uid >= 500 && uid <= uid_t(Int32.max), "invalid_binding", "binding")
        self.uid = uid; self.root = root; self.fileOwner = fileOwner
        let home: String
        if let value = fixtureHome { home = value }
        else {
            guard let entry = getpwuid(uid), let path = entry.pointee.pw_dir else { throw Failure("invalid_binding", "binding") }
            home = String(cString: path)
        }
        try require(home.hasPrefix("/") && home != "/", "invalid_binding", "binding")
        stopPath = home + "/Library/Application Support/BezCanary/STOP.json"
    }
    func veto() -> Bool { entryExists(stopPath) }
    func verifyDirectory(_ path: URL, privateMode: Bool = false) throws {
        var value = stat()
        guard lstat(path.path, &value) == 0 else { throw Failure("component_not_installed", "journal_path", Int(errno)) }
        try require((value.st_mode & S_IFMT) == S_IFDIR && value.st_uid == fileOwner &&
                    value.st_mode & 0o022 == 0 && (!privateMode || value.st_mode & 0o777 == 0o700),
                    "untrusted_journal_path", "journal_path")
    }
    func verify() throws {
        if fileOwner == 0 {
            for path in ["/Library", "/Library/Application Support", supportPath] {
                try verifyDirectory(URL(fileURLWithPath: path))
            }
        }
        try verifyDirectory(root, privateMode: true)
        try verifyDirectory(directory, privateMode: true)
    }
    func checkedFile(_ path: URL, flags: Int32, create: Bool = false) throws -> Int32 {
        let fd = open(path.path, flags | O_NOFOLLOW | (create ? O_CREAT : 0), 0o600)
        guard fd >= 0 else { throw Failure("untrusted_journal_path", "journal_open", Int(errno)) }
        var value = stat()
        if fstat(fd, &value) != 0 || (value.st_mode & S_IFMT) != S_IFREG ||
            value.st_uid != fileOwner || value.st_mode & 0o777 != 0o600 || value.st_nlink != 1 {
            close(fd); throw Failure("untrusted_journal_path", "journal_owner")
        }
        return fd
    }
    func lock() throws -> Int32 {
        try verify()
        let fd = try checkedFile(directory.appendingPathComponent("control.lock"), flags: O_RDWR, create: true)
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else { close(fd); throw Failure("operation_busy", "journal_lock", Int(errno)) }
        return fd
    }
    func load() throws -> Fields {
        try verify()
        var info = stat()
        if lstat(journal.path, &info) != 0 {
            guard errno == ENOENT else { throw Failure("untrusted_journal_path", "journal_read", Int(errno)) }
            return ["schema": journalSchema, "uid": Int(uid), "generation": 0, "state": "off", "records": Table()]
        }
        let fd = try checkedFile(journal, flags: O_RDONLY); defer { close(fd) }
        var data = Data(), buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            let count = read(fd, &buffer, buffer.count)
            if count == 0 { break }
            guard count > 0 else { if errno == EINTR { continue }; throw Failure("journal_io", "journal_read", Int(errno)) }
            data.append(contentsOf: buffer.prefix(count))
            try require(data.count <= 1048576, "invalid_journal", "journal_read")
        }
        guard let object = try? PropertyListSerialization.propertyList(from: data, format: nil) as? Fields else {
            throw Failure("invalid_journal", "journal_decode")
        }
        try validateJournal(object, uid: uid)
        return object
    }
    func save(_ object: Fields) throws {
        try verify(); try validateJournal(object, uid: uid)
        if entryExists(journal.path) { let fd = try checkedFile(journal, flags: O_RDONLY); close(fd) }
        let data = try PropertyListSerialization.data(fromPropertyList: object, format: .binary, options: 0)
        try require(data.count <= 1048576, "invalid_journal", "journal_write")
        let temporary = directory.appendingPathComponent(".journal-" + UUID().uuidString)
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw Failure("journal_io", "journal_write", Int(errno)) }
        defer { close(fd); unlink(temporary.path) }
        var written = 0
        try data.withUnsafeBytes { bytes in
            while written < data.count {
                let count = write(fd, bytes.baseAddress!.advanced(by: written), data.count - written)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw Failure("journal_io", "journal_write", Int(errno)) }
                written += count
            }
        }
        guard fsync(fd) == 0, rename(temporary.path, journal.path) == 0 else { throw Failure("journal_io", "journal_sync", Int(errno)) }
        let parent = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard parent >= 0 else { throw Failure("journal_io", "journal_sync", Int(errno)) }
        defer { close(parent) }
        guard fsync(parent) == 0 else { throw Failure("journal_io", "journal_sync", Int(errno)) }
    }
}

func validateValues(_ value: Fields) throws {
    try require(Set(value.keys).isSubset(of: managedKeys), "invalid_journal", "journal_values")
    for (key, value) in value {
        if key.hasSuffix("Proxy") || key == "ProxyAutoConfigURLString" {
            try require((value as? String).map { $0.utf8.count <= 4096 && !$0.contains("\0") } == true,
                        "invalid_journal", "journal_values")
        } else {
            guard let number = integer(value) else { throw Failure("invalid_journal", "journal_values") }
            try require(key.hasSuffix("Enable") ? (0...1).contains(number) : (0...65535).contains(number),
                        "invalid_journal", "journal_values")
        }
    }
}
func validateTable(_ value: Any?, records: Bool) throws {
    guard let table = value as? Table, table.count <= 128 else { throw Failure("invalid_journal", "journal_table") }
    for (id, row) in table {
        try require(!id.isEmpty && id.utf8.count <= 128 && !id.contains("\0"), "invalid_journal", "journal_service")
        if records {
            guard Set(row.keys) == Set(["original", "applied"]), let original = row["original"] as? Fields,
                  let applied = row["applied"] as? Fields else { throw Failure("invalid_journal", "journal_record") }
            try validateValues(original); try validateValues(applied)
        } else { try validateValues(row) }
    }
}
func validateJournal(_ value: Fields, uid: uid_t) throws {
    let allowed = Set(["schema", "uid", "generation", "state", "mode", "port", "records", "pending", "lastRequestId", "tombstones"])
    try require(Set(value.keys).isSubset(of: allowed) && value["schema"] as? String == journalSchema &&
                integer(value["uid"]) == Int(uid) && (integer(value["generation"]) ?? -1) >= 0 &&
                ["off", "active", "pending"].contains(value["state"] as? String ?? ""), "invalid_journal", "journal_schema")
    if let mode = value["mode"] { try require(["http", "socks"].contains(mode as? String ?? ""), "invalid_journal", "journal_mode") }
    if let port = value["port"] { try require((1024...65535).contains(integer(port) ?? 0), "invalid_journal", "journal_port") }
    try validateTable(value["records"], records: true)
    if let raw = value["tombstones"] {
        guard let tables = raw as? [Table], tables.count <= 16 else { throw Failure("invalid_journal", "journal_tombstones") }
        for table in tables { try validateTable(table, records: true) }
    }
    if let raw = value["pending"] {
        guard let pending = raw as? Fields,
              Set(pending.keys).isSubset(of: Set(["action", "requestId", "before", "after", "proposedRecords", "previousMode", "previousPort"])),
              ["proxy-on", "proxy-off"].contains(pending["action"] as? String ?? ""),
              let id = pending["requestId"] as? String, UUID(uuidString: id) != nil else { throw Failure("invalid_journal", "journal_pending") }
        try validateTable(pending["before"], records: false); try validateTable(pending["after"], records: false)
        try validateTable(pending["proposedRecords"], records: true)
        if let mode = pending["previousMode"] { try require(["http", "socks"].contains(mode as? String ?? ""), "invalid_journal", "journal_pending") }
        if let port = pending["previousPort"] { try require((1024...65535).contains(integer(port) ?? 0), "invalid_journal", "journal_pending") }
    }
}

func desired(_ current: Fields, mode: String, port: Int) -> Fields {
    var next = current
    for kind in ["HTTP", "HTTPS", "SOCKS"] {
        let enabled = mode == "socks" ? kind == "SOCKS" : kind != "SOCKS"
        next[kind + "Enable"] = enabled ? 1 : 0
        if enabled { next[kind + "Proxy"] = "127.0.0.1"; next[kind + "Port"] = port }
    }
    next["ProxyAutoConfigEnable"] = 0; next["ProxyAutoDiscoveryEnable"] = 0
    return next
}
func loopback(_ host: String) -> Bool {
    let value = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "[]."))
    if value == "localhost" { return true }
    var ipv4 = in_addr(), ipv6 = in6_addr()
    if inet_pton(AF_INET, value, &ipv4) == 1 { return withUnsafeBytes(of: ipv4) { $0[0] == 127 } }
    if inet_pton(AF_INET6, value, &ipv6) == 1 {
        return withUnsafeBytes(of: ipv6) { bytes in
            (bytes.prefix(15).allSatisfy { $0 == 0 } && bytes[15] == 1) ||
            (bytes.prefix(10).allSatisfy { $0 == 0 } && bytes[10] == 255 && bytes[11] == 255 && bytes[12] == 127)
        }
    }
    return false
}
func histories(_ journal: Fields) -> [Table] {
    var result: [Table] = []
    if let pending = journal["pending"] as? Fields, let proposed = pending["proposedRecords"] as? Table { result.append(proposed) }
    result.append(journal["records"] as? Table ?? [:])
    result.append(contentsOf: journal["tombstones"] as? [Table] ?? [])
    return result
}
func retainUncertainIntent(_ context: Context, requestId: String) throws {
    var journal = try context.load()
    guard let pending = journal["pending"] as? Fields, pending["requestId"] as? String == requestId,
          pending["action"] as? String == "proxy-on", let proposed = pending["proposedRecords"] as? Table else { return }
    var tombstones = journal["tombstones"] as? [Table] ?? []
    if !tombstones.contains(where: { NSDictionary(dictionary: $0).isEqual(to: proposed) }) {
        try require(tombstones.count < 16, "recovery_journal_full", "retain-uncertain-intent")
        tombstones.append(proposed)
    }
    journal["tombstones"] = tombstones
    try context.save(journal)
}
func ownedGroup(_ current: Fields, service: String, keys: [String], journal: Fields) -> Fields? {
    for table in histories(journal) {
        if let record = table[service], let applied = record["applied"] as? Fields,
           let original = record["original"] as? Fields, equal(current, applied, keys), !equal(original, applied, keys) { return original }
    }
    return nil
}
func remaining(_ snapshot: Table, _ journal: Fields) -> Int {
    var count = 0
    for (service, value) in snapshot {
        let proxy = value["proxy"] as? Fields ?? [:]
        count += groups.filter { ownedGroup(proxy, service: service, keys: $0, journal: journal) != nil }.count
    }
    return count
}
func unmanagedLoopback(_ snapshot: Table, _ journal: Fields) -> Bool {
    for (service, value) in snapshot {
        let proxy = value["proxy"] as? Fields ?? [:]
        for keys in groups.prefix(3) where integer(proxy[keys[0]]) == 1 {
            if loopback(proxy[keys[1]] as? String ?? "") && ownedGroup(proxy, service: service, keys: keys, journal: journal) == nil { return true }
        }
        if integer(proxy["ProxyAutoConfigEnable"]) == 1,
           let url = proxy["ProxyAutoConfigURLString"] as? String,
           let host = URLComponents(string: url)?.host, loopback(host) { return true }
    }
    return false
}

struct Plan {
    var before: Table = [:]
    var after: Table = [:]
    var records: Table = [:]
    var changedGroups: Int {
        after.reduce(0) { count, pair in count + groups.filter { !equal(before[pair.key] ?? [:], pair.value, $0) }.count }
    }
}
func onPlan(_ snapshot: Table, _ journal: Fields, mode: String, port: Int) throws -> Plan {
    try require(journal["pending"] == nil, "rollback_pending", "preflight")
    try require(!unmanagedLoopback(snapshot, journal), "unmanaged_loopback_proxy", "preflight")
    var plan = Plan(records: journal["records"] as? Table ?? [:])
    for (id, row) in snapshot where row["eligible"] as? Bool == true {
        let before = row["proxy"] as? Fields ?? [:], after = desired(before, mode: mode, port: port)
        var original = filtered(before)
        for keys in groups {
            if let baseline = ownedGroup(before, service: id, keys: keys, journal: journal) { assign(baseline, keys, &original) }
        }
        plan.before[id] = filtered(before); plan.after[id] = filtered(after)
        plan.records[id] = ["original": original, "applied": filtered(after)]
    }
    try require(!plan.after.isEmpty, "no_active_network", "preflight")
    return plan
}
func offPlan(_ snapshot: Table, _ journal: Fields) -> Plan {
    var plan = Plan(records: journal["records"] as? Table ?? [:])
    if let latest = histories(journal).first { plan.records.merge(latest) { _, next in next } }
    for (id, row) in snapshot {
        let current = row["proxy"] as? Fields ?? [:]
        var next = current
        for keys in groups {
            if let original = ownedGroup(current, service: id, keys: keys, journal: journal) { assign(original, keys, &next) }
        }
        if !NSDictionary(dictionary: filtered(next)).isEqual(to: filtered(current)) {
            plan.before[id] = filtered(current); plan.after[id] = filtered(next)
        }
    }
    return plan
}
func rollbackPlan(_ snapshot: Table, _ pending: Fields) -> Plan {
    let before = pending["before"] as? Table ?? [:], applied = pending["after"] as? Table ?? [:]
    var plan = Plan()
    for (id, baseline) in before {
        guard let current = snapshot[id]?["proxy"] as? Fields, let own = applied[id] else { continue }
        var next = current
        for keys in groups where equal(current, own, keys) { assign(baseline, keys, &next) }
        plan.before[id] = filtered(current); plan.after[id] = filtered(next)
    }
    return plan
}
func matches(_ snapshot: Table, _ expected: Table) -> Bool {
    expected.allSatisfy { id, value in
        guard let current = snapshot[id]?["proxy"] as? Fields else { return false }
        return groups.allSatisfy { equal(current, value, $0) }
    }
}
func physicalInterfaceType(_ type: String) -> Bool {
    // Layered/virtual interfaces require separate ownership policy. Do not infer
    // that a connected interface, or an arbitrary utun, belongs to this client.
    type == (kSCNetworkInterfaceTypeEthernet as String) || type == (kSCNetworkInterfaceTypeIEEE80211 as String)
}

func snapshot(_ preferences: SCPreferences) throws -> Table {
    guard let all = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService],
          let store = SCDynamicStoreCreate(nil, "Bez durable proxy" as CFString, nil, nil) else { throw scFailure("sc-read") }
    let primary = Set(["IPv4", "IPv6"].compactMap { kind -> String? in
        let row = SCDynamicStoreCopyValue(store, ("State:/Network/Global/" + kind) as CFString) as? Fields
        return row?["PrimaryService"] as? String
    })
    var result: Table = [:]
    for service in all {
        guard let id = SCNetworkServiceGetServiceID(service) as String?,
              let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) else { continue }
        let proxy = SCNetworkProtocolGetConfiguration(proto) as? Fields ?? [:]
        let iface = SCNetworkServiceGetInterface(service)
        let physical = iface.map { physicalInterfaceType(SCNetworkInterfaceGetInterfaceType($0) as String? ?? "") } ?? false
        let connected = ["IPv4", "IPv6"].contains { kind in
            let row = SCDynamicStoreCopyValue(store, ("State:/Network/Service/" + id + "/" + kind) as CFString) as? Fields
            return row?.isEmpty == false
        }
        result[id] = ["proxy": proxy, "eligible": SCNetworkServiceGetEnabled(service) && physical && (connected || primary.contains(id))]
    }
    try require(result.count <= 128, "system_settings_error", "sc-read")
    return result
}
func preferences() throws -> SCPreferences {
    // The package installs this worker as root. No private Authorization right,
    // user credential cache, or interactive authorization is involved here.
    guard let value = SCPreferencesCreate(nil, "Bez durable proxy" as CFString, nil) else { throw scFailure("sc-open") }
    return value
}
func readback() throws -> Table { try snapshot(preferences()) }
func apply(_ preferences: SCPreferences, _ plan: Plan, veto: () -> Bool) throws {
    let current = try snapshot(preferences)
    try require(matches(current, plan.before), "concurrent_change", "sc-cas")
    guard plan.changedGroups > 0 else { return }
    guard let all = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService] else { throw scFailure("sc-read") }
    for service in all {
        guard let id = SCNetworkServiceGetServiceID(service) as String?, let desired = plan.after[id],
              let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) else { continue }
        var next = SCNetworkProtocolGetConfiguration(proto) as? Fields ?? [:]
        for keys in groups { assign(desired, keys, &next) }
        guard SCNetworkProtocolSetConfiguration(proto, next as CFDictionary) else { throw scFailure("sc-set") }
    }
    try require(!veto(), "manual_stop", "before-commit")
    progress("sc-commit")
    guard SCPreferencesCommitChanges(preferences) else { throw scFailure("sc-commit") }
    try require(!veto(), "manual_stop", "after-commit")
    progress("sc-apply")
    guard SCPreferencesApplyChanges(preferences) else { throw scFailure("sc-apply") }
    try require(!veto(), "manual_stop", "after-apply")
}

protocol NetworkBackend {
    func read() throws -> Table
    func lock() throws
    func unlock()
    func write(_ plan: Plan, veto: () -> Bool) throws
    func verify() throws -> Table
}
final class NativeNetwork: NetworkBackend {
    let prefs: SCPreferences
    init() throws { prefs = try preferences() }
    func read() throws -> Table { try snapshot(prefs) }
    func lock() throws { guard SCPreferencesLock(prefs, false) else { throw scFailure("sc-lock") } }
    func unlock() { SCPreferencesUnlock(prefs) }
    func write(_ plan: Plan, veto: () -> Bool) throws { try apply(prefs, plan, veto: veto) }
    func verify() throws -> Table { try readback() }
}

func response(_ context: Context, _ request: Request, _ journal: Fields, _ observed: Table) -> Fields {
    let count = remaining(observed, journal)
    var state = journal["pending"] == nil ? (count == 0 ? "off" : "active") : "pending"
    if state == "active", let records = journal["records"] as? Table {
        // Retain old records for CAS restore and late intent, but prove active
        // routing only against the networks eligible in this readback.
        if let mode = journal["mode"] as? String, let port = integer(journal["port"]) {
            for (id, row) in observed where row["eligible"] as? Bool == true {
                let proxy = row["proxy"] as? Fields ?? [:]
                if records[id] == nil || !groups.allSatisfy({ equal(proxy, desired(proxy, mode: mode, port: port), $0) }) { state = "drift" }
            }
        }
    }
    var value: Fields = ["schema": protocolSchema, "action": request.action, "requestId": request.id,
        "ok": true, "code": "ok", "stage": "complete", "verified": true, "durableRestore": true, "writerStopped": true,
        "uid": Int(context.uid), "generation": journal["generation"] ?? 0, "state": state,
        "remainingOwnedGroups": count, "journalSchema": journalSchema, "workerTimeoutSeconds": workerBudget,
        "rollback": "not_started"]
    value["uncertainGenerations"] = (journal["tombstones"] as? [Table] ?? []).count
    if let mode = journal["mode"] { value["mode"] = mode }
    if let port = journal["port"] { value["port"] = port }
    if unmanagedLoopback(observed, journal) { value["blocker"] = "unmanaged_loopback_proxy" }
    return value
}
func worker(_ context: Context, _ request: Request, rollback: Bool, backend: NetworkBackend? = nil) throws -> Fields {
    let ownerPID = getppid()
    func activationVeto() -> Bool { context.veto() || getppid() != ownerPID || ownerPID <= 1 }
    progress("journal-read")
    var journal = try context.load()
    progress("sc-open")
    let network: NetworkBackend
    if let backend = backend { network = backend } else { network = try NativeNetwork() }
    progress("sc-read")
    let observed = try network.read()
    if request.action == "proxy-capabilities" { return response(context, request, journal, observed) }
    if request.action == "proxy-on" && !rollback { try require(!activationVeto(), "manual_stop", "preflight") }
    if request.action == "proxy-off" && remaining(observed, journal) == 0 {
        if let pending = journal["pending"] as? Fields {
            if let id = pending["requestId"] as? String { try retainUncertainIntent(context, requestId: id) }
            journal = try context.load()
            journal.removeValue(forKey: "pending"); journal["state"] = "off"
            try context.save(journal)
        }
        var value = response(context, request, journal, observed); value["writeSkipped"] = true; value["changedGroups"] = 0
        return value
    }
    progress("sc-lock")
    try network.lock()
    defer { network.unlock() }
    let locked = try network.read()
    if rollback {
        guard let pending = journal["pending"] as? Fields, pending["action"] as? String == "proxy-on",
              pending["requestId"] as? String == request.id else { throw Failure("rollback_pending", "rollback-journal") }
        let plan = rollbackPlan(locked, pending)
        try network.write(plan, veto: activationVeto)
        progress("rollback-readback")
        let after = try network.verify()
        try require(matches(after, pending["before"] as? Table ?? [:]), "rollback_pending", "rollback-readback")
        journal.removeValue(forKey: "pending")
        journal["state"] = remaining(after, journal) == 0 ? "off" : "active"
        try context.save(journal)
        var value = response(context, request, journal, after); value["rollback"] = "restored"; return value
    }
    let plan: Plan
    if request.action == "proxy-on" { plan = try onPlan(locked, journal, mode: request.mode!, port: request.port!) }
    else { plan = offPlan(locked, journal) }
    var pending: Fields = ["action": request.action, "requestId": request.id,
        "before": plan.before, "after": plan.after, "proposedRecords": plan.records]
    pending["previousMode"] = journal["mode"]; pending["previousPort"] = journal["port"]
    journal["pending"] = pending; journal["state"] = "pending"
    journal["generation"] = (integer(journal["generation"]) ?? 0) + 1
    journal["lastRequestId"] = request.id
    progress("journal-before-commit"); try context.save(journal)
    try network.write(plan, veto: { request.action == "proxy-on" && activationVeto() })
    progress("sc-readback")
    let after = try network.verify()
    if request.action == "proxy-on" { try require(!activationVeto(), "manual_stop", "after-readback") }
    try require(matches(after, plan.after), "readback_failed", "sc-readback")
    journal["records"] = plan.records
    journal.removeValue(forKey: "pending")
    journal["state"] = request.action == "proxy-on" ? "active" : "off"
    if request.action == "proxy-on" { journal["mode"] = request.mode!; journal["port"] = request.port! }
    // A successful on worker leaves the durable pending intent until the root
    // supervisor checks caller lifetime and STOP. An interrupted reply can still
    // roll back to this operation's before state, not merely the first baseline.
    if request.action == "proxy-off" { try context.save(journal) }
    var value = response(context, request, journal, after)
    if request.action == "proxy-on" { try require(value["state"] as? String == "active", "readback_failed", "sc-readback") }
    value["changedGroups"] = plan.changedGroups; value["writeSkipped"] = plan.changedGroups == 0
    if request.action == "proxy-off" { try require(remaining(after, journal) == 0, "readback_failed", "sc-readback") }
    return value
}

struct ChildResult {
    var value: Fields?
    var timedOut = false
    var stopped = false
    var truncated = false
    var alive = false
    var pid: Int32 = 0
    var stage = "worker-start"
}
func runChild(_ executable: String, arguments: [String], input: Data, budget: Double,
              startedChild: (Int32) throws -> Void = { _ in }, veto: () -> Bool = { false }) throws -> ChildResult {
    let child = Process(), output = Pipe(), stdin = Pipe()
    child.executableURL = URL(fileURLWithPath: executable); child.arguments = arguments
    child.standardOutput = output; child.standardError = output; child.standardInput = stdin
    let started = ProcessInfo.processInfo.systemUptime
    try child.run()
    // Also covers a pipe/fixture hook failure after spawn: never abandon an
    // unbounded SC child merely because writing its small request failed.
    defer {
        if child.isRunning {
            kill(child.processIdentifier, SIGKILL)
            let end = ProcessInfo.processInfo.systemUptime + 0.5
            while child.isRunning && ProcessInfo.processInfo.systemUptime < end { usleep(10000) }
        }
    }
    var result = ChildResult(); result.pid = child.processIdentifier
    do {
        try startedChild(result.pid)
        try stdin.fileHandleForWriting.write(contentsOf: input); try stdin.fileHandleForWriting.close()
    } catch {
        kill(child.processIdentifier, SIGKILL)
        let end = min(started + budget, ProcessInfo.processInfo.systemUptime + 0.5)
        while child.isRunning && ProcessInfo.processInfo.systemUptime < end { usleep(10000) }
        result.alive = child.isRunning; result.stage = "worker-input"
        return result
    }
    let fd = output.fileHandleForReading.fileDescriptor
    _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
    let terminationReserve = min(0.75, budget * 0.5)
    var bytes = Data(), buffer = [UInt8](repeating: 0, count: 8192)
    func drain() {
        for _ in 0..<128 {
            let n = read(fd, &buffer, buffer.count)
            if n <= 0 { break }
            if bytes.count + n <= 1048576 { bytes.append(contentsOf: buffer.prefix(n)) }
            else { result.truncated = true }
        }
    }
    while child.isRunning {
        drain()
        result.stopped = veto()
        result.timedOut = ProcessInfo.processInfo.systemUptime - started >= budget - terminationReserve
        if result.stopped || result.timedOut || result.truncated {
            kill(child.processIdentifier, SIGTERM)
            let grace = min(started + budget, ProcessInfo.processInfo.systemUptime + min(0.25, terminationReserve / 3))
            while child.isRunning && ProcessInfo.processInfo.systemUptime < grace { drain(); usleep(10000) }
            if child.isRunning { kill(child.processIdentifier, SIGKILL) }
            let killDeadline = min(started + budget, ProcessInfo.processInfo.systemUptime + terminationReserve)
            while child.isRunning && ProcessInfo.processInfo.systemUptime < killDeadline { drain(); usleep(10000) }
            break
        }
        usleep(10000)
    }
    drain(); result.alive = child.isRunning
    let text = String(decoding: bytes, as: UTF8.self)
    for line in text.split(separator: "\n") {
        if let data = String(line).data(using: .utf8), let object = try? JSONSerialization.jsonObject(with: data) as? Fields {
            if object["schema"] as? String == "bez.proxy-worker.progress.v1" { result.stage = object["stage"] as? String ?? result.stage }
            if object["schema"] as? String == protocolSchema { result.value = object }
        }
    }
    if result.timedOut || result.stopped || result.truncated || result.alive { result.value = nil }
    if !child.isRunning, child.terminationStatus != 0, result.value?["ok"] as? Bool == true { result.value = nil }
    return result
}
func failureResponse(_ request: Request, _ uid: uid_t, _ error: Failure, rollback: String = "not_started") -> Fields {
    var result: Fields = ["schema": protocolSchema, "action": request.action, "requestId": request.id,
        "ok": false, "code": error.code, "stage": error.stage, "uid": Int(uid), "verified": false,
        "durableRestore": false, "rollback": rollback, "writerStopped": true]
    if let code = error.nativeCode { result["nativeCode"] = code }
    return result
}
func acknowledgeOn(_ context: Context, _ request: Request) throws {
    try require(!context.veto(), "manual_stop", "commit-ack")
    var journal = try context.load()
    guard let pending = journal["pending"] as? Fields, pending["requestId"] as? String == request.id,
          let proposed = pending["proposedRecords"] as? Table else { throw Failure("invalid_journal", "commit-ack") }
    journal["records"] = proposed; journal["mode"] = request.mode!; journal["port"] = request.port!
    journal["state"] = "active"; journal.removeValue(forKey: "pending")
    try context.save(journal)
}
func supervise(_ context: Context, _ request: Request) throws -> Fields {
    let caller = getppid()
    let lock = try context.lock(); defer { flock(lock, LOCK_UN); close(lock) }
    if request.action == "proxy-on" { try require(!context.veto(), "manual_stop", "preflight") }
    let input = try JSONSerialization.data(withJSONObject: request.json)
    let args = ["--worker", request.action, "--owner-uid", String(context.uid)]
    let first = try runChild(componentPath, arguments: args, input: input, budget: workerBudget,
                             veto: { request.action == "proxy-on" && (context.veto() || getppid() != caller || cancellationSignal != 0) })
    if let value = first.value, value["ok"] as? Bool == true,
       !(request.action == "proxy-on" && (context.veto() || getppid() != caller || cancellationSignal != 0)) {
        if request.action == "proxy-on" {
            try acknowledgeOn(context, request)
            if context.veto() { return failureResponse(request, context.uid, Failure("manual_stop", "commit-ack"), rollback: "pending") }
        }
        return value
    }
    var error = Failure(first.stopped ? "manual_stop" : first.timedOut ? "system_settings_timeout" : "worker_failed", first.stage)
    if first.stopped && !context.veto() && (getppid() != caller || cancellationSignal != 0) { error = Failure("request_cancelled", first.stage) }
    if let value = first.value {
        error = Failure(value["code"] as? String ?? "worker_failed", value["stage"] as? String ?? first.stage, integer(value["nativeCode"]))
    }
    if first.alive {
        var value = failureResponse(request, context.uid, error, rollback: "pending")
        value["writerStopped"] = false; return value
    }
    if request.action != "proxy-on" { return failureResponse(request, context.uid, error, rollback: request.action == "proxy-off" ? "pending" : "not_started") }
    let journal = try context.load()
    let pending = journal["pending"] as? Fields
    if pending?["requestId"] as? String != request.id && !context.veto() { return failureResponse(request, context.uid, error) }
    try retainUncertainIntent(context, requestId: request.id)
    // STOP always means complete off, including the previous Global connection.
    let recoveryAction = context.veto() ? "proxy-off" : "proxy-on"
    let recovery = Request(action: recoveryAction, id: request.id,
                           mode: recoveryAction == "proxy-on" ? request.mode : nil,
                           port: recoveryAction == "proxy-on" ? request.port : nil)
    var recoveryArgs = ["--worker", recoveryAction, "--owner-uid", String(context.uid)]
    if recoveryAction == "proxy-on" { recoveryArgs.append("--rollback") }
    let second = try runChild(componentPath, arguments: recoveryArgs,
                              input: JSONSerialization.data(withJSONObject: recovery.json), budget: workerBudget,
                              veto: { recoveryAction == "proxy-on" && context.veto() })
    var result = failureResponse(request, context.uid, error,
        rollback: second.value?["ok"] as? Bool == true && second.value?["verified"] as? Bool == true ? "restored" : "pending")
    result["verified"] = second.value?["verified"] as? Bool == true
    result["generation"] = second.value?["generation"] ?? journal["generation"] ?? 0
    result["remainingOwnedGroups"] = second.value?["remainingOwnedGroups"] ?? NSNull()
    result["state"] = second.value?["state"] ?? "pending"
    result["writerStopped"] = !second.alive
    return result
}

func main() throws {
    _ = umask(0o077)
    _ = signal(SIGPIPE, SIG_IGN)
    let args = Array(CommandLine.arguments.dropFirst())
    let internalWorker = args.first == "--worker"
    let base = internalWorker ? Array(args.dropFirst()) : args
    guard base.count == 3 || (internalWorker && base.count == 4 && base[3] == "--rollback"),
          ["proxy-capabilities", "proxy-on", "proxy-off"].contains(base[0]), base[1] == "--owner-uid",
          let uid = UInt32(base[2]), uid >= 500 else { throw Failure("invalid_request", "arguments") }
    try require(getuid() == 0 && geteuid() == 0, "permission_denied", "root-required")
    var executable = stat()
    try require(lstat(componentPath, &executable) == 0 && (executable.st_mode & S_IFMT) == S_IFREG &&
                executable.st_uid == 0 && executable.st_mode & 0o022 == 0 && executable.st_nlink == 1,
                "untrusted_component", "component")
    try require(URL(fileURLWithPath: CommandLine.arguments[0]).standardizedFileURL.path == componentPath,
                "untrusted_component", "component")
    let request = try Request.decode(base[0], base[0] == "proxy-capabilities" ? Data() : readInput(required: base[0] == "proxy-on", timeout: internalWorker ? 1 : (base[0] == "proxy-on" ? 1 : 0.15)))
    let context = try Context(uid: uid)
    if internalWorker {
        _ = signal(SIGTERM, SIG_DFL); _ = signal(SIGINT, SIG_DFL); _ = signal(SIGALRM, SIG_DFL)
        // Kernel-delivered even if a synchronous SC IPC blocks every user queue.
        // This also bounds an orphan worker if its root supervisor is SIGKILLed.
        alarm(UInt32(workerBudget))
    } else { installSupervisorSignals() }
    do {
        let result: Fields
        if internalWorker { result = try worker(context, request, rollback: base.count == 4) }
        else { result = try supervise(context, request) }
        emit(result); if result["ok"] as? Bool != true { exit(1) }
    } catch let error as Failure {
        emit(failureResponse(request, uid, error)); exit(error.code == "permission_denied" ? 77 : 1)
    }
}

#if BEZ_NETWORK_CONTROL_FIXTURES
final class FakeNetwork: NetworkBackend {
    var current: Table
    var deny = false, failRead = false, failVerify = false
    var timeoutBefore = false, timeoutAfter = false
    var beforeCommit: (() throws -> Void)?, afterCommit: (() throws -> Void)?
    var writes = 0, locks = 0
    init(_ current: Table) { self.current = current }
    func read() throws -> Table {
        if failRead { throw Failure("system_settings_error", "sc-read", 1001) }
        return current
    }
    func lock() throws {
        locks += 1
        if deny { throw Failure("permission_denied", "sc-lock", Int(kSCStatusAccessError)) }
    }
    func unlock() {}
    func write(_ plan: Plan, veto: () -> Bool) throws {
        try require(matches(current, plan.before), "concurrent_change", "sc-cas")
        try beforeCommit?()
        try require(!veto(), "manual_stop", "before-commit")
        if timeoutBefore { throw Failure("system_settings_timeout", "sc-commit") }
        if plan.changedGroups > 0 {
            for (id, desired) in plan.after {
                var row = current[id] ?? [:], proxy = row["proxy"] as? Fields ?? [:]
                for keys in groups { assign(desired, keys, &proxy) }
                row["proxy"] = proxy; current[id] = row
            }
            writes += 1
        }
        try afterCommit?()
        try require(!veto(), "manual_stop", "after-commit")
        if timeoutAfter { throw Failure("system_settings_timeout", "sc-apply") }
    }
    func verify() throws -> Table {
        if failVerify { throw Failure("readback_failed", "sc-readback") }
        return current
    }
}
func check(_ condition: @autoclosure () throws -> Bool, _ name: String) throws {
    if !(try condition()) { throw Failure("fixture_failed", name) }
}
func fails(_ code: String? = nil, _ body: () throws -> Void) throws {
    do { try body() }
    catch let error as Failure {
        if let code = code { try check(error.code == code, "wrong failure: " + error.code + "/" + code) }
        return
    }
    throw Failure("fixture_failed", "operation unexpectedly succeeded")
}
func selfTest() throws {
    let fm = FileManager.default
    let base = URL(fileURLWithPath: CommandLine.arguments[0]).deletingLastPathComponent().appendingPathComponent("root-proxy-fixture-" + UUID().uuidString)
    try fm.createDirectory(at: base, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: base) }
    let uid: uid_t = 501
    func makeContext(_ name: String) throws -> Context {
        let root = base.appendingPathComponent(name)
        try fm.createDirectory(at: root.appendingPathComponent(String(uid)), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root.path)
        return try Context(uid: uid, root: root, fileOwner: getuid(), fixtureHome: base.appendingPathComponent("home-" + name).path)
    }
    func stop(_ context: Context) throws {
        let path = URL(fileURLWithPath: context.stopPath)
        try fm.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Data().write(to: path)
    }
    let before: Fields = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0,
        "ProxyAutoConfigEnable": 1, "ProxyAutoDiscoveryEnable": 1,
        "ProxyAutoConfigURLString": "https://foreign.invalid/pac", "ExceptionList": ["*.local"], "ForeignCredential": "fixture-only"]
    let initial: Table = ["service": ["proxy": before, "eligible": true, "dns": ["192.0.2.53"]]]
    func request(_ mode: String = "http") -> Request {
        Request(action: "proxy-on", id: UUID().uuidString, mode: mode, port: mode == "http" ? 28109 : 28108)
    }
    let off = Request(action: "proxy-off", id: UUID().uuidString, mode: nil, port: nil)
    let cap = Request(action: "proxy-capabilities", id: UUID().uuidString, mode: nil, port: nil)
    func activate(_ context: Context, _ network: FakeNetwork, _ request: Request) throws {
        let result = try worker(context, request, rollback: false, backend: network)
        try check(result["ok"] as? Bool == true && result["verified"] as? Bool == true, "activation readback")
        try check((try context.load())["pending"] != nil, "on keeps intent until ack")
        try acknowledgeOn(context, request)
    }

    // Typed requests cannot supply paths, identities, hosts, or arbitrary commands.
    let good = request()
    _ = try Request.decode("proxy-on", JSONSerialization.data(withJSONObject: good.json))
    for extra in ["path", "uid", "home", "command", "service"] {
        var value = good.json; value[extra] = "/private/foreign"
        try fails("invalid_request") { _ = try Request.decode("proxy-on", JSONSerialization.data(withJSONObject: value)) }
    }
    var booleanPort = good.json; booleanPort["port"] = true
    try fails("invalid_request") { _ = try Request.decode("proxy-on", JSONSerialization.data(withJSONObject: booleanPort)) }
    try check(loopback("127.0.0.1") && loopback("127.7.8.9") && loopback("::1") && loopback("[::1]") && loopback("::ffff:127.0.0.1"), "loopback families")
    try check(!loopback("192.0.2.1") && !loopback("proxy.example"), "remote proxy")
    try check(physicalInterfaceType("Ethernet") && physicalInterfaceType("IEEE80211"), "physical interface allowlist")
    for name in ["VPN", "IPSec", "L2TP", "PPP", "6to4", "utun", "Bridge", "Bond", "VLAN"] {
        try check(!physicalInterfaceType(name), "foreign virtual interface rejected: " + name)
    }
    let foreignTunnel: Table = ["physical": ["proxy": before, "eligible": physicalInterfaceType("Ethernet")],
                               "foreign-tunnel": ["proxy": before, "eligible": physicalInterfaceType("IPSec")]]
    let physicalPlan = try onPlan(foreignTunnel, ["records": Table()], mode: "http", port: 28109)
    try check(Set(physicalPlan.after.keys) == ["physical"], "connected tunnel excluded from writes")

    // Denial before any journal/write preserves the previous network.
    let denied = try makeContext("denied"), deniedNetwork = FakeNetwork(initial)
    deniedNetwork.deny = true
    try fails("permission_denied") { _ = try worker(denied, good, rollback: false, backend: deniedNetwork) }
    try check(!fm.fileExists(atPath: denied.journal.path) && deniedNetwork.writes == 0, "denial no mutation")
    let deniedReply = failureResponse(good, uid, Failure("permission_denied", "sc-lock", Int(kSCStatusAccessError)))
    try check(deniedReply["nativeCode"] as? Int == Int(kSCStatusAccessError) && deniedReply["verified"] as? Bool == false, "typed denial")

    // Run these independent regressions together so the RED baseline identifies
    // both incomplete readback and ownership lost after a delayed commit.
    var regressionFailures: [String] = []
    func regression(_ name: String, _ body: () throws -> Void) {
        do { try body() } catch { regressionFailures.append(name) }
    }
    regression("new eligible service must reject incomplete Global apply") {
        let addedContext = try makeContext("new-service"), added = FakeNetwork(initial), addedRequest = request()
        added.afterCommit = { added.current["new-service"] = ["proxy": before, "eligible": true] }
        try fails("readback_failed") { _ = try worker(addedContext, addedRequest, rollback: false, backend: added) }
        try check((try addedContext.load())["pending"] != nil, "new service keeps durable pending")
        try retainUncertainIntent(addedContext, requestId: addedRequest.id); added.afterCommit = nil
        let restored = try worker(addedContext, addedRequest, rollback: true, backend: added)
        try check(restored["rollback"] as? String == "restored", "new service triggers operation rollback")
        try check(NSDictionary(dictionary: added.current["service"]!).isEqual(to: initial["service"]!) &&
            NSDictionary(dictionary: added.current["new-service"]!["proxy"] as! Fields).isEqual(to: before), "new service untouched by rollback")
    }
    regression("foreign managed-group drift must reject Global apply") {
        let driftContext = try makeContext("verify-drift"), drift = FakeNetwork(initial), driftRequest = request()
        drift.afterCommit = {
            var proxy = drift.current["service"]!["proxy"] as! Fields
            proxy["HTTPProxy"] = "192.0.2.77"; proxy["HTTPPort"] = 8080
            drift.current["service"]!["proxy"] = proxy
        }
        try fails("readback_failed") { _ = try worker(driftContext, driftRequest, rollback: false, backend: drift) }
        try check((try driftContext.load())["pending"] != nil, "foreign verify drift keeps durable pending")
        try retainUncertainIntent(driftContext, requestId: driftRequest.id); drift.afterCommit = nil
        try fails("rollback_pending") { _ = try worker(driftContext, driftRequest, rollback: true, backend: drift) }
        try check((drift.current["service"]!["proxy"] as! Fields)["HTTPProxy"] as? String == "192.0.2.77", "foreign verify drift survives rollback")
    }
    regression("late IPC then new on and single off must restore first baseline") {
        let historyContext = try makeContext("history-baseline"), history = FakeNetwork(initial)
        try activate(historyContext, history, request())
        let failedSwitch = request("socks"); history.timeoutAfter = true
        try fails("system_settings_timeout") { _ = try worker(historyContext, failedSwitch, rollback: false, backend: history) }
        try retainUncertainIntent(historyContext, requestId: failedSwitch.id); history.timeoutAfter = false
        _ = try worker(historyContext, failedSwitch, rollback: true, backend: history)
        history.current["service"]!["proxy"] = desired(before, mode: "socks", port: 28108)
        try activate(historyContext, history, request())
        let recovered = try worker(historyContext, off, rollback: false, backend: history)
        try check(recovered["state"] as? String == "off" && recovered["remainingOwnedGroups"] as? Int == 0 &&
            NSDictionary(dictionary: history.current).isEqual(to: initial), "late IPC baseline is never adopted")
    }
    for removed in [false, true] {
        regression("network lifecycle on A off then on B with A " + (removed ? "deleted" : "inactive")) {
            let lifecycleContext = try makeContext(removed ? "lifecycle-deleted" : "lifecycle-inactive")
            let lifecycle = FakeNetwork(initial)
            try activate(lifecycleContext, lifecycle, request())
            _ = try worker(lifecycleContext, off, rollback: false, backend: lifecycle)
            var foreignInactive = before
            foreignInactive["HTTPEnable"] = 1; foreignInactive["HTTPProxy"] = "192.0.2.88"; foreignInactive["HTTPPort"] = 8088
            if removed { lifecycle.current.removeValue(forKey: "service") }
            else { lifecycle.current["service"] = ["proxy": foreignInactive, "eligible": false] }
            var newBaseline = before; newBaseline["ProxyAutoConfigURLString"] = "https://network-b.invalid/pac"
            lifecycle.current["network-b"] = ["proxy": newBaseline, "eligible": true]
            try activate(lifecycleContext, lifecycle, request())
            if !removed {
                try check(NSDictionary(dictionary: lifecycle.current["service"]!["proxy"] as! Fields).isEqual(to: foreignInactive), "inactive foreign proxy survives on B")
            }
            let restored = try worker(lifecycleContext, off, rollback: false, backend: lifecycle)
            try check(restored["state"] as? String == "off" && restored["remainingOwnedGroups"] as? Int == 0, "network B off verified")
            try check(NSDictionary(dictionary: lifecycle.current["network-b"]!["proxy"] as! Fields).isEqual(to: newBaseline), "network B baseline restored")
            if !removed {
                try check(NSDictionary(dictionary: lifecycle.current["service"]!["proxy"] as! Fields).isEqual(to: foreignInactive), "inactive foreign proxy survives off B")
            }
        }
    }
    try check(regressionFailures.isEmpty, "Regression: " + regressionFailures.joined(separator: "; "))

    // HTTP -> SOCKS failure rolls back the previous HTTP operation, not baseline.
    let context = try makeContext("transaction"), network = FakeNetwork(initial)
    try activate(context, network, good)
    let http = network.current
    for afterCommit in [false, true] {
        let next = request("socks")
        network.timeoutBefore = !afterCommit; network.timeoutAfter = afterCommit
        try fails("system_settings_timeout") { _ = try worker(context, next, rollback: false, backend: network) }
        try retainUncertainIntent(context, requestId: next.id)
        network.timeoutBefore = false; network.timeoutAfter = false
        let recovered = try worker(context, next, rollback: true, backend: network)
        try check(recovered["rollback"] as? String == "restored" && NSDictionary(dictionary: network.current).isEqual(to: http), "operation rollback keeps HTTP")
        try check(!((try context.load())["tombstones"] as? [Table] ?? []).isEmpty, "uncertain intent retained")
    }
    // An IPC can finish after the first rollback readback. The retained intent
    // must recognize it, and a later off pass must restore the original baseline.
    var late = network.current["service"]!
    late["proxy"] = desired(before, mode: "socks", port: 28108); network.current["service"] = late
    let lateStatus = try worker(context, cap, rollback: false, backend: network)
    try check((lateStatus["remainingOwnedGroups"] as? Int ?? 0) > 0 && lateStatus["state"] as? String != "off", "late commit is not verified off")
    let stopped = try worker(context, off, rollback: false, backend: network)
    try check(stopped["verified"] as? Bool == true && stopped["remainingOwnedGroups"] as? Int == 0, "late commit reconciled")
    try check(NSDictionary(dictionary: network.current).isEqual(to: initial), "full baseline restored")
    let writes = network.writes, locks = network.locks
    let noop = try worker(context, off, rollback: false, backend: network)
    try check(noop["writeSkipped"] as? Bool == true && network.writes == writes && network.locks == locks, "no-op skips SC lock/write")

    // A failed before-commit on can be closed by a no-op off without forgetting
    // its possible late IPC. A later explicit on is allowed after that cleanup.
    let retryContext = try makeContext("retry"), retryNetwork = FakeNetwork(initial), retryRequest = request()
    retryNetwork.timeoutBefore = true
    try fails("system_settings_timeout") { _ = try worker(retryContext, retryRequest, rollback: false, backend: retryNetwork) }
    retryNetwork.timeoutBefore = false
    let retryOff = try worker(retryContext, off, rollback: false, backend: retryNetwork)
    let retryJournal = try retryContext.load()
    try check(retryOff["writeSkipped"] as? Bool == true && retryJournal["pending"] == nil && retryJournal["state"] as? String == "off", "no-op off closes pending")
    try check(!(retryJournal["tombstones"] as? [Table] ?? []).isEmpty, "no-op retains late intent")
    try activate(retryContext, retryNetwork, request())

    // Changing a foreign PAC URL while its flag is suspended changes the CAS
    // identity. Off must not enable that newly supplied URL.
    let pacContext = try makeContext("pac"), pac = FakeNetwork(initial)
    try activate(pacContext, pac, request())
    var changedPac = pac.current["service"]!["proxy"] as! Fields
    changedPac["ProxyAutoConfigURLString"] = "https://changed.invalid/pac"
    pac.current["service"]!["proxy"] = changedPac
    _ = try worker(pacContext, off, rollback: false, backend: pac)
    let afterPac = pac.current["service"]!["proxy"] as! Fields
    try check(afterPac["ProxyAutoConfigURLString"] as? String == "https://changed.invalid/pac" && integer(afterPac["ProxyAutoConfigEnable"]) == 0, "foreign PAC identity preserved")

    // Foreign changes between apply and rollback survive CAS; pending remains.
    let foreignContext = try makeContext("foreign"), foreign = FakeNetwork(initial)
    try activate(foreignContext, foreign, request())
    let next = request("socks"); foreign.timeoutAfter = true
    try fails("system_settings_timeout") { _ = try worker(foreignContext, next, rollback: false, backend: foreign) }
    try retainUncertainIntent(foreignContext, requestId: next.id); foreign.timeoutAfter = false
    var foreignProxy = foreign.current["service"]!["proxy"] as! Fields
    foreignProxy["HTTPSProxy"] = "192.0.2.40"; foreignProxy["HTTPSEnable"] = 1; foreignProxy["HTTPSPort"] = 8443
    foreign.current["service"]!["proxy"] = foreignProxy
    try fails("rollback_pending") { _ = try worker(foreignContext, next, rollback: true, backend: foreign) }
    try check((foreign.current["service"]!["proxy"] as! Fields)["HTTPSProxy"] as? String == "192.0.2.40", "foreign CAS preserved")
    try check((try foreignContext.load())["pending"] != nil, "failed rollback journal retained")

    // An existing local proxy without root ownership is not a recoverable baseline.
    let legacyContext = try makeContext("legacy"), legacy = FakeNetwork(initial)
    legacy.current["service"]!["proxy"] = desired(before, mode: "http", port: 28109)
    let legacyCap = try worker(legacyContext, cap, rollback: false, backend: legacy)
    try check(legacyCap["durableRestore"] as? Bool == true && legacyCap["blocker"] as? String == "unmanaged_loopback_proxy", "capability reports baseline blocker")
    try fails("unmanaged_loopback_proxy") { _ = try worker(legacyContext, request(), rollback: false, backend: legacy) }
    try check(legacy.writes == 0 && !fm.fileExists(atPath: legacyContext.journal.path), "legacy baseline not adopted")

    // Failed native readback can never become a capability success.
    let broken = try makeContext("broken"), brokenNetwork = FakeNetwork(initial)
    brokenNetwork.failRead = true
    try fails("system_settings_error") { _ = try worker(broken, cap, rollback: false, backend: brokenNetwork) }
    brokenNetwork.failRead = false; brokenNetwork.failVerify = true
    let failed = request()
    try fails("readback_failed") { _ = try worker(broken, failed, rollback: false, backend: brokenNetwork) }
    try check((try broken.load())["pending"] != nil, "failed readback preserves intent")

    // Symlink, mode, ownership and schema boundaries use real private files.
    let fileContext = try makeContext("files"); try fileContext.save(fileContext.load())
    try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: fileContext.journal.path)
    try fails("untrusted_journal_path") { _ = try fileContext.load() }
    try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: fileContext.journal.path)
    let saved = fileContext.directory.appendingPathComponent("journal-saved.plist")
    try fm.moveItem(at: fileContext.journal, to: saved)
    try fm.createSymbolicLink(at: fileContext.journal, withDestinationURL: saved)
    try fails("untrusted_journal_path") { _ = try fileContext.load() }
    try fm.removeItem(at: fileContext.journal); try fm.moveItem(at: saved, to: fileContext.journal)
    let wrongOwner = try Context(uid: uid, root: fileContext.root, fileOwner: getuid() == 0 ? 501 : 0, fixtureHome: base.path)
    try fails { try wrongOwner.verify() }
    var invalid = try fileContext.load(); invalid["uid"] = 999
    try fails("invalid_journal") { try fileContext.save(invalid) }

    // STOP is a negative veto even as a dangling symlink, before and after commit.
    let earlyContext = try makeContext("early-stop"), early = FakeNetwork(initial)
    early.beforeCommit = { try stop(earlyContext) }
    try fails("manual_stop") { _ = try worker(earlyContext, request(), rollback: false, backend: early) }
    try check(early.writes == 0, "STOP before commit")
    try fm.removeItem(atPath: earlyContext.stopPath)
    try fm.createSymbolicLink(atPath: earlyContext.stopPath, withDestinationPath: base.appendingPathComponent("absent").path)
    try check(earlyContext.veto(), "dangling STOP veto")
    let lateContext = try makeContext("late-stop"), lateNetwork = FakeNetwork(initial), lateRequest = request()
    lateNetwork.afterCommit = { try stop(lateContext) }
    try fails("manual_stop") { _ = try worker(lateContext, lateRequest, rollback: false, backend: lateNetwork) }
    try retainUncertainIntent(lateContext, requestId: lateRequest.id); lateNetwork.afterCommit = nil
    _ = try worker(lateContext, off, rollback: false, backend: lateNetwork)
    try check(NSDictionary(dictionary: lateNetwork.current).isEqual(to: initial), "late STOP restores baseline")

    // Real subprocess supervision kills only its own test child within the budget.
    let selfPath = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
    let started = ProcessInfo.processInfo.systemUptime
    let hung = try runChild(selfPath, arguments: ["--fixture-worker"], input: Data(), budget: 0.6)
    try check(hung.timedOut && !hung.alive && hung.value == nil && ProcessInfo.processInfo.systemUptime - started < 1.2, "bounded native IPC child")
    try check(kill(hung.pid, 0) != 0 && errno == ESRCH, "no orphan test child")
    var checks = 0
    let cancelled = try runChild(selfPath, arguments: ["--fixture-worker"], input: Data(), budget: 1, veto: { checks += 1; return checks > 3 })
    try check(cancelled.stopped && !cancelled.alive && cancelled.value == nil, "supervisor cancellation veto")
    try check(kill(cancelled.pid, 0) != 0 && errno == ESRCH, "cancelled child stopped")
    var failedPipePID: Int32 = 0
    let failedPipe = try runChild(selfPath, arguments: ["--fixture-worker"], input: Data(), budget: 1, startedChild: { pid in
        failedPipePID = pid; throw Failure("fixture_pipe_error", "worker-input")
    })
    try check(!failedPipe.alive && failedPipe.value == nil && failedPipePID > 0 && kill(failedPipePID, 0) != 0 && errno == ESRCH, "pipe exception child cleanup")

    let pidFile = base.appendingPathComponent("supervised-child.pid")
    let parent = Process(); parent.executableURL = URL(fileURLWithPath: selfPath)
    parent.arguments = ["--fixture-supervisor", pidFile.path]
    parent.standardOutput = FileHandle.nullDevice; parent.standardError = FileHandle.nullDevice
    try parent.run()
    defer { if parent.isRunning { kill(parent.processIdentifier, SIGKILL) } }
    let until = ProcessInfo.processInfo.systemUptime + 3
    while !fm.fileExists(atPath: pidFile.path) && ProcessInfo.processInfo.systemUptime < until { usleep(10000) }
    guard let childPID = Int32(try String(contentsOf: pidFile, encoding: .utf8)) else { throw Failure("fixture_failed", "supervised child PID") }
    kill(parent.processIdentifier, SIGTERM)
    let stoppedBy = ProcessInfo.processInfo.systemUptime + 2
    while parent.isRunning && ProcessInfo.processInfo.systemUptime < stoppedBy { usleep(10000) }
    try check(!parent.isRunning && parent.terminationStatus == 0 && kill(childPID, 0) != 0 && errno == ESRCH, "TERM supervisor stops child")
    emit(["ok": true, "groups": 22, "systemMutations": 0, "fixtureChildStops": 4, "rootPathsWritten": 0])
}
if CommandLine.arguments.dropFirst().first == "--fixture-supervisor" {
    installSupervisorSignals()
    do {
        let path = URL(fileURLWithPath: CommandLine.arguments[2])
        let own = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().path
        let result = try runChild(own, arguments: ["--fixture-worker"], input: Data(), budget: 8,
            startedChild: { pid in try Data(String(pid).utf8).write(to: path) }, veto: { cancellationSignal != 0 })
        exit(result.stopped && !result.alive ? 0 : 1)
    } catch { exit(1) }
}
if CommandLine.arguments.dropFirst().first == "--fixture-worker" {
    _ = signal(SIGTERM, SIG_IGN)
    emit(["schema": "bez.proxy-worker.progress.v1", "stage": "fixture-blocked"])
    while true { pause() }
}
if CommandLine.arguments.dropFirst().first == "--self-test" {
    do { try selfTest(); exit(0) }
    catch let error as Failure { fputs("fixture: " + error.code + " / " + error.stage + "\n", stderr); exit(1) }
    catch { fputs("fixture: " + String(describing: error) + "\n", stderr); exit(1) }
}
#endif
do { try main() }
catch let error as Failure {
    emit(["schema": protocolSchema, "ok": false, "code": error.code, "stage": error.stage, "verified": false, "durableRestore": false, "rollback": "not_started"])
    exit(error.code == "permission_denied" ? 77 : 1)
}
catch {
    emit(["schema": protocolSchema, "ok": false, "code": "component_error", "stage": "internal", "verified": false, "durableRestore": false, "rollback": "pending"])
    exit(1)
}
`;
