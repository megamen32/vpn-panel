// Embedded in the Mac installer alongside the local dashboard.
export const macNetworkTool = String.raw`import Foundation
import Darwin
import Security
import SystemConfiguration

typealias Fields = [String: Any]
struct Failure: LocalizedError {
    let message: String
    let code: String
    let stage: String
    let nativeCode: Int?
    init(_ message: String, code: String = "native_error", stage: String = "native", nativeCode: Int? = nil) {
        self.message = message; self.code = code; self.stage = stage; self.nativeCode = nativeCode
    }
    var errorDescription: String? { message }
}
func scFailure(_ message: String, stage: String, status: Int32 = SCError()) -> Failure {
    Failure(message, code: status == kSCStatusAccessError ? "permission_denied" : "native_error",
            stage: stage, nativeCode: Int(status))
}
func authorizationFailure(_ status: OSStatus) -> Failure {
    let denied = status == errAuthorizationDenied || status == errAuthorizationInteractionNotAllowed
    return Failure("macOS не предоставила разрешение", code: denied ? "permission_denied" : "authorization_error",
                   stage: "authorization", nativeCode: Int(status))
}

let local = "127.0.0.1"
let store = SCDynamicStoreCreate(nil, "Bez connections" as CFString, nil, nil)!
func state(_ key: String) -> Fields {
    SCDynamicStoreCopyValue(store, key as CFString) as? Fields ?? [:]
}
func services(_ prefs: SCPreferences) throws -> [SCNetworkService] {
    guard let location = SCNetworkSetCopyCurrent(prefs),
          let items = SCNetworkSetCopyServices(location) as? [SCNetworkService] else {
        throw Failure("macOS не вернула сетевые службы")
    }
    return items
}
func config(_ service: SCNetworkService, _ kind: CFString) -> Fields {
    guard let proto = SCNetworkServiceCopyProtocol(service, kind) else { return [:] }
    return SCNetworkProtocolGetConfiguration(proto) as? Fields ?? [:]
}
let proxyKinds = ["HTTP", "HTTPS", "SOCKS"]
func describe(_ service: SCNetworkService, _ primary: Set<String>) -> Fields {
    let id = SCNetworkServiceGetServiceID(service) as String? ?? ""
    let dns = config(service, kSCNetworkProtocolTypeDNS)
    let proxy = config(service, kSCNetworkProtocolTypeProxies)
    let prefix = "State:/Network/Service/" + id + "/"
    let ipv4 = state(prefix + "IPv4")
    let ipv6 = state(prefix + "IPv6")
    var entries: [String] = []
    for kind in proxyKinds where proxy[kind + "Enable"] as? Int == 1 {
        entries.append(kind + " " + (proxy[kind + "Proxy"] as? String ?? "?") + ":" + String(proxy[kind + "Port"] as? Int ?? 0))
    }
    if proxy["ProxyAutoConfigEnable"] as? Int == 1 { entries.append("PAC") }
    if proxy["ProxyAutoDiscoveryEnable"] as? Int == 1 { entries.append("WPAD") }
    let iface = SCNetworkServiceGetInterface(service)
    let isVPN = iface.map { SCNetworkInterfaceGetInterfaceType($0) as String? == "VPN" } ?? false
    let up = !ipv4.isEmpty || !ipv6.isEmpty
    let enabled = SCNetworkServiceGetEnabled(service)
    let name = SCNetworkServiceGetName(service) as String? ?? id
    return ["id": id, "name": name, "primary": primary.contains(id), "connected": up,
            "enabled": enabled, "vpn": isVPN, "proxies": entries,
            "canProxy": !isVPN && enabled && SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) != nil,
            "canDns": !isVPN && enabled && SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) != nil,
            "dns": dns["ServerAddresses"] as? [String] ?? [], "dnsPort": dns["ServerPort"] as? Int ?? 53,
            "networkDns": state(prefix + "DNS")["ServerAddresses"] as? [String] ?? []]
}
func preferences(write: Bool) throws -> SCPreferences {
    if !write {
        guard let prefs = SCPreferencesCreate(nil, "Bez connections" as CFString, nil) else {
            throw scFailure("Не удалось прочитать настройки macOS", stage: "read_preferences")
        }
        return prefs
    }
    var authorization: AuthorizationRef?
    let status = AuthorizationCreate(nil, nil, [], &authorization)
    guard status == errAuthorizationSuccess, let auth = authorization else { throw authorizationFailure(status) }
    guard let prefs = SCPreferencesCreateWithAuthorization(nil, "Bez connections" as CFString, nil, auth) else {
        throw scFailure("Не удалось открыть настройки macOS", stage: "write_preferences")
    }
    return prefs
}
let snapshot = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/BezVPN/service-proxies.plist")
let proxyKeys = Set(proxyKinds.flatMap { [$0 + "Enable", $0 + "Proxy", $0 + "Port"] } + ["ProxyAutoConfigEnable", "ProxyAutoConfigURLString", "ProxyAutoDiscoveryEnable"])
typealias SavedProxies = [String: [String: Fields]]
func loadProxies() throws -> SavedProxies {
    guard FileManager.default.fileExists(atPath: snapshot.path) else { return [:] }
    let data = try Data(contentsOf: snapshot)
    guard let saved = try PropertyListSerialization.propertyList(from: data, format: nil) as? SavedProxies else {
        throw Failure("Не удалось прочитать исходные настройки прокси")
    }
    return saved
}
func saveProxies(_ value: SavedProxies) throws {
    if value.isEmpty {
        if FileManager.default.fileExists(atPath: snapshot.path) { try FileManager.default.removeItem(at: snapshot) }
        return
    }
    try PropertyListSerialization.data(fromPropertyList: value, format: .binary, options: 0).write(to: snapshot, options: .atomic)
}
// One ownership snapshot for Global and per-service proxy settings.
let proxyGroups: [Set<String>] = proxyKinds.map { Set([$0 + "Enable", $0 + "Proxy", $0 + "Port"]) } +
    [Set(["ProxyAutoConfigEnable", "ProxyAutoConfigURLString"]), Set(["ProxyAutoDiscoveryEnable"])]
typealias ProxyChange = (proto: SCNetworkProtocol, before: Fields, after: Fields)
func proxyGroup(_ value: Fields, _ keys: Set<String>) -> Fields {
    value.filter { keys.contains($0.key) }
}
func groupEquals(_ lhs: Fields, _ rhs: Fields, _ keys: Set<String>) -> Bool {
    NSDictionary(dictionary: proxyGroup(lhs, keys)).isEqual(to: proxyGroup(rhs, keys))
}
func desiredProxy(_ before: Fields, _ mode: String, _ port: Int) -> Fields {
    var next = before
    for kind in proxyKinds {
        let enabled = (mode == "socks" && kind == "SOCKS") || (mode == "http" && kind != "SOCKS")
        next[kind + "Enable"] = enabled ? 1 : 0
        if enabled { next[kind + "Proxy"] = local; next[kind + "Port"] = port }
    }
    // Suspend PAC and WPAD, without deleting or replacing the PAC URL.
    next["ProxyAutoConfigEnable"] = 0
    next["ProxyAutoDiscoveryEnable"] = 0
    return next
}
func globalProxyServices(_ prefs: SCPreferences) throws -> [SCNetworkService] {
    let primary = Set(["IPv4","IPv6"].compactMap { state("State:/Network/Global/" + $0)["PrimaryService"] as? String })
    return try services(prefs).filter {
        let row = describe($0, primary)
        return row["canProxy"] as? Bool == true &&
            (row["connected"] as? Bool == true || row["primary"] as? Bool == true)
    }
}
func commitProxyChanges(_ prefs: SCPreferences, _ changes: [ProxyChange]) -> Bool {
    for change in changes {
        if !SCNetworkProtocolSetConfiguration(change.proto, change.after as CFDictionary) { return false }
    }
    return SCPreferencesCommitChanges(prefs) && SCPreferencesApplyChanges(prefs)
}
func rollbackProxyChanges(_ prefs: SCPreferences, _ changes: [ProxyChange]) -> Bool {
    commitProxyChanges(prefs, changes.map { (proto: $0.proto, before: $0.after, after: $0.before) })
}
struct ProxyPreparation {
    var saved: SavedProxies
    var changes: [ProxyChange]
    var records: [String: [String: Fields]]
}
func prepareProxySettings(_ selected: [SCNetworkService], _ mode: String, _ port: Int,
                          previous: SavedProxies) throws -> ProxyPreparation {
    guard !selected.isEmpty else { throw Failure("Нет активной физической сети для системного прокси", code: "no_active_service", stage: "select_services") }
    var saved = previous, changes: [ProxyChange] = [], records: [String: [String: Fields]] = [:]
    for service in selected {
        guard let id = SCNetworkServiceGetServiceID(service) as String?,
              let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) else {
            throw scFailure("Не удалось прочитать прокси активной сети", stage: "read_proxy")
        }
        let before = SCNetworkProtocolGetConfiguration(proto) as? Fields ?? [:]
        let after = desiredProxy(before, mode, port)
        var original = proxyGroup(before, proxyKeys)
        if let old = previous[id], let applied = old["applied"], let baseline = old["original"] {
            for keys in proxyGroups where groupEquals(before, applied, keys) {
                for key in keys { original[key] = baseline[key] }
            }
        }
        saved[id] = ["original": original, "applied": proxyGroup(after, proxyKeys)]
        records[id] = ["before": proxyGroup(before, proxyKeys), "applied": proxyGroup(after, proxyKeys)]
        changes.append((proto: proto, before: before, after: after))
    }
    return ProxyPreparation(saved: saved, changes: changes, records: records)
}
func applyProxySettings(_ prefs: SCPreferences, _ selected: [SCNetworkService], _ mode: String, _ port: Int) throws {
    let previous = try loadProxies()
    let prepared = try prepareProxySettings(selected, mode, port, previous: previous)
    try saveProxies(prepared.saved)
    if !commitProxyChanges(prefs, prepared.changes) {
        if rollbackProxyChanges(prefs, prepared.changes) { try saveProxies(previous) }
        throw Failure("macOS не применила настройки прокси")
    }
}
struct ProxyOwnershipRestorePlan {
    var next: Fields
    var restoredGroups: Int
    var skippedForeignGroups: Int
    var unknownPACIdentity: Bool
    var verified: Bool { skippedForeignGroups == 0 }
}
func ownershipRestorePlan(_ current: Fields, _ record: [String: Fields]) throws -> ProxyOwnershipRestorePlan {
    guard let original = record["original"], let applied = record["applied"] else {
        throw Failure("Повреждён снимок владения прокси", code: "invalid_journal", stage: "restore_ownership")
    }
    var next = current, restored = 0, skipped = 0
    let url = "ProxyAutoConfigURLString"
    let unknownPAC = current[url] != nil && (original[url] == nil || applied[url] == nil)
    for keys in proxyGroups {
        if groupEquals(current, original, keys) { continue }
        if groupEquals(current, applied, keys) {
            for key in keys { next[key] = original[key] }
            restored += 1
        } else { skipped += 1 }
    }
    return ProxyOwnershipRestorePlan(next: next, restoredGroups: restored,
                                     skippedForeignGroups: skipped, unknownPACIdentity: unknownPAC)
}
func finishOwnershipRestore(_ previous: OwnershipImage, pending: SavedProxies, unknownPAC: Bool,
                            ownership: URL = snapshot) throws {
    guard try ownershipCAS(ownership, expected: [previous], replacement: ownershipData(pending)) else {
        throw Failure("Снимок прокси изменён извне; сохранены текущие настройки", code: "external_change", stage: "restore_ownership")
    }
    if !pending.isEmpty {
        let reason = unknownPAC ? "В старом снимке не подтверждён адрес PAC" : "Восстановление части настроек прокси не подтверждено"
        throw Failure(reason + "; они сохранены, исходный снимок оставлен для диагностики",
                      code: "external_change", stage: "restore_ownership")
    }
}
struct OwnedProxyChange {
    var id: String
    var before: Fields
    var after: Fields
}
func unresolvedOwnership(_ saved: SavedProxies, _ observed: [String: Fields]) throws -> SavedProxies {
    var pending = saved
    for (id, record) in saved {
        guard let original = record["original"], record["applied"] != nil else {
            throw Failure("Повреждён снимок владения прокси", code: "invalid_journal", stage: "restore_readback")
        }
        if let current = observed[id], proxyGroups.allSatisfy({ groupEquals(current, original, $0) }) {
            pending.removeValue(forKey: id)
        }
    }
    return pending
}
func verifyOwnedRestore<Resource>(
    withLock: (_ body: (Resource) throws -> Void) throws -> Void,
    load: @escaping () throws -> (OwnershipImage, SavedProxies),
    read: @escaping (Resource) throws -> [String: Fields],
    apply: @escaping (Resource, [OwnedProxyChange]) throws -> Void,
    readback: @escaping () throws -> [String: Fields],
    finish: @escaping (OwnershipImage, SavedProxies, Bool) throws -> Void
) throws {
    try withLock { resource in
        let (previous, saved) = try load()
        guard previous.exists else { return }
        for record in saved.values {
            guard record["original"] != nil, record["applied"] != nil else {
                throw Failure("Повреждён снимок владения прокси", code: "invalid_journal", stage: "restore_ownership")
            }
        }
        if saved.isEmpty { try finish(previous, [:], false); return }
        // Read and build the CAS plan only after the native preferences lock is held.
        let current = try read(resource)
        var changes: [OwnedProxyChange] = []
        for (id, record) in saved {
            guard let before = current[id] else { continue }
            let plan = try ownershipRestorePlan(before, record)
            if plan.restoredGroups > 0 { changes.append(OwnedProxyChange(id: id, before: before, after: plan.next)) }
        }
        if !changes.isEmpty { try apply(resource, changes) }
        // A successful commit is provisional. Only a fresh observed original can release ownership.
        let observed = try readback()
        let pending = try unresolvedOwnership(saved, observed)
        var unknownPAC = false
        for (id, record) in pending {
            if let actual = observed[id] {
                let plan = try ownershipRestorePlan(actual, record)
                unknownPAC = unknownPAC || plan.unknownPACIdentity
            }
        }
        try finish(previous, pending, unknownPAC)
    }
}
func observedProxySettings(_ prefs: SCPreferences) throws -> [String: Fields] {
    var result: [String: Fields] = [:]
    for (id, service) in try allServices(prefs) {
        if let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) {
            result[id] = SCNetworkProtocolGetConfiguration(proto) as? Fields ?? [:]
        }
    }
    return result
}
func restoreProxies() throws {
    try verifyOwnedRestore(
        withLock: { body in try withTransactionLock(body) },
        load: {
            let previous = try readImage(snapshot)
            if !previous.exists { return (previous, [:]) }
            guard let saved = try PropertyListSerialization.propertyList(from: previous.bytes, format: nil) as? SavedProxies else {
                throw Failure("Повреждён снимок владения прокси", code: "invalid_journal", stage: "restore_ownership")
            }
            return (previous, saved)
        },
        read: { (prefs: SCPreferences) in try observedProxySettings(prefs) },
        apply: { prefs, planned in
            let services = try allServices(prefs)
            var changes: [ProxyChange] = []
            for plan in planned {
                guard let service = services[plan.id],
                      let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) else {
                    throw Failure("Сетевая служба изменилась во время восстановления", code: "external_change", stage: "restore_set")
                }
                changes.append((proto: proto, before: plan.before, after: plan.after))
            }
            if !commitProxyChanges(prefs, changes) {
                _ = rollbackProxyChanges(prefs, changes)
                throw Failure("Не удалось восстановить прокси", code: "native_error", stage: "restore_commit")
            }
        },
        readback: { try observedProxySettings(preferences(write: false)) },
        finish: { previous, pending, unknown in try finishOwnershipRestore(previous, pending: pending, unknownPAC: unknown) }
    )
}
func globalProxyMatches(_ prefs: SCPreferences, _ mode: String, _ port: Int) throws -> Bool {
    let selected = try globalProxyServices(prefs)
    guard !selected.isEmpty else { return false }
    return selected.allSatisfy {
        let actual = config($0, kSCNetworkProtocolTypeProxies)
        let expected = desiredProxy(actual, mode, port)
        return proxyKinds.allSatisfy { kind in
            let enabled = expected[kind + "Enable"] as? Int == 1
            return (actual[kind + "Enable"] as? Int == 1) == enabled &&
                (!enabled || (actual[kind + "Proxy"] as? String == local && actual[kind + "Port"] as? Int == port))
        } && actual["ProxyAutoConfigEnable"] as? Int != 1 && actual["ProxyAutoDiscoveryEnable"] as? Int != 1
    }
}
let transactionSchema = "bez.proxy-transaction.v1"
let transitionPath = snapshot.deletingLastPathComponent().appendingPathComponent("proxy-global-transition.plist")
struct TransactionRequest {
    var requestId: String
    var journal: URL
}
var currentTransaction: TransactionRequest?
var transactionStage = "arguments"
struct OwnershipImage: Equatable {
    var exists: Bool
    var bytes: Data
    var plist: Fields { ["exists": exists, "bytes": bytes] }
}
struct ProxyTransaction {
    var requestId: String
    var mode: String
    var port: Int
    var records: [String: [String: Fields]]
    var previousOwnership: OwnershipImage
    var appliedOwnership: OwnershipImage
    var plist: Fields {
        ["schema": transactionSchema, "requestId": requestId, "uid": Int(getuid()),
         "mode": mode, "port": port, "services": records,
         "previousOwnership": previousOwnership.plist, "appliedOwnership": appliedOwnership.plist]
    }
}
func statEntry(_ path: String) throws -> stat? {
    var value = stat()
    if lstat(path, &value) == 0 { return value }
    if errno == ENOENT { return nil }
    throw Failure("Не удалось проверить файл транзакции", code: "io_error", stage: "journal", nativeCode: Int(errno))
}
func safeDirectory(_ directory: URL) throws {
    guard directory.standardizedFileURL.path == directory.path,
          directory.resolvingSymlinksInPath().path == directory.path,
          let info = try statEntry(directory.path), info.st_uid == getuid(),
          info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o022 == 0 else {
        throw Failure("Небезопасный каталог транзакции", code: "unsafe_path", stage: "journal")
    }
}
func readImage(_ url: URL, privateMode: Bool = false) throws -> OwnershipImage {
    try safeDirectory(url.deletingLastPathComponent())
    guard let info = try statEntry(url.path) else { return OwnershipImage(exists: false, bytes: Data()) }
    guard info.st_uid == getuid(), info.st_mode & S_IFMT == S_IFREG,
          info.st_mode & (privateMode ? 0o077 : 0o022) == 0, info.st_size >= 0, info.st_size <= 1048576 else {
        throw Failure("Небезопасный файл транзакции", code: "unsafe_path", stage: "journal")
    }
    let descriptor = open(url.path, O_RDONLY | O_NOFOLLOW)
    guard descriptor >= 0 else { throw Failure("Не удалось прочитать файл транзакции", code: "io_error", stage: "journal", nativeCode: Int(errno)) }
    defer { close(descriptor) }
    var opened = stat()
    guard fstat(descriptor, &opened) == 0, opened.st_dev == info.st_dev, opened.st_ino == info.st_ino else {
        throw Failure("Файл транзакции изменён извне", code: "external_change", stage: "journal")
    }
    var bytes = Data(), buffer = [UInt8](repeating: 0, count: 8192)
    while true {
        let count = read(descriptor, &buffer, buffer.count)
        if count == 0 { break }
        if count < 0 {
            if errno == EINTR { continue }
            throw Failure("Не удалось прочитать файл транзакции", code: "io_error", stage: "journal", nativeCode: Int(errno))
        }
        bytes.append(contentsOf: buffer.prefix(count))
        guard bytes.count <= 1048576 else { throw Failure("Слишком большой файл транзакции", code: "invalid_journal", stage: "journal") }
    }
    var final = stat()
    guard fstat(descriptor, &final) == 0, let current = try statEntry(url.path),
          current.st_dev == opened.st_dev, current.st_ino == opened.st_ino,
          final.st_size == opened.st_size, Int64(bytes.count) == final.st_size,
          final.st_mtimespec.tv_sec == opened.st_mtimespec.tv_sec,
          final.st_mtimespec.tv_nsec == opened.st_mtimespec.tv_nsec else {
        throw Failure("Файл транзакции изменён во время чтения", code: "external_change", stage: "journal")
    }
    return OwnershipImage(exists: true, bytes: bytes)
}
func atomicPrivateWrite(_ data: Data, to url: URL, exclusive: Bool = false) throws {
    guard data.count <= 1048576 else { throw Failure("Слишком большой журнал транзакции", code: "invalid_journal", stage: "journal") }
    let parent = url.deletingLastPathComponent()
    try safeDirectory(parent)
    if let existing = try statEntry(url.path) {
        guard !exclusive, existing.st_uid == getuid(), existing.st_mode & S_IFMT == S_IFREG, existing.st_mode & 0o022 == 0 else {
            throw Failure("Файл транзакции уже существует или небезопасен", code: exclusive ? "journal_exists" : "unsafe_path", stage: "journal")
        }
    }
    let temporary = parent.appendingPathComponent(".bez-proxy-" + UUID().uuidString)
    let descriptor = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard descriptor >= 0 else { throw Failure("Не удалось сохранить транзакцию", code: "io_error", stage: "journal", nativeCode: Int(errno)) }
    defer { close(descriptor); _ = unlink(temporary.path) }
    try data.withUnsafeBytes { bytes in
        var written = 0
        while written < bytes.count {
            let count = Darwin.write(descriptor, bytes.baseAddress!.advanced(by: written), bytes.count - written)
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw Failure("Не удалось сохранить транзакцию", code: "io_error", stage: "journal", nativeCode: Int(errno)) }
            written += count
        }
    }
    guard fsync(descriptor) == 0 else { throw Failure("Не удалось синхронизировать транзакцию", code: "io_error", stage: "journal", nativeCode: Int(errno)) }
    let published = exclusive ? link(temporary.path, url.path) : rename(temporary.path, url.path)
    guard published == 0 else {
        throw Failure("Не удалось опубликовать транзакцию", code: errno == EEXIST ? "journal_exists" : "io_error", stage: "journal", nativeCode: Int(errno))
    }
    let directory = open(parent.path, O_RDONLY | O_NOFOLLOW)
    if directory >= 0 { _ = fsync(directory); close(directory) }
}
func ownershipCAS(_ url: URL, expected: [OwnershipImage], replacement: OwnershipImage) throws -> Bool {
    let current = try readImage(url)
    if current == replacement { return true }
    guard expected.contains(current) else { return false }
    if replacement.exists { try atomicPrivateWrite(replacement.bytes, to: url) }
    else if current.exists {
        guard unlink(url.path) == 0 else { throw Failure("Не удалось вернуть снимок прокси", code: "io_error", stage: "ownership", nativeCode: Int(errno)) }
    }
    return true
}
func ownershipData(_ saved: SavedProxies) throws -> OwnershipImage {
    if saved.isEmpty { return OwnershipImage(exists: false, bytes: Data()) }
    return OwnershipImage(exists: true, bytes: try PropertyListSerialization.data(fromPropertyList: saved, format: .binary, options: 0))
}
func decodedOwnership(_ value: Any?) throws -> OwnershipImage {
    guard let row = value as? Fields, let exists = row["exists"] as? Bool, let bytes = row["bytes"] as? Data,
          exists || bytes.isEmpty, bytes.count <= 1048576 else {
        throw Failure("Повреждён снимок владения прокси", code: "invalid_journal", stage: "journal")
    }
    if exists, (try? PropertyListSerialization.propertyList(from: bytes, format: nil) as? SavedProxies) == nil {
        throw Failure("Повреждён снимок владения прокси", code: "invalid_journal", stage: "journal")
    }
    return OwnershipImage(exists: exists, bytes: bytes)
}
func decodeTransaction(_ data: Data, requestId: String) throws -> ProxyTransaction {
    guard let row = try PropertyListSerialization.propertyList(from: data, format: nil) as? Fields,
          row["schema"] as? String == transactionSchema, row["requestId"] as? String == requestId,
          row["uid"] as? Int == Int(getuid()), let mode = row["mode"] as? String, ["http", "socks"].contains(mode),
          let port = row["port"] as? Int, (1...65535).contains(port),
          let records = row["services"] as? [String: [String: Fields]], !records.isEmpty, records.count <= 256,
          records.values.allSatisfy({ record in
              guard let before = record["before"], let applied = record["applied"] else { return false }
              return Set(before.keys).isSubset(of: proxyKeys) && Set(applied.keys).isSubset(of: proxyKeys)
          }) else {
        throw Failure("Транзакция не соответствует запросу", code: "invalid_journal", stage: "journal")
    }
    return ProxyTransaction(requestId: requestId, mode: mode, port: port, records: records,
                            previousOwnership: try decodedOwnership(row["previousOwnership"]),
                            appliedOwnership: try decodedOwnership(row["appliedOwnership"]))
}
func loadTransaction(_ request: TransactionRequest) throws -> ProxyTransaction {
    let image = try readImage(request.journal, privateMode: true)
    guard image.exists else { throw Failure("Журнал транзакции отсутствует", code: "journal_missing", stage: "journal") }
    return try decodeTransaction(image.bytes, requestId: request.requestId)
}
func persistThenApply(_ transaction: ProxyTransaction, journal: URL, ownership: URL = snapshot,
                      apply: () throws -> Void) throws {
    let data = try PropertyListSerialization.data(fromPropertyList: transaction.plist, format: .binary, options: 0)
    try atomicPrivateWrite(data, to: journal, exclusive: true)
    guard try ownershipCAS(ownership, expected: [transaction.previousOwnership], replacement: transaction.appliedOwnership) else {
        throw Failure("Снимок прокси изменён извне", code: "external_change", stage: "ownership")
    }
    try apply()
}
struct ProxyRollbackPlan {
    var next: Fields
    var changes: Int
    var remainingOwnedGroups: Int
    var skippedForeignGroups: Int
    var beforeMatches: Bool
    var appliedMatches: Bool
}
func transactionRollbackPlan(_ current: Fields, _ record: [String: Fields]) throws -> ProxyRollbackPlan {
    guard let before = record["before"], let applied = record["applied"] else {
        throw Failure("Повреждён журнал прокси", code: "invalid_journal", stage: "journal")
    }
    var next = current, changes = 0, remaining = 0, foreign = 0
    var beforeMatches = true, appliedMatches = true
    for keys in proxyGroups {
        let isBefore = groupEquals(current, before, keys), isApplied = groupEquals(current, applied, keys)
        beforeMatches = beforeMatches && isBefore; appliedMatches = appliedMatches && isApplied
        if isBefore { continue }
        if isApplied {
            remaining += 1; changes += 1
            for key in keys { next[key] = before[key] }
        } else { foreign += 1 }
    }
    return ProxyRollbackPlan(next: next, changes: changes, remainingOwnedGroups: remaining,
                             skippedForeignGroups: foreign, beforeMatches: beforeMatches, appliedMatches: appliedMatches)
}
func transactionResult(_ request: TransactionRequest, ok: Bool, code: String, stage: String,
                       state: String, verified: Bool, remaining: Int = 0, foreign: Int = 0,
                       nativeCode: Int? = nil) -> Fields {
    var result: Fields = ["schema": transactionSchema, "requestId": request.requestId, "ok": ok,
                          "code": code, "stage": stage, "state": state, "verified": verified,
                          "remainingOwnedGroups": remaining, "skippedForeignGroups": foreign]
    if let nativeCode = nativeCode { result["nativeCode"] = nativeCode }
    return result
}
func emitTransaction(_ value: Fields) throws {
    var bytes = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
    bytes.append(10); FileHandle.standardOutput.write(bytes)
}
func transactionRequest(_ args: [String]) throws -> TransactionRequest? {
    guard let action = args.first else { return nil }
    let transactional = ["proxy-global-rollback", "proxy-global-verify"].contains(action) ||
        (action == "proxy-global" && args.count > 3)
    if !transactional { return nil }
    let start = action == "proxy-global" ? 3 : 1
    guard args.count >= start, (args.count - start) % 2 == 0 else {
        throw Failure("Некорректные аргументы транзакции", code: "invalid_request", stage: "arguments")
    }
    var options: [String: String] = [:]
    for index in stride(from: start, to: args.count, by: 2) {
        let key = args[index]
        guard ["--journal", "--request-id", "--expect"].contains(key), options[key] == nil else {
            throw Failure("Некорректные аргументы транзакции", code: "invalid_request", stage: "arguments")
        }
        options[key] = args[index + 1]
    }
    guard let path = options["--journal"], path == transitionPath.path,
          URL(fileURLWithPath: path).resolvingSymlinksInPath().path == path,
          let requestId = options["--request-id"], UUID(uuidString: requestId) != nil,
          action == "proxy-global-verify" ? ["applied", "restored"].contains(options["--expect"] ?? "") : options["--expect"] == nil else {
        throw Failure("Некорректный путь или идентификатор транзакции", code: "invalid_request", stage: "arguments")
    }
    try safeDirectory(transitionPath.deletingLastPathComponent())
    return TransactionRequest(requestId: requestId, journal: transitionPath)
}
func withJournalMutationLock<T>(_ body: () throws -> T) throws -> T {
    let path = transitionPath.deletingLastPathComponent().appendingPathComponent("proxy-global-transition.lock")
    try safeDirectory(path.deletingLastPathComponent())
    let descriptor = open(path.path, O_CREAT | O_RDWR | O_NOFOLLOW, 0o600)
    guard descriptor >= 0 else { throw Failure("Не удалось открыть блокировку транзакции", code: "io_error", stage: "journal_lock", nativeCode: Int(errno)) }
    defer { close(descriptor) }
    var info = stat()
    guard fstat(descriptor, &info) == 0, info.st_uid == getuid(), info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o077 == 0 else {
        throw Failure("Небезопасная блокировка транзакции", code: "unsafe_path", stage: "journal_lock")
    }
    guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
        throw Failure("Другая операция прокси ещё выполняется", code: "busy", stage: "journal_lock", nativeCode: Int(errno))
    }
    defer { flock(descriptor, LOCK_UN) }
    return try body()
}

func commitTransactionChanges(_ prefs: SCPreferences, _ changes: [ProxyChange], stage: String) throws {
    for change in changes {
        guard SCNetworkProtocolSetConfiguration(change.proto, change.after as CFDictionary) else {
            throw scFailure("macOS не применила настройки прокси", stage: stage + "_set")
        }
    }
    guard SCPreferencesCommitChanges(prefs) else { throw scFailure("macOS не сохранила настройки прокси", stage: stage + "_commit") }
    guard SCPreferencesApplyChanges(prefs) else { throw scFailure("macOS не активировала настройки прокси", stage: stage + "_apply") }
}
func withTransactionLock<T>(_ body: (SCPreferences) throws -> T) throws -> T {
    transactionStage = "write_preferences"
    let prefs = try preferences(write: true)
    transactionStage = "lock"
    guard SCPreferencesLock(prefs, false) else { throw scFailure("Настройки сети сейчас недоступны", stage: "lock") }
    defer { SCPreferencesUnlock(prefs) }
    // Refresh any cached values only after locking, before a mutation is staged.
    SCPreferencesSynchronize(prefs)
    return try body(prefs)
}
func allServices(_ prefs: SCPreferences) throws -> [String: SCNetworkService] {
    guard let all = SCNetworkServiceCopyAll(prefs) as? [SCNetworkService] else {
        throw scFailure("Не удалось прочитать сетевые службы", stage: "read_services")
    }
    var result: [String: SCNetworkService] = [:]
    for service in all {
        if let id = SCNetworkServiceGetServiceID(service) as String? { result[id] = service }
    }
    return result
}
struct TransactionObservation {
    var changes: [ProxyChange] = []
    var remaining = 0
    var foreign = 0
    var missing = 0
    var beforeMatches = true
    var appliedMatches = true
}
func observeTransaction(_ transaction: ProxyTransaction, _ prefs: SCPreferences) throws -> TransactionObservation {
    let all = try allServices(prefs)
    var result = TransactionObservation()
    for (id, record) in transaction.records {
        guard let service = all[id], let proto = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies) else {
            result.missing += 1; result.beforeMatches = false; result.appliedMatches = false; continue
        }
        let before = SCNetworkProtocolGetConfiguration(proto) as? Fields ?? [:]
        let plan = try transactionRollbackPlan(before, record)
        result.remaining += plan.remainingOwnedGroups; result.foreign += plan.skippedForeignGroups
        result.beforeMatches = result.beforeMatches && plan.beforeMatches
        result.appliedMatches = result.appliedMatches && plan.appliedMatches
        if plan.changes > 0 { result.changes.append((proto: proto, before: before, after: plan.next)) }
    }
    return result
}
func verifyTransaction(_ request: TransactionRequest, _ transaction: ProxyTransaction, expect: String) throws -> Fields {
    transactionStage = "verify_" + expect
    let observed = try observeTransaction(transaction, preferences(write: false))
    let ownership = try readImage(snapshot)
    let target = expect == "applied" ? transaction.appliedOwnership : transaction.previousOwnership
    let matches = expect == "applied" ? observed.appliedMatches : observed.beforeMatches
    let verified = observed.missing == 0 && matches && ownership == target
    let ownershipForeign = ownership != transaction.previousOwnership && ownership != transaction.appliedOwnership
    let external = observed.foreign > 0 || ownershipForeign
    var result = transactionResult(request, ok: verified, code: verified ? "ok" : (external ? "external_change" : "verification_failed"),
                                   stage: transactionStage, state: verified ? expect : (external ? "external_change" : "unverified"),
                                   verified: verified, remaining: observed.remaining, foreign: observed.foreign)
    result["ownershipMatches"] = ownership == target; result["missingServices"] = observed.missing
    return result
}
func applyTransaction(_ request: TransactionRequest, mode: String, port: Int) throws -> Fields {
    guard !(try readImage(request.journal, privateMode: true)).exists else {
        throw Failure("Сначала завершите предыдущую транзакцию", code: "journal_exists", stage: "journal")
    }
    try withTransactionLock { prefs in
        transactionStage = "plan"
        let previous = try readImage(snapshot)
        let saved: SavedProxies
        if previous.exists {
            guard let parsed = try PropertyListSerialization.propertyList(from: previous.bytes, format: nil) as? SavedProxies else {
                throw Failure("Повреждён снимок прокси", code: "invalid_ownership", stage: "ownership")
            }
            saved = parsed
        } else { saved = [:] }
        let prepared = try prepareProxySettings(globalProxyServices(prefs), mode, port, previous: saved)
        let transaction = ProxyTransaction(requestId: request.requestId, mode: mode, port: port, records: prepared.records,
                                           previousOwnership: previous, appliedOwnership: try ownershipData(prepared.saved))
        transactionStage = "journal"
        // Journal and exact applied ownership are durable before the first SC mutation.
        try persistThenApply(transaction, journal: request.journal) {
            transactionStage = "apply"
            try commitTransactionChanges(prefs, prepared.changes, stage: "apply")
        }
    }
    // The parent performs a separate bounded read-only verify before accepting success.
    return transactionResult(request, ok: true, code: "ok", stage: "apply",
                             state: "pending_verification", verified: false)
}
func rollbackTransaction(_ request: TransactionRequest, _ transaction: ProxyTransaction) throws -> Fields {
    transactionStage = "rollback_plan"
    let observed = try observeTransaction(transaction, preferences(write: false))
    if !observed.changes.isEmpty {
        try withTransactionLock { prefs in
            // A fresh comparison under the lock preserves edits made after the first read.
            let current = try observeTransaction(transaction, prefs)
            if !current.changes.isEmpty {
                transactionStage = "rollback"
                try commitTransactionChanges(prefs, current.changes, stage: "rollback")
            }
        }
    }
    transactionStage = "rollback_ownership"
    _ = try ownershipCAS(snapshot, expected: [transaction.appliedOwnership, transaction.previousOwnership],
                         replacement: transaction.previousOwnership)
    return try verifyTransaction(request, transaction, expect: "restored")
}
func runTransaction(_ args: [String], _ request: TransactionRequest) throws -> Fields {
    let action = args[0]
    if action == "proxy-global" {
        guard ["http", "socks"].contains(args[1]), let port = Int(args[2]), (1...65535).contains(port) else {
            throw Failure("Некорректный прокси", code: "invalid_request", stage: "arguments")
        }
        return try withJournalMutationLock { try applyTransaction(request, mode: args[1], port: port) }
    }
    transactionStage = "journal"
    if action == "proxy-global-rollback" {
        return try withJournalMutationLock { try rollbackTransaction(request, loadTransaction(request)) }
    }
    let transaction = try loadTransaction(request)
    guard action == "proxy-global-verify", let index = args.firstIndex(of: "--expect"), args.count > index + 1 else {
        throw Failure("Некорректная проверка транзакции", code: "invalid_request", stage: "arguments")
    }
    return try verifyTransaction(request, transaction, expect: args[index + 1])
}

func main(_ args: [String]) throws {
    if let request = try transactionRequest(args) {
        currentTransaction = request
        let result = try runTransaction(args, request)
        try emitTransaction(result)
        if result["ok"] as? Bool != true { exit(1) }
        return
    }
    guard let action = args.first else { throw Failure("Не задано действие") }
    if action == "restore-proxies" { try restoreProxies(); return }
    let prefs = try preferences(write: action != "list" && action != "proxy-global-status")
    if action == "list" {
        let primary = Set(["IPv4", "IPv6"].compactMap { state("State:/Network/Global/" + $0)["PrimaryService"] as? String })
        let rows = try services(prefs).map { describe($0, primary) }.sorted {
            let a = $0["primary"] as? Bool == true, b = $1["primary"] as? Bool == true
            if a != b { return a }
            let ca = $0["connected"] as? Bool == true, cb = $1["connected"] as? Bool == true
            if ca != cb { return ca }
            return ($0["name"] as! String).localizedStandardCompare($1["name"] as! String) == .orderedAscending
        }
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: rows))
        return
    }
    if action == "proxy-global-status" {
        guard args.count == 3, ["http","socks"].contains(args[1]), let port = Int(args[2]), (1...65535).contains(port) else {
            throw Failure("Некорректный прокси")
        }
        if !(try globalProxyMatches(prefs, args[1], port)) { exit(1) }
        return
    }
    guard SCPreferencesLock(prefs, true) else {
        throw Failure("macOS не разрешила изменить настройки сети")
    }
    defer { SCPreferencesUnlock(prefs) }
    if action == "proxy-global" {
        guard args.count == 3, ["http","socks"].contains(args[1]), let port = Int(args[2]), (1...65535).contains(port) else {
            throw Failure("Некорректный прокси")
        }
        try applyProxySettings(prefs, globalProxyServices(prefs), args[1], port)
        return
    }
    guard args.count >= 3, ["proxy", "dns"].contains(action) else { throw Failure("Неизвестная настройка") }
    guard let service = try services(prefs).first(where: { SCNetworkServiceGetServiceID($0) as String? == args[1] }),
          SCNetworkServiceGetEnabled(service),
          let interface = SCNetworkServiceGetInterface(service), SCNetworkInterfaceGetInterfaceType(interface) as String? != "VPN",
          let proto = SCNetworkServiceCopyProtocol(service, action == "proxy" ? kSCNetworkProtocolTypeProxies : kSCNetworkProtocolTypeDNS) else {
        throw Failure("Служба недоступна в текущем сетевом размещении Mac")
    }
    if action == "proxy" {
        guard ["http","socks","off"].contains(args[2]), args.count == 4, let port = Int(args[3]), (1...65535).contains(port) else {
            throw Failure("Некорректный прокси")
        }
        try applyProxySettings(prefs, [service], args[2], port)
        return
    }
    let before = SCNetworkProtocolGetConfiguration(proto) as? Fields ?? [:]
    var next = before
    if args[2] == "auto" { next.removeValue(forKey: "ServerAddresses") }
    else if args[2] == "custom" && args.count > 3 { next["ServerAddresses"] = Array(args.dropFirst(3)) }
    else { throw Failure("Некорректный DNS") }
    next.removeValue(forKey: "ServerPort")
    let changes: [ProxyChange] = [(proto: proto, before: before, after: next)]
    if !commitProxyChanges(prefs, changes) {
        _ = rollbackProxyChanges(prefs, changes)
        throw Failure("macOS не применила настройки DNS")
    }
}
#if BEZ_NETWORK_FIXTURES
func fixtureCheck(_ condition: @autoclosure () throws -> Bool, line: UInt = #line) throws {
    guard try condition() else { throw Failure("Native fixture failed at line \(line)") }
}
func nativeTransactionFixtures() throws {
    let baseline: Fields = ["HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0,
                            "ProxyAutoConfigEnable": 1, "ProxyAutoConfigURLString": "https://foreign.invalid/pac"]
    let before = desiredProxy(baseline, "http", 28109), applied = desiredProxy(before, "socks", 28108)
    let record = ["before": proxyGroup(before, proxyKeys), "applied": proxyGroup(applied, proxyKeys)]
    let plan = try transactionRollbackPlan(applied, record)
    try fixtureCheck(NSDictionary(dictionary: proxyGroup(plan.next, proxyKeys)).isEqual(to: proxyGroup(before, proxyKeys)))
    try fixtureCheck(plan.next["HTTPEnable"] as? Int == 1 && plan.next["HTTPPort"] as? Int == 28109)
    try fixtureCheck(plan.next["SOCKSEnable"] as? Int == 0 && plan.changes > 0)
    try fixtureCheck(!NSDictionary(dictionary: proxyGroup(plan.next, proxyKeys)).isEqual(to: proxyGroup(baseline, proxyKeys)))
    // A PAC URL edit changes the whole ownership group, even while PAC is disabled.
    let pacApplied = desiredProxy(baseline, "http", 28109)
    let pacRecord = ["before": proxyGroup(baseline, proxyKeys), "applied": proxyGroup(pacApplied, proxyKeys)]
    let pacNormal = try transactionRollbackPlan(pacApplied, pacRecord)
    try fixtureCheck(pacNormal.next["ProxyAutoConfigEnable"] as? Int == 1 &&
                     pacNormal.next["ProxyAutoConfigURLString"] as? String == baseline["ProxyAutoConfigURLString"] as? String)
    var pacForeign = pacApplied
    pacForeign["ProxyAutoConfigURLString"] = "https://changed.invalid/pac"
    let pacExternal = try transactionRollbackPlan(pacForeign, pacRecord)
    guard pacExternal.next["ProxyAutoConfigEnable"] as? Int == 0,
          pacExternal.next["ProxyAutoConfigURLString"] as? String == "https://changed.invalid/pac",
          pacExternal.skippedForeignGroups == 1, !pacExternal.beforeMatches else {
        throw Failure("Regression: changed PAC URL was treated as an owned enable flag")
    }
    // Older snapshots did not capture the PAC URL. Never infer that missing identity.
    let legacyKeys = proxyKeys.subtracting(["ProxyAutoConfigURLString"])
    let legacyRecord = ["original": proxyGroup(baseline, legacyKeys), "applied": proxyGroup(pacApplied, legacyKeys)]
    let legacyPlan = try ownershipRestorePlan(pacApplied, legacyRecord)
    guard !legacyPlan.verified, legacyPlan.unknownPACIdentity,
          legacyPlan.skippedForeignGroups == 1,
          legacyPlan.next["ProxyAutoConfigEnable"] as? Int == 0,
          legacyPlan.next["ProxyAutoConfigURLString"] as? String == baseline["ProxyAutoConfigURLString"] as? String else {
        throw Failure("Regression: legacy PAC identity was inferred or reported fully restored")
    }
    try fixtureCheck(legacyPlan.next["HTTPEnable"] as? Int == 0)
    let knownRecord = ["original": proxyGroup(baseline, proxyKeys), "applied": proxyGroup(pacApplied, proxyKeys)]
    let knownPlan = try ownershipRestorePlan(pacApplied, knownRecord)
    try fixtureCheck(knownPlan.verified && knownPlan.next["ProxyAutoConfigEnable"] as? Int == 1)
    let alreadyRestored = try ownershipRestorePlan(baseline, knownRecord)
    try fixtureCheck(alreadyRestored.verified && alreadyRestored.restoredGroups == 0)
    let externallyEdited = try ownershipRestorePlan(pacForeign, knownRecord)
    try fixtureCheck(!externallyEdited.verified && externallyEdited.next["ProxyAutoConfigEnable"] as? Int == 0)
    var foreign = applied
    foreign["SOCKSProxy"] = "192.0.2.50"; foreign["ProxyAutoConfigURLString"] = "https://changed.invalid/pac"
    let partial = try transactionRollbackPlan(foreign, record)
    try fixtureCheck(partial.skippedForeignGroups == 2 && partial.next["SOCKSProxy"] as? String == "192.0.2.50")
    try fixtureCheck(partial.next["ProxyAutoConfigURLString"] as? String == "https://changed.invalid/pac")
    try fixtureCheck(partial.next["HTTPEnable"] as? Int == 1 && !partial.beforeMatches)
    let stable = try transactionRollbackPlan(before, record)
    try fixtureCheck(stable.changes == 0 && stable.beforeMatches)

    let directory = URL(fileURLWithPath: CommandLine.arguments[0]).resolvingSymlinksInPath().deletingLastPathComponent().appendingPathComponent("bez-proxy-fixtures-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let owner = directory.appendingPathComponent("ownership.plist"), journal = directory.appendingPathComponent("transaction.plist")
    let legacyOwnership = try ownershipData(["service": legacyRecord])
    let legacyOwner = directory.appendingPathComponent("legacy-ownership.plist")
    try atomicPrivateWrite(legacyOwnership.bytes, to: legacyOwner)
    var legacyReported = false
    do {
        try finishOwnershipRestore(legacyOwnership, pending: ["service": legacyRecord], unknownPAC: true, ownership: legacyOwner)
    } catch {
        legacyReported = (error as? Failure)?.code == "external_change"
    }
    guard legacyReported, try readImage(legacyOwner).exists else {
        throw Failure("Regression: unresolved legacy ownership was deleted or reported successful")
    }
    let previous = try ownershipData(["service": ["original": proxyGroup(baseline, proxyKeys), "applied": proxyGroup(before, proxyKeys)]])
    let next = try ownershipData(["service": ["original": proxyGroup(baseline, proxyKeys), "applied": proxyGroup(applied, proxyKeys)]])
    try atomicPrivateWrite(previous.bytes, to: owner)
    let requestId = UUID().uuidString
    let transaction = ProxyTransaction(requestId: requestId, mode: "socks", port: 28108, records: ["service": record],
                                       previousOwnership: previous, appliedOwnership: next)
    var admitted = false, interrupted = false
    do {
        try persistThenApply(transaction, journal: journal, ownership: owner) {
            let persisted = try decodeTransaction(Data(contentsOf: journal), requestId: requestId)
            try fixtureCheck(persisted.previousOwnership == previous && persisted.appliedOwnership == next)
            try fixtureCheck(try readImage(owner) == next)
            try fixtureCheck((try statEntry(journal.path))!.st_mode & 0o077 == 0)
            admitted = true
            throw Failure("fixture interruption")
        }
    } catch { interrupted = true }
    try fixtureCheck(admitted && interrupted && FileManager.default.fileExists(atPath: journal.path))
    try fixtureCheck(try ownershipCAS(owner, expected: [next, previous], replacement: previous))
    try fixtureCheck(try readImage(owner) == previous)
    var wrongRequestRejected = false
    do { _ = try decodeTransaction(Data(contentsOf: journal), requestId: UUID().uuidString) }
    catch { wrongRequestRejected = (error as? Failure)?.code == "invalid_journal" }
    try fixtureCheck(wrongRequestRejected)

    let external = try ownershipData(["foreign": ["original": [:], "applied": ["HTTPEnable": 0]]])
    try atomicPrivateWrite(external.bytes, to: owner)
    try fixtureCheck(!(try ownershipCAS(owner, expected: [next, previous], replacement: previous)))
    try fixtureCheck(try readImage(owner) == external)
    let absent = OwnershipImage(exists: false, bytes: Data())
    let temporaryOwner = directory.appendingPathComponent("previously-absent.plist")
    try fixtureCheck(try ownershipCAS(temporaryOwner, expected: [absent], replacement: next))
    try fixtureCheck(try ownershipCAS(temporaryOwner, expected: [next], replacement: absent))
    try fixtureCheck(!(try readImage(temporaryOwner)).exists)
    let linkPath = directory.appendingPathComponent("unsafe.plist")
    try FileManager.default.createSymbolicLink(at: linkPath, withDestinationURL: owner)
    var rejectedLink = false
    do { _ = try readImage(linkPath, privateMode: true) }
    catch { rejectedLink = (error as? Failure)?.code == "unsafe_path" }
    try fixtureCheck(rejectedLink && (try readImage(owner)) == external)

    // The production coordinator must finalize from observed state, while still under the same lock.
    let restoreOwner = directory.appendingPathComponent("readback-ownership.plist")
    let savedRestore: SavedProxies = ["service": knownRecord]
    let restoreImage = try ownershipData(savedRestore)
    var lockHeld = false, visible = pacApplied, commits = 0, readbacks = 0
    func restoreFixture(_ latest: Fields, applyEffect: Bool, missingReadback: Bool = false, editOwnership: Bool = false) throws {
        visible = pacApplied; commits = 0; readbacks = 0
        try verifyOwnedRestore(
            withLock: { body in
                lockHeld = true; visible = latest // An external edit arrived before the lock was acquired.
                defer { lockHeld = false }
                try body(1)
            },
            load: { try fixtureCheck(lockHeld); return (try readImage(restoreOwner), savedRestore) },
            read: { (_: Int) in try fixtureCheck(lockHeld); return ["service": visible] },
            apply: { _, changes in
                try fixtureCheck(lockHeld); commits += 1
                if applyEffect, let change = changes.first { visible = change.after }
            },
            readback: {
                try fixtureCheck(lockHeld); readbacks += 1
                if editOwnership { try atomicPrivateWrite(external.bytes, to: restoreOwner) }
                return missingReadback ? [:] : ["service": visible]
            },
            finish: { previous, pending, unknown in
                try fixtureCheck(lockHeld)
                try finishOwnershipRestore(previous, pending: pending, unknownPAC: unknown, ownership: restoreOwner)
            }
        )
    }
    try atomicPrivateWrite(restoreImage.bytes, to: restoreOwner)
    var unappliedRejected = false
    do { try restoreFixture(pacApplied, applyEffect: false) }
    catch { unappliedRejected = (error as? Failure)?.code == "external_change" }
    guard unappliedRejected, commits == 1, readbacks == 1, try readImage(restoreOwner).exists else {
        throw Failure("Regression: commit success without observed restoration deleted ownership")
    }
    try atomicPrivateWrite(restoreImage.bytes, to: restoreOwner)
    try restoreFixture(pacApplied, applyEffect: true)
    try fixtureCheck(commits == 1 && readbacks == 1 && !(try readImage(restoreOwner)).exists)
    var lockedForeign = pacApplied
    lockedForeign["HTTPProxy"] = "192.0.2.99"; lockedForeign["ProxyAutoConfigURLString"] = "https://changed.invalid/pac"
    try atomicPrivateWrite(restoreImage.bytes, to: restoreOwner)
    var foreignRejected = false
    do { try restoreFixture(lockedForeign, applyEffect: true) }
    catch { foreignRejected = (error as? Failure)?.code == "external_change" }
    try fixtureCheck(foreignRejected && commits == 1 && readbacks == 1 && !lockHeld)
    try fixtureCheck(visible["HTTPProxy"] as? String == "192.0.2.99" &&
                     visible["ProxyAutoConfigEnable"] as? Int == 0 &&
                     visible["ProxyAutoConfigURLString"] as? String == "https://changed.invalid/pac")
    try fixtureCheck(try readImage(restoreOwner).exists)
    try atomicPrivateWrite(restoreImage.bytes, to: restoreOwner)
    var missingRejected = false
    do { try restoreFixture(pacApplied, applyEffect: true, missingReadback: true) }
    catch { missingRejected = (error as? Failure)?.code == "external_change" }
    try fixtureCheck(missingRejected && (try readImage(restoreOwner)).exists)
    try atomicPrivateWrite(restoreImage.bytes, to: restoreOwner)
    var ownerRaceRejected = false
    do { try restoreFixture(pacApplied, applyEffect: true, editOwnership: true) }
    catch { ownerRaceRejected = (error as? Failure)?.code == "external_change" }
    try fixtureCheck(ownerRaceRejected && (try readImage(restoreOwner)) == external)
    try fixtureCheck(scFailure("fixture", stage: "set", status: Int32(kSCStatusAccessError)).code == "permission_denied")
    try fixtureCheck(scFailure("fixture", stage: "set", status: Int32(kSCStatusFailed)).code != "permission_denied")
    try fixtureCheck(authorizationFailure(errAuthorizationDenied).code == "permission_denied")
    try fixtureCheck(authorizationFailure(errAuthorizationCanceled).code != "permission_denied")
    let report: Fields = ["ok": true, "cases": 23, "networkMutations": 0, "clientProcessStops": 0]
    FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: report, options: [.sortedKeys]))
}
if CommandLine.arguments.dropFirst().first == "--self-test" {
    do { try nativeTransactionFixtures() }
    catch { FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8)); exit(1) }
    exit(0)
}
#endif

do {
    _ = umask(0o077)
    try main(Array(CommandLine.arguments.dropFirst()))
} catch {
    if let request = currentTransaction {
        let failure = error as? Failure
        let result = transactionResult(request, ok: false, code: failure?.code ?? "io_error",
                                       stage: failure?.stage ?? transactionStage, state: "unverified",
                                       verified: false, nativeCode: failure?.nativeCode)
        try? emitTransaction(result)
    } else { FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8)) }
    exit(1)
}

`;

export const macNetworksPython = String.raw`
NETWORK_TOOL = APP_DIR / "network-services"
NETWORK_HELPER = Path("/Library/Application Support/BezVPN/smart-dns.py")


def network_command(arguments, timeout=12):
    proc = subprocess.run(arguments, capture_output=True, text=True, timeout=timeout)
    if proc.returncode:
        raise RuntimeError(proc.stderr.strip() or "macOS отклонила запрос")
    return proc.stdout


def network_payload():
    try:
        rows = json.loads(network_command([NETWORK_TOOL, "list"]))
        with NETWORK_HELPER.open() as stream:
            scoped_dns = '"sync-hosts"' in stream.read()
    except (PermissionError, FileNotFoundError) as error:
        if error.filename != str(NETWORK_HELPER):
            raise RuntimeError("Компонент сетевых подключений недоступен") from error
        scoped_dns = False
    return {"services": rows, "scopedDns": scoped_dns,
            "ports": {kind: read_value(PORT_STATE, kind, fallback) for kind, fallback in (("http","28109"), ("socks","28108"))}}


def change_service(payload):
    import ipaddress
    if payload == {"action": "authorize"}:
        # Terminal handles sudo's private prompt. Only the fixed CLI path is executed.
        import shlex
        command = shlex.quote(str(CLI_PATH)) + " setup-privileges"
        network_command(["/usr/bin/osascript", "-e", 'on run argv', "-e", 'tell application "Terminal"',
                         "-e", "activate", "-e", "do script (item 1 of argv)", "-e", "end tell", "-e", "end run", command])
        return
    data = network_payload()
    service = next((row for row in data["services"] if row["id"] == payload.get("id")), None)
    if service is None:
        raise ValueError("Подключение исчезло. Обновите список.")
    action, mode, target = payload.get("action"), payload.get("mode"), service["id"]
    if action == "proxy" and service["canProxy"] and mode in ("http", "socks", "off"):
        if mode != "off":
            run_cli(["service-prepare"])
        port = read_value(PORT_STATE, mode, "28108" if mode == "socks" else "28109")
        network_command([NETWORK_TOOL, "proxy", target, mode, port], 90)
    elif action == "dns" and service["canDns"] and mode in ("auto", "custom", "smart", "restore"):
        addresses = []
        if mode == "custom":
            values = payload.get("addresses")
            if not isinstance(values, list) or not 1 <= len(values) <= 16 or not all(isinstance(v, str) for v in values):
                raise ValueError("Введите от 1 до 16 IPv4 или IPv6 адресов")
            try:
                addresses = [str(ipaddress.ip_address(value)) for value in values]
            except ValueError:
                raise ValueError("Проверьте адреса DNS")
        managed = service["dns"] == ["127.0.0.1"] and service["dnsPort"] == 28153
        if (managed or mode == "smart") and not data["scopedDns"]:
            raise ValueError("Для Smart DNS нажмите «Разрешить настройку Smart DNS»")
        if mode == "smart":
            run_cli(["service-smart-dns", target])
        else:
            if managed:
                run_cli(["service-dns-restore", target])
            if mode != "restore":
                network_command([NETWORK_TOOL, "dns", target, mode, *addresses], 90)
    else:
        raise ValueError("Эта настройка недоступна для выбранной службы")
`;

export const macNetworksHtml = `<section id="networks">
  <div class="section-bar"><h2>Подключения Mac</h2><button type="button" class="secondary" id="net-refresh">Обновить</button></div>
  <form id="net-editor" hidden>
    <div class="section-bar"><h3 id="net-name"></h3><button type="button" class="secondary" id="net-close">Закрыть</button></div>
    <div class="header-actions"><label>Прокси <select id="net-proxy"><option value="" disabled>Текущие настройки macOS</option><option value="off">Выкл.</option><option value="http">HTTP Bez</option><option value="socks">SOCKS Bez</option></select></label><button type="button" class="secondary" id="net-set-proxy">Применить прокси</button></div>
    <div class="header-actions"><label>DNS <select id="net-dns"><option value="auto">От сети</option><option value="smart">Smart DNS Bez</option><option value="custom">Свои серверы</option><option value="restore">Вернуть DNS до Smart DNS</option></select></label>
    <label id="net-address-label" hidden>IP-адреса DNS <input id="net-address" placeholder="1.1.1.1, 2606:4700:4700::1111"></label><button type="button" class="secondary" id="net-set-dns">Применить DNS</button></div>
    <button type="button" class="secondary" id="net-authorize" hidden>Разрешить настройку Smart DNS</button>
  </form><p class="notice" id="net-notice" role="status"></p>
  <div id="net-list">Загрузка подключений…</div>
</section>`;

export const macNetworksJs = String.raw`
const net = id => document.getElementById("net-" + id);
let netData = null, netSelected = "", netSignature = "", netEpoch = 0, netBusy = false;
function networkEditor(row) {
  netSelected = row.id;
  net("editor").hidden = false;
  net("name").textContent = row.name + " · настройки Mac";
  const socks = "SOCKS 127.0.0.1:" + netData.ports.socks;
  const http = "127.0.0.1:" + netData.ports.http;
  const httpOnly = row.proxies.length === 2 && row.proxies.includes("HTTP " + http) && row.proxies.includes("HTTPS " + http);
  net("proxy").value = !row.proxies.length ? "off" : row.proxies.length === 1 && row.proxies[0] === socks ? "socks" : httpOnly ? "http" : "";
  net("proxy").disabled = !row.canProxy;
  net("set-proxy").disabled = !row.canProxy || !net("proxy").value;
  net("dns").disabled = net("set-dns").disabled = !row.canDns;
  const smart = row.dnsPort === 28153 && row.dns.join() === "127.0.0.1";
  net("dns").value = smart ? "smart" : row.dns.length ? "custom" : "auto";
  net("dns").querySelector('[value="restore"]').disabled = !smart;
  net("address").value = smart ? "" : row.dns.join(", ");
  net("address-label").hidden = net("dns").value !== "custom";
  net("authorize").hidden = netData.scopedDns || !row.canDns;
}
function renderNetworks(data) {
  netData = data;
  const signature = JSON.stringify(data);
  if (netSignature === signature) return;
  netSignature = signature;
  const list = net("list");
  const expanded = Boolean(list.querySelector("details[open]"));
  list.replaceChildren();
  const inactive = document.createElement("details"), summary = document.createElement("summary");
  const count = data.services.filter(r => !r.connected && !r.primary).length;
  summary.textContent = "Остальные подключения (" + count + ")";
  inactive.append(summary); inactive.open = expanded;
  if (!data.services.length) list.textContent = "В этом сетевом размещении нет подключений.";
  for (const row of data.services) {
    const item = document.createElement("div"); item.className = "network-row";
    const info = document.createElement("div"), name = document.createElement("strong"), facts = document.createElement("div");
    name.textContent = row.name + " · " + (row.primary ? "Основное" : row.connected ? "Подключено" : row.enabled ? "Нет соединения" : "Служба выключена");
    const smart = row.dnsPort === 28153 && row.dns.join() === "127.0.0.1";
    const dns = smart ? "Smart DNS Bez" : row.dns.length ? row.dns.join(", ") + (row.dnsPort !== 53 ? " (порт " + row.dnsPort + ")" : "") : "от сети" + (row.networkDns.length ? " · " + row.networkDns.join(", ") : "");
    facts.className = "hint"; facts.textContent = "Прокси: " + (row.proxies.join(", ") || "выкл.") + " · DNS: " + dns;
    info.append(name, facts); item.appendChild(info);
    if (row.canProxy || row.canDns) {
      const edit = document.createElement("button"); edit.type = "button"; edit.className = "secondary"; edit.textContent = "Настроить";
      edit.setAttribute("aria-label", "Настроить " + row.name);
      edit.onclick = () => { if (netBusy) return; networkEditor(row); net("editor").scrollIntoView({block:"nearest"}); };
      item.appendChild(edit);
    } else if (row.vpn) facts.textContent += " · Управляется VPN-клиентом";
    (row.connected || row.primary ? list : inactive).appendChild(item);
  }
  if (count) list.appendChild(inactive);
  const row = data.services.find(r => r.id === netSelected);
  if (!row) { netSelected = ""; net("editor").hidden = true; }
  else net("authorize").hidden = data.scopedDns || !row.canDns;
}
async function refreshNetworks() {
  if (netBusy || document.hidden || activePage !== "advanced") return;
  const epoch = ++netEpoch;
  try { const data = await request("/api/network-services"); if (epoch === netEpoch) renderNetworks(data); }
  catch (error) { if (epoch === netEpoch) sectionNotice("net-notice", error.message, true); }
}
async function applyNetwork(action) {
  if (netBusy) return;
  const row = netData.services.find(r => r.id === netSelected);
  if (!row) return;
  netBusy = true; ++netEpoch;
  for (const el of net("editor").elements) el.disabled = true;
  const mode = action === "authorize" ? null : net(action).value;
  const body = action === "authorize" ? {action} : {action, id:row.id, mode};
  if (mode === "custom") body.addresses = net("address").value.trim().split(/[\s,]+/).filter(Boolean);
  sectionNotice("net-notice", row.name + " · применяем…", false);
  try {
    const data = await request("/api/network-services", body);
    renderNetworks(data);
    sectionNotice("net-notice", action === "authorize" ? "Системные компоненты готовы. Повторите применение." : row.name + " · настройки перечитаны из macOS.", false);
    refresh();
  } catch (error) { sectionNotice("net-notice", error.message, true); }
  finally {
    netBusy = false;
    for (const el of net("editor").elements) el.disabled = false;
    const latest = netData.services.find(r => r.id === netSelected);
    if (latest) networkEditor(latest);
  }
}
net("proxy").onchange = () => { net("set-proxy").disabled = !net("proxy").value; };
net("dns").onchange = () => { net("address-label").hidden = net("dns").value !== "custom"; };
net("close").onclick = () => { netSelected = ""; net("editor").hidden = true; };
net("editor").onsubmit = e => e.preventDefault();
net("set-dns").onclick = () => applyNetwork("dns");
net("set-proxy").onclick = () => applyNetwork("proxy");
net("authorize").onclick = () => applyNetwork("authorize");
net("refresh").onclick = refreshNetworks;
refreshNetworks();
setInterval(refreshNetworks, 10000);
`;
