import { getBezHostsTargets } from "./bez-hosts.js";
import { macosRustBinaryPython } from "./macos-package-runtime.js";
import { BEZ_SMART_DNS_PORTS, BEZ_DNS_UPSTREAM_IP, BEZ_DNS_UPSTREAM_HOST, bezSmartDnsCorePython } from "./bez-smart-dns-core.js";
export { BEZ_DNS_UPSTREAM_IP, BEZ_DNS_UPSTREAM_HOST };
export const BEZ_DNS_HTTP_PORT = 28112;
export const BEZ_DNS_TLS_PORT = 28113;
export const BEZ_DNS_RESOLVER_PORT = BEZ_SMART_DNS_PORTS.macos;
export const BEZ_DNS_LABEL = "com.bezrabotnyi.bez-smart-dns";

/** The system resolver view, including the port used with Internet Sharing. */
export const macosPrimarySmartDnsPython = String.raw`def system_dns_applied():
    output = subprocess.run(["/usr/sbin/scutil", "--dns"], text=True, capture_output=True, timeout=3, check=True).stdout
    primary = output.split("resolver #2", 1)[0]
    return (re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", primary) == ["127.0.0.1"] and
            re.findall(r"(?m)^\s*port\s*:\s*(\d+)", primary) == ["${BEZ_DNS_RESOLVER_PORT}"])
`;

/** Configure the native DNS server address and port without disturbing Internet Sharing. */
export const macosSmartDnsPreferences = String.raw`import Foundation
import SystemConfiguration
import CryptoKit
import Darwin

enum DnsError: Error, CustomStringConvertible {
    case failed(String)
    var description: String {
        if case let .failed(message) = self { return message }
        return "Could not configure DNS"
    }
}

// Scoped readback uses current authoritative SystemConfiguration IDs only.
func watchdogDnsPreimage(expectedLocation: String? = nil, target: String? = nil) throws -> Data {
    guard let prefs = SCPreferencesCreate(nil, "Bez guarded DNS readback" as CFString, nil)
    else { throw DnsError.failed("DNS readback preferences unavailable") }
    return try watchdogDnsPreimage(prefs, expectedLocation: expectedLocation, target: target)
}

func watchdogDnsPreimage(_ prefs: SCPreferences, expectedLocation: String?, target: String?) throws -> Data {
    guard let location = SCNetworkSetCopyCurrent(prefs),
          let locationID = SCNetworkSetGetSetID(location) as String?,
          let services = SCNetworkSetCopyServices(location) as? [SCNetworkService], services.count <= 256
    else { throw DnsError.failed("DNS readback scope unavailable") }
    guard expectedLocation == nil || expectedLocation == locationID
    else { throw DnsError.failed("DNS readback location changed") }
    var rows: [String:[String:Any]] = [:]
    for service in services where SCNetworkServiceGetEnabled(service) {
        guard let dns = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else { continue }
        guard let id = SCNetworkServiceGetServiceID(service) as String?, rows[id] == nil
        else { throw DnsError.failed("DNS readback service identity ambiguous") }
        if let target = target, id != target { continue }
        let configuration = SCNetworkProtocolGetConfiguration(dns) as? [String:Any] ?? [:]
        let addressKey = kSCPropNetDNSServerAddresses as String, portKey = kSCPropNetDNSServerPort as String
        var row: [String:Any] = [:]
        if let values = configuration[addressKey] {
            guard let addresses = values as? [String], addresses.count <= 32,
                  addresses.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 128 }) else {
                throw DnsError.failed("DNS address readback is not canonical")
            }
            row["addresses"] = addresses
        }
        if let value = configuration[portKey] {
            guard let port = value as? NSNumber, CFGetTypeID(port) != CFBooleanGetTypeID(),
                  port.intValue > 0, port.intValue <= 65535, port.doubleValue == Double(port.intValue) else {
                throw DnsError.failed("DNS port readback is not canonical")
            }
            row["port"] = port.intValue
        }
        rows[id] = row
    }
    if let target = target {
        guard rows.count == 1, rows[target] != nil
        else { throw DnsError.failed("Exact DNS readback service unavailable") }
    }
    guard !rows.isEmpty else { throw DnsError.failed("No verifiable DNS services") }
    return try JSONSerialization.data(withJSONObject:["schema":"bez.native-watchdog-dns-preimage.v1",
        "location":locationID, "services":rows], options:[.sortedKeys])
}

// Guarded DNS uses only protected fixed records and an authoritative SC service.
// Legacy apply/restore do not interpret this journal.
let guardedDNSDirectory = "/Library/Application Support/BezVPN"
let guardedDNSJournalPath = guardedDNSDirectory + "/native-watchdog-scoped-dns-undo"
let guardedDNSGenerationPath = guardedDNSDirectory + "/native-watchdog-dns-generation"

struct GuardedDNSUndo: Codable {
    let uid: UInt32
    let generation: String
    let location: String
    let service: String
    let expectedDigest: String
    let appliedDigest: String
    let originalKeys: Data
}

func guardedDigest(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

func guardedReadRootRecord(_ path: String, limit: Int) throws -> Data? {
    let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
    if fd < 0 && errno == ENOENT { return nil }
    guard fd >= 0 else { throw DnsError.failed("Could not open guarded DNS record") }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var st = stat()
    guard fstat(fd, &st) == 0, st.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
          st.st_uid == 0, st.st_mode & 0o777 == 0o600, st.st_nlink == 1,
          st.st_size > 0, st.st_size <= off_t(limit),
          let data = try file.read(upToCount: limit + 1), off_t(data.count) == st.st_size
    else { throw DnsError.failed("Untrusted guarded DNS record") }
    return data
}

func guardedWriteRootRecord(_ path: String, _ data: Data) throws {
    guard data.count <= 16384 else { throw DnsError.failed("Oversize guarded DNS undo") }
    let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
    guard fd >= 0 else { throw DnsError.failed("Could not reserve guarded DNS undo") }
    let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    try file.write(contentsOf: data)
    try file.synchronize()
    let directory = open(guardedDNSDirectory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
    guard directory >= 0 else { throw DnsError.failed("Could not open guarded DNS directory") }
    defer { close(directory) }
    guard fsync(directory) == 0 else { throw DnsError.failed("Could not checkpoint guarded DNS undo") }
}

func guardedWriteNewJournal(_ journal: GuardedDNSUndo) throws {
    try guardedWriteRootRecord(guardedDNSJournalPath, PropertyListEncoder().encode(journal))
}

func scopedDigest(_ prefs: SCPreferences, _ location: String, _ service: String) throws -> String {
    try guardedDigest(watchdogDnsPreimage(prefs, expectedLocation: location, target: service))
}

func guardedDNSCompareAndSwap(apply: Bool, uid: UInt32, generation: String, location: String,
                              serviceID: String, expectedDigest: String) throws {
    func canonicalDigest(_ x: String) -> Bool {
        x.utf8.count == 64 && x.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    func validateGuardedDNSGeneration(_ generation: String) throws {
        let expected = Data("bez.native-watchdog-dns-generation.v1\n\(uid)\n\(generation)\n".utf8)
        guard try guardedReadRootRecord(guardedDNSGenerationPath, limit: 256) == expected
        else { throw DnsError.failed("Missing exact guarded DNS transaction generation") }
    }
    func recordRestored() throws {
        let path = guardedDNSDirectory + "/native-watchdog-scoped-dns-restored"
        let expected = Data("bez.native-watchdog-scoped-dns-restored.v1\n\(uid)\n\(generation)\n\(expectedDigest)\n".utf8)
        if let prior = try guardedReadRootRecord(path, limit: 256) {
            guard prior == expected else { throw DnsError.failed("Scoped DNS restore receipt belongs to another generation") }
        } else {
            try guardedWriteRootRecord(path, expected)
        }
    }
    guard getuid() == 0, geteuid() == 0, uid > 0, canonicalDigest(generation),
          canonicalDigest(expectedDigest), UUID(uuidString: location) != nil,
          UUID(uuidString: serviceID) != nil,
          let preferences = SCPreferencesCreate(nil, "Bez guarded DNS transaction" as CFString, nil),
          SCPreferencesLock(preferences, true)
    else { throw DnsError.failed("Could not admit guarded DNS service transaction") }
    defer { SCPreferencesUnlock(preferences) }
    SCPreferencesSynchronize(preferences)
    try validateGuardedDNSGeneration(generation)
    let observedDigest = try scopedDigest(preferences, location, serviceID)
    guard let service = SCNetworkServiceCopy(preferences, serviceID as CFString),
          let dns = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS)
    else { throw DnsError.failed("Approved DNS service is not available") }
    let addressKey = kSCPropNetDNSServerAddresses as String, portKey = kSCPropNetDNSServerPort as String
    var next = SCNetworkProtocolGetConfiguration(dns) as? [String:Any] ?? [:]
    let targetDigest: String
    if apply {
        guard let store = SCDynamicStoreCreate(nil, "Bez isolated DNS scope" as CFString, nil, nil)
        else { throw DnsError.failed("Cannot verify nonprimary guarded DNS scope") }
        var primaryServices = Set<String>()
        for family in ["IPv4", "IPv6"] {
            let key = "State:/Network/Global/\(family)" as CFString
            if let state = SCDynamicStoreCopyValue(store, key) as? [String:Any],
               let primary = state["PrimaryService"] as? String { primaryServices.insert(primary) }
        }
        guard !primaryServices.isEmpty, !primaryServices.contains(serviceID)
        else { throw DnsError.failed("Refusing to apply guarded lab DNS to the primary service") }
        guard observedDigest == expectedDigest,
              try guardedReadRootRecord(guardedDNSJournalPath, limit: 16384) == nil
        else { throw DnsError.failed("Guarded DNS preimage or undo ownership changed") }
        let originals = next.filter { $0.key == addressKey || $0.key == portKey }
        let bytes = try PropertyListSerialization.data(fromPropertyList: originals, format: .binary, options: 0)
        let addresses = ["127.0.0.1"], port = ${BEZ_DNS_RESOLVER_PORT}
        let post = try JSONSerialization.data(withJSONObject: [
            "schema":"bez.native-watchdog-dns-preimage.v1", "location":location,
            "services":[serviceID:["addresses":addresses, "port":port] as [String:Any]]
        ], options:[.sortedKeys])
        targetDigest = guardedDigest(post)
        guard targetDigest != expectedDigest
        else { throw DnsError.failed("Guarded DNS did not own the proposed preimage") }
        try guardedWriteNewJournal(GuardedDNSUndo(uid:uid, generation:generation, location:location,
            service:serviceID, expectedDigest:expectedDigest, appliedDigest:targetDigest, originalKeys:bytes))
        next[addressKey] = addresses
        next[portKey] = port
    } else {
        guard let data = try guardedReadRootRecord(guardedDNSJournalPath, limit: 16384)
        else { throw DnsError.failed("Guarded DNS undo record unavailable") }
        let journal = try PropertyListDecoder().decode(GuardedDNSUndo.self, from: data)
        guard journal.uid == uid, journal.generation == generation, journal.location == location,
              journal.service == serviceID, journal.expectedDigest == expectedDigest,
              canonicalDigest(journal.appliedDigest)
        else { throw DnsError.failed("Guarded DNS undo belongs to another transaction") }
        if observedDigest == expectedDigest { try recordRestored(); return } // already restored
        guard observedDigest == journal.appliedDigest,
              let original = try PropertyListSerialization.propertyList(from: journal.originalKeys,
                  format: nil) as? [String:Any]
        else { throw DnsError.failed("Guarded DNS was replaced; preserving independent preferences") }
        next[addressKey] = original[addressKey]
        next[portKey] = original[portKey]
        targetDigest = expectedDigest
    }
    try validateGuardedDNSGeneration(generation)
    guard SCNetworkProtocolSetConfiguration(dns, next.isEmpty ? nil : next as CFDictionary),
          SCPreferencesCommitChanges(preferences), SCPreferencesApplyChanges(preferences),
          let reopened = SCPreferencesCreate(nil, "Bez guarded DNS transaction readback" as CFString, nil)
    else { throw DnsError.failed("Guarded DNS commit not confirmed; undo retained") }
    if apply {
        guard try scopedDigest(reopened, location, serviceID) == targetDigest
        else { throw DnsError.failed("Guarded DNS applied readback failed; undo retained") }
    } else {
        guard try scopedDigest(reopened, location, serviceID) == expectedDigest
        else { throw DnsError.failed("Guarded DNS restored readback failed; undo retained") }
        try recordRestored()
    }
}

func configure(action: String, snapshot: URL, target: String?) throws {
    guard let preferences = SCPreferencesCreate(nil, "Bez Smart DNS" as CFString, nil),
          SCPreferencesLock(preferences, true) else {
        throw DnsError.failed("Could not lock macOS network preferences")
    }
    defer { SCPreferencesUnlock(preferences) }
    let restore = action == "restore"
    let services: [SCNetworkService]
    if restore {
        guard let all = SCNetworkServiceCopyAll(preferences) as? [SCNetworkService] else {
            throw DnsError.failed("Could not read all macOS network services")
        }
        services = all
    } else {
        guard let location = SCNetworkSetCopyCurrent(preferences),
              let active = SCNetworkSetCopyServices(location) as? [SCNetworkService] else {
            throw DnsError.failed("Could not read the active macOS network location")
        }
        services = active
    }

    let addressKey = kSCPropNetDNSServerAddresses as String
    let portKey = kSCPropNetDNSServerPort as String
    let address = ["127.0.0.1"]
    let port = ${BEZ_DNS_RESOLVER_PORT}
    let usesBez: ([String: Any]) -> Bool = {
        $0[addressKey] as? [String] == address && $0[portKey] as? Int == port
    }
    var saved: [String: [String: Any]] = [:]
    if FileManager.default.fileExists(atPath: snapshot.path) {
        let data = try Data(contentsOf: snapshot)
        guard let values = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: [String: Any]] else {
            throw DnsError.failed("Invalid Bez DNS preference snapshot")
        }
        saved = values
    }

    var changes: [(SCNetworkProtocol, [String: Any])] = []
    var restored: [String: [String: Any]] = [:]
    var found = false
    for service in services where restore || SCNetworkServiceGetEnabled(service) {
        guard let serviceID = SCNetworkServiceGetServiceID(service) as String?,
              let dns = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else { continue }
        if let target = target, serviceID != target { continue }
        found = true
        var configuration = SCNetworkProtocolGetConfiguration(dns) as? [String: Any] ?? [:]
        if restore {
            guard let original = saved.removeValue(forKey: serviceID), usesBez(configuration) else { continue }
            configuration[addressKey] = original[addressKey]
            configuration[portKey] = original[portKey]
            restored[serviceID] = configuration.filter { $0.key == addressKey || $0.key == portKey }
        } else {
            guard !usesBez(configuration) else { continue }
            saved[serviceID] = configuration.filter { $0.key == addressKey || $0.key == portKey }
            configuration[addressKey] = address
            configuration[portKey] = port
        }
        changes.append((dns, configuration))
    }

    if target != nil && !found { throw DnsError.failed("Сетевая служба больше недоступна") }
    func writeSnapshot() throws {
        let data = try PropertyListSerialization.data(fromPropertyList: saved, format: .binary, options: 0)
        try data.write(to: snapshot, options: .atomic)
    }
    if !restore { try writeSnapshot() }
    for (dns, configuration) in changes {
        guard SCNetworkProtocolSetConfiguration(dns, configuration.isEmpty ? nil : configuration as CFDictionary) else {
            throw DnsError.failed("macOS rejected a DNS service configuration")
        }
    }
    guard changes.isEmpty || (SCPreferencesCommitChanges(preferences) && SCPreferencesApplyChanges(preferences)) else {
        throw DnsError.failed("Could not apply macOS DNS preferences")
    }
    if !restored.isEmpty {
        // A successful apply request is not proof of the committed DNS values.
        // Reopen preferences while the writer still holds its lock; on failure
        // leave the original journal in place so the supervisor keeps the resolver.
        guard let readback = SCPreferencesCreate(nil, "Bez Smart DNS rollback readback" as CFString, nil) else {
            throw DnsError.failed("DNS rollback readback unavailable; saved preferences retained")
        }
        for (serviceID, original) in restored {
            guard let service = SCNetworkServiceCopy(readback, serviceID as CFString),
                  let dns = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else {
                throw DnsError.failed("DNS rollback service unavailable; saved preferences retained")
            }
            let configuration = SCNetworkProtocolGetConfiguration(dns) as? [String: Any] ?? [:]
            let observed = configuration.filter { $0.key == addressKey || $0.key == portKey }
            guard NSDictionary(dictionary: observed).isEqual(to: original) else {
                throw DnsError.failed("DNS rollback readback mismatch; saved preferences retained")
            }
        }
    }
    if restore { try writeSnapshot() }
}

if CommandLine.arguments.dropFirst() == ["watchdog-preimage"] {
    do { FileHandle.standardOutput.write(try watchdogDnsPreimage()); exit(0) }
    catch { FileHandle.standardError.write(Data("DNS preimage readback failed\n".utf8)); exit(1) }
}
if CommandLine.arguments.count == 4, CommandLine.arguments[1] == "watchdog-preimage-service" {
    do {
        FileHandle.standardOutput.write(try watchdogDnsPreimage(
            expectedLocation: CommandLine.arguments[2], target: CommandLine.arguments[3]))
        exit(0)
    } catch { FileHandle.standardError.write(Data("Scoped DNS preimage readback failed\n".utf8)); exit(1) }
}
if CommandLine.arguments.count == 8, CommandLine.arguments[1] == "scoped-dns-cas" {
    let action = CommandLine.arguments[2]
    guard ["apply", "undo"].contains(action), let uid = UInt32(CommandLine.arguments[3]) else { exit(2) }
    do {
        try guardedDNSCompareAndSwap(apply: action == "apply", uid: uid, generation: CommandLine.arguments[4],
            location: CommandLine.arguments[5], serviceID: CommandLine.arguments[6],
            expectedDigest: CommandLine.arguments[7])
        exit(0)
    } catch { FileHandle.standardError.write(Data("Scoped DNS CAS failed\n".utf8)); exit(1) }
}
guard (3...4).contains(CommandLine.arguments.count), ["apply", "restore"].contains(CommandLine.arguments[1]) else { exit(2) }
do {
    try configure(action: CommandLine.arguments[1], snapshot: URL(fileURLWithPath: CommandLine.arguments[2]), target: CommandLine.arguments.count == 4 ? CommandLine.arguments[3] : nil)
} catch {
    FileHandle.standardError.write(Data("\(error)\n".utf8))
    exit(1)
}
`;

/** Legacy rollback/test fixture. New installations execute bez-native-dns directly. */
export const macosSmartDnsController = String.raw`import fcntl
import ipaddress
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SUPPORT = Path("/Library/Application Support/BezVPN")
LABEL = "${BEZ_DNS_LABEL}"
SERVICE = "system/" + LABEL
PLIST = Path("/Library/LaunchDaemons") / (LABEL + ".plist")
CONFIG = SUPPORT / "smart-dns.json"
SNAPSHOT = SUPPORT / "smart-dns-network.plist"
PREFERENCES = str(SUPPORT / "smart-dns-preferences")
SING_BOX = str(SUPPORT / "sing-box")
LOCAL = "127.0.0.1"
PORT = ${BEZ_DNS_RESOLVER_PORT}
PROBE = "bez-smart-dns.invalid"
LAUNCHCTL = "/bin/launchctl"


def run(*args, check=True):
    return subprocess.run(args, text=True, capture_output=True, timeout=7, check=check)


def save(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


${bezSmartDnsCorePython}
WATCH = LABEL + ".health"
HEALTH_DEFAULTS = {"mode": "warn", "timeout": 12, "attempts": 2, "retryDelay": 1,
                   "interval": 60, "grace": 2}
HEALTH_LIMITS = {"timeout": (2, 25), "attempts": (1, 3), "retryDelay": (0, 5),
                 "interval": (15, 600), "grace": (0, 10)}


def validate_health_settings(value):
    if not isinstance(value, dict) or value.keys() - HEALTH_DEFAULTS.keys():
        raise ValueError("Некорректные настройки проверки Smart DNS")
    result = {**HEALTH_DEFAULTS, **value}
    if result["mode"] not in ("off", "warn", "strict"):
        raise ValueError("Некорректный режим проверки Smart DNS")
    for key, (low, high) in HEALTH_LIMITS.items():
        if type(result[key]) is not int or not low <= result[key] <= high:
            raise ValueError("Некорректное значение Smart DNS: " + key)
    if result["mode"] == "strict" and 2 * result["timeout"] * result["attempts"] + result["retryDelay"] * (result["attempts"] - 1) + result["grace"] > 85:
        raise ValueError("Строгая проверка: суммарный бюджет должен быть не больше 85 секунд")
    return result


def health_settings():
    path = SUPPORT / "smart-dns-health.json"
    if not path.exists():
        return HEALTH_DEFAULTS.copy()
    return validate_health_settings(json.loads(path.read_text()))


def set_health_settings(value):
    settings = validate_health_settings(value)
    save(SUPPORT / "smart-dns-health.json", json.dumps(settings).encode(), 0o644)
    if SNAPSHOT.exists():
        install_watch()
    if settings["mode"] == "off":
        (SUPPORT / "smart-dns-last-error").unlink(missing_ok=True)
    return settings


def https_status(url, *options):
    timeout = health_settings()["timeout"]
    try:
        probe = subprocess.run(
            ["/usr/bin/curl", "-q", "--silent", "--output", "/dev/null", "--write-out", "%{http_code}",
             "--noproxy", "*", "--connect-timeout", str(min(5, timeout)), "--max-time", str(timeout),
             *options, url], text=True, capture_output=True, timeout=timeout + 2, check=False)
        return probe.stdout.strip() if probe.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def verify_site_route():
    # Test the TLS route, not whether the site's WAF accepts the HTTP request.
    if not any(re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+", item) and item != LOCAL for item in dig("example.com")):
        raise RuntimeError("Smart DNS не разрешает публичные домены")
    answers = dig("chatgpt.com")
    network = ipaddress.IPv4Network(VIRTUAL_NET)
    aliases = [answer for answer in answers if answer == SITE_IP or
               (re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", answer) and ipaddress.IPv4Address(answer) in network)]
    if aliases:
        code = https_status("https://chatgpt.com/cdn-cgi/trace", "--resolve", "chatgpt.com:443:" + aliases[0])
        if not re.fullmatch(r"[1-5][0-9]{2}", code):
            raise RuntimeError("HTTPS через виртуальный адрес и Xray недоступен")
    if not answers:
        output = run("/usr/bin/dig", "@" + LOCAL, "-p", str(PORT), "chatgpt.com", "A", "+time=2", "+tries=1", check=False)
        if "status: NXDOMAIN" not in output.stdout:
            raise RuntimeError("Smart DNS не получил ответ для проверки маршрута")


def google_online():
    return https_status("https://www.google.com/generate_204") == "204"


def make_config(policy, socks_port=28108):
    rust_config = rust_smart_dns_config(policy, socks_port)
    if rust_config is not None:
        return rust_config
    return bez_smart_dns_config(policy, SUPPORT / "smart-dns-cache.db", PORT, socks_port)


${macosRustBinaryPython}

def rust_smart_dns_config(policy, socks_port):
    binary = bez_rust_binary()
    if binary is None:
        return None
    payload = json.dumps({"rules": policy}, ensure_ascii=False).encode()
    result = subprocess.run([str(binary), "smart-dns-config", "--platform", "macos",
                             "--cache", str(SUPPORT / "smart-dns-cache.db"),
                             "--socks-port", str(socks_port)],
                            input=payload, capture_output=True, timeout=5, check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode(errors="replace").strip() or "Rust Smart DNS compiler failed")
    try:
        config = json.loads(result.stdout)
    except (TypeError, ValueError) as error:
        raise RuntimeError("Rust Smart DNS compiler returned invalid JSON") from error
    if not isinstance(config, dict) or "dns" not in config or "route" not in config:
        raise RuntimeError("Rust Smart DNS compiler returned an incomplete config")
    return config


def flush_dns():
    run("/usr/bin/dscacheutil", "-flushcache", check=False)
    run("/usr/bin/killall", "-HUP", "mDNSResponder", check=False)


def dig(name, *options):
    return run("/usr/bin/dig", "@" + LOCAL, "-p", str(PORT), name, "A", "+short", "+time=1", "+tries=1", *options, check=False).stdout.splitlines()


${macosPrimarySmartDnsPython}

def resolver_conflict_message():
    try:
        result = subprocess.run(["/usr/sbin/scutil", "--nc", "list"], capture_output=True, text=True, timeout=3, check=True)
        vpn = re.search(r'^\s*\*?\s*\(Connected\)\s+\S+\s+VPN\b[^\n]*?"([^"\n]+)"', result.stdout, re.MULTILINE)
        if vpn:
            return "Подключён другой VPN. Выключите " + vpn.group(1) + " и снова включите Smart DNS."
    except (OSError, subprocess.SubprocessError):
        pass
    return "macOS не выбрала локальный DNS-сервер Bez."


def primary_service_ids():
    result = subprocess.run(["/usr/sbin/scutil"], input="show State:/Network/Global/IPv4\nshow State:/Network/Global/IPv6\n",
                            capture_output=True, text=True, timeout=3, check=True)
    return set(re.findall(r"(?m)^\s*PrimaryService\s*:\s*(\S+)", result.stdout))


def sync_primary_hosts(selected=None):
    if not (SNAPSHOT.exists() and PLIST.exists()):
        return
    active = system_dns_applied()
    if selected and not active and selected in primary_service_ids():
        for _ in range(20):
            time.sleep(0.25)
            active = system_dns_applied()
            if active:
                break
        if not active and selected in primary_service_ids():
            raise RuntimeError(resolver_conflict_message())
    if (SUPPORT / "smart-dns-hosts").exists() != active:
        run("/bin/bash", str(SUPPORT / "hosts"), "suspend" if active else "resume")


def change_preferences(action, service=None):
    result = run(PREFERENCES, action, str(SNAPSHOT), *([service] if service else []), check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Could not update macOS DNS preferences")


def watch_plist():
    return PLIST.with_name(WATCH + ".plist")


def stop_watch():
    path = watch_plist()
    path.unlink(missing_ok=True)
    if run(LAUNCHCTL, "print", "system/" + WATCH, check=False).returncode == 0:
        run(LAUNCHCTL, "bootout", "system/" + WATCH)


def install_watch():
    settings = health_settings()
    path = watch_plist()
    if settings["mode"] == "off":
        stop_watch()
        return
    run_at_load = settings["mode"] == "warn"
    if path.exists() and run(LAUNCHCTL, "print", "system/" + WATCH, check=False).returncode == 0:
        existing = plistlib.loads(path.read_bytes())
        if existing.get("StartInterval") == settings["interval"] and existing.get("RunAtLoad") is run_at_load:
            return
        stop_watch()
    save(path, plistlib.dumps({"Label": WATCH, "RunAtLoad": run_at_load,
                              "StartInterval": settings["interval"],
                              "ProgramArguments": [sys.executable, "-I", str(SUPPORT / "smart-dns.py"), "health"]}), 0o644)
    run(LAUNCHCTL, "enable", "system/" + WATCH)
    run(LAUNCHCTL, "bootstrap", "system", str(path))


def check_connection(service=None):
    settings = health_settings()
    if settings["mode"] == "off":
        return True
    if service and service not in primary_service_ids():
        return True
    reason = "Smart DNS: macOS не выбрала локальный DNS"
    for attempt in range(settings["attempts"]):
        try:
            if system_dns_applied():
                verify_site_route()
                if google_online():
                    (SUPPORT / "smart-dns-last-error").unlink(missing_ok=True)
                    return True
                reason = "Google не вернул HTTP 204"
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            reason = str(error)
        if attempt + 1 < settings["attempts"]:
            time.sleep(settings["retryDelay"])
    if service and service not in primary_service_ids():
        return True
    if settings["mode"] == "warn":
        record_failure(reason + ". Smart DNS оставлен включённым.")
        return True
    disable_dns(service)
    record_failure(reason + ". Прежний DNS восстановлен.")
    stop_idle_watch()
    return False


def record_failure(reason):
    save(SUPPORT / "smart-dns-last-error", (time.strftime("%Y-%m-%d %H:%M:%S") + " · " + reason).encode(), 0o644)


def periodic_health():
    if not SNAPSHOT.exists() or health_settings()["mode"] == "off":
        return
    startup = SUPPORT / "smart-dns-health-start"
    if startup.exists():
        startup.unlink(missing_ok=True)
        time.sleep(health_settings()["grace"])
    if (SUPPORT / "smart-dns-global").exists():
        check_connection()
    else:
        for service in sorted(primary_service_ids().intersection(plistlib.loads(SNAPSHOT.read_bytes()))):
            if not check_connection(service):
                break


def disable_dns(service=None):
    if service and SNAPSHOT.exists():
        change_preferences("restore", service)
        flush_dns()
        if plistlib.loads(SNAPSHOT.read_bytes()):
            sync_primary_hosts()
            return
    if SNAPSHOT.exists():
        change_preferences("restore")
        run("/bin/bash", str(SUPPORT / "hosts"), "resume")
        flush_dns()
        SNAPSHOT.unlink()
    if run(LAUNCHCTL, "print", SERVICE, check=False).returncode == 0:
        run(LAUNCHCTL, "bootout", SERVICE)
    PLIST.unlink(missing_ok=True)
    CONFIG.unlink(missing_ok=True)
    (SUPPORT / "smart-dns-global").unlink(missing_ok=True)
    (SUPPORT / "smart-dns-health-start").unlink(missing_ok=True)


def stop_idle_watch():
    # A health job can unload itself here. Persist its result before invoking this.
    if not SNAPSHOT.exists() and watch_plist().exists():
        watch_plist().unlink()
        if run(LAUNCHCTL, "print", "system/" + WATCH, check=False).returncode == 0:
            run(LAUNCHCTL, "bootout", "system/" + WATCH)


def apply_dns(policy, service, socks_port):
    if SNAPSHOT.exists() and PLIST.exists():
        current = json.loads(CONFIG.read_text())
        if not any(inbound.get("tag") == "sites" and inbound.get("type") == "tun" for inbound in current["inbounds"]):
            disable_dns()
            return apply_dns(policy, service, socks_port)
        if LOCAL not in dig(PROBE):
            raise RuntimeError("Локальный Smart DNS не отвечает")
        if service:
            already_selected = service in plistlib.loads(SNAPSHOT.read_bytes())
            try:
                change_preferences("apply", service)
                flush_dns()
                sync_primary_hosts(service)
            except BaseException:
                if not already_selected:
                    disable_dns(service)
                raise
            return
        change_preferences("apply")
        run("/bin/bash", str(SUPPORT / "hosts"), "suspend")
        flush_dns()
        return
    if SNAPSHOT.exists() or PLIST.exists():
        raise RuntimeError("Незавершённая настройка Smart DNS. Выключите Smart DNS и повторите.")
    try:
        config = make_config(policy, socks_port)
        save(CONFIG, json.dumps(config).encode())
        run(SING_BOX, "check", "-c", str(CONFIG))
        save(PLIST, plistlib.dumps({"Label": LABEL, "ProgramArguments": [SING_BOX, "run", "-c", str(CONFIG)],
                                    "RunAtLoad": True, "KeepAlive": True}), 0o644)
        run(LAUNCHCTL, "enable", SERVICE)
        run(LAUNCHCTL, "bootstrap", "system", str(PLIST))
        for _ in range(6):
            if LOCAL in dig(PROBE) and LOCAL in dig(PROBE, "+tcp"):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("Local Smart DNS did not open TCP and UDP port " + str(PORT))
        # External HTTPS probes run according to health policy, not as a mandatory startup gate.
        if service:
            change_preferences("apply", service)
            flush_dns()
            sync_primary_hosts(service)
            return
        change_preferences("apply")
        run("/bin/bash", str(SUPPORT / "hosts"), "suspend")
        flush_dns()
        for _ in range(20):
            if system_dns_applied():
                return
            time.sleep(0.25)
        raise RuntimeError(resolver_conflict_message())
    except BaseException:
        disable_dns()
        raise


def enable_dns(policy, service=None, socks_port=28108):
    if type(socks_port) is not int or not 1024 <= socks_port <= 65535:
        raise ValueError("Некорректный порт SOCKS")
    settings = health_settings()
    apply_dns(policy, service, socks_port)
    (SUPPORT / "smart-dns-last-error").unlink(missing_ok=True)
    try:
        if not service:
            save(SUPPORT / "smart-dns-global", b"")
        if settings["mode"] == "warn":
            save(SUPPORT / "smart-dns-health-start", b"")
        install_watch()
    except BaseException:
        if settings["mode"] == "strict":
            disable_dns(service)
            stop_idle_watch()
            raise
        record_failure("Не удалось настроить проверку Smart DNS; режим оставлен включённым.")
    if settings["mode"] == "strict":
        time.sleep(settings["grace"])
        if not check_connection(service):
            raise RuntimeError("Smart DNS отключён: проверка не пройдена. Прежние настройки DNS восстановлены.")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        if sys.argv[1:] not in (["on"], ["off"], ["service-on"], ["service-off"], ["sync-hosts"], ["health"], ["health-config"]):
            sys.exit(2)
        socks_port = 28108
        policy = None
        service = None
        if sys.argv[1] not in ("off", "sync-hosts", "health"):
            payload = sys.stdin.buffer.read(1024 * 1024 + 1)
            if len(payload) > 1024 * 1024:
                raise ValueError("Smart DNS rules are too large")
            policy = json.loads(payload)
            if isinstance(policy, dict):
                socks_port = policy.get("socksPort", socks_port)
            if sys.argv[1].startswith("service-"):
                service = policy["service"] if isinstance(policy, dict) and "service" in policy else ""
                if not isinstance(service, str) or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", service):
                    raise ValueError("Некорректная сетевая служба")
            if isinstance(policy, dict) and sys.argv[1] != "health-config":
                policy = policy.get("rules")
        with (SUPPORT / "smart-dns.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if sys.argv[1] == "health-config":
                print(json.dumps(set_health_settings(policy)))
            elif sys.argv[1] == "health":
                periodic_health()
            elif sys.argv[1] == "sync-hosts":
                sync_primary_hosts()
            elif sys.argv[1] in ("on", "service-on"):
                enable_dns(policy, service, socks_port)
            else:
                disable_dns(service)
                stop_idle_watch()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print("bez: Smart DNS: " + str(error), file=sys.stderr)
        sys.exit(1)
`;

/** Fixed native DNS dispatch precedes the legacy package interpreter guard. */
export const nativeDnsHelperShell = String.raw`bez_native_dns_trusted() (
  local path metadata uid mode
  for path in /Library "/Library/Application Support" "$support" "$support/runtime"; do
    [[ -d "$path" && ! -L "$path" ]] || return 1
    metadata="$(stat -f '%u:%Lp' "$path")" || return 1
    IFS=: read -r uid mode <<< "$metadata"
    [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
    (( (8#$mode & 0022) == 0 )) || return 1
  done
  path="$support/runtime/bez-native-dns"
  [[ -f "$path" && ! -L "$path" && -x "$path" ]] || return 1
  metadata="$(stat -f '%u:%Lp' "$path")" || return 1
  IFS=: read -r uid mode <<< "$metadata"
  [[ "$uid" == 0 && "$mode" =~ ^[0-7]{3,4}$ ]] || return 1
  (( (8#$mode & 0022) == 0 ))
)
case "$1" in
  tailscale-smart-status|tailscale-smart-plan|tailscale-smart-apply|tailscale-smart-restore)
    bez_native_dns_trusted || { echo "bez: untrusted native Tailscale Smart controller" >&2; exit 1; }
    exec "$support/runtime/bez-native-dns" "$1" --owner-uid __BEZ_PROXY_UID__
    ;;
  vpn-on|vpn-off)
    bez_native_dns_trusted || { echo "bez: untrusted native VPN controller" >&2; exit 1; }
    exec "$support/runtime/bez-native-dns" "$1" --owner-uid __BEZ_PROXY_UID__
    ;;
  hosts-vpn2|hosts-vusa|hosts-fin|hosts-off|hosts-confirm-vpn2|hosts-confirm-vusa|hosts-confirm-fin)
    bez_native_dns_trusted || { echo "bez: untrusted native hosts controller" >&2; exit 1; }
    exec "$support/runtime/bez-native-dns" "$1" --owner-uid __BEZ_PROXY_UID__
    ;;
  dns-port-check|dns-guard-check)
    bez_native_dns_trusted || { echo "bez: untrusted native DNS controller" >&2; exit 1; }
    exec "$support/runtime/bez-native-dns" check --owner-uid __BEZ_PROXY_UID__
    ;;
  dns-on|dns-off|dns-service-on|dns-service-off|dns-sync-hosts|dns-health-config|dns-guarded-on)
    bez_native_dns_trusted || { echo "bez: untrusted native DNS controller" >&2; exit 1; }
    exec "$support/runtime/bez-native-dns" "${"$"}{1#dns-}" --owner-uid __BEZ_PROXY_UID__
    ;;
esac
`;

/** Addresses are installer-owned data; helper callers can only select a known edge. */
export function nativeHostsPolicy(): string {
  return JSON.stringify({
    schema: "bez.native-hosts-policy.v1",
    ownerUid: "__BEZ_NATIVE_UID__",
    edges: Object.fromEntries(getBezHostsTargets().map(edge => [edge.id, edge.ip])),
  }).replace('"__BEZ_NATIVE_UID__"', "__BEZ_NATIVE_UID__");
}
