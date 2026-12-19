import Foundation
import LightweightCodeRequirements
import Security
import Darwin

private struct FixtureCase {
    let name: String
    let binary: Int
    let requirement: Int
    let shouldRun: Bool
}

private func diagnostic(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

// An independent static control catches fixtures where the claimed path or
// CodeDirectory identity was wrong before calling Foundation. It cannot
// establish anything about what the kernel allowed to run.
private func diskIdentity(_ path: URL, _ hash: Data) -> String {
    var staticCode: SecStaticCode?
    var requirement: SecRequirement?
    let hex = hash.map { String(format: "%02x", $0) }.joined()
    let flags: SecCSFlags = []
    let expression = "cdhash H\"" + hex + "\""
    guard SecStaticCodeCreateWithPath(path as CFURL, flags, &staticCode) == errSecSuccess,
          let staticCode,
          SecRequirementCreateWithString(expression as CFString, flags, &requirement) == errSecSuccess,
          let requirement else { return "unknown" }
    switch SecStaticCodeCheckValidity(staticCode, flags, requirement) {
    case errSecSuccess: return "match"
    case errSecCSReqFailed: return "mismatch"
    default: return "unknown"
    }
}

private func launchVerdict(shouldRun: Bool, started: Bool, ran: Bool, status: Int32?, bySignal: Bool) -> String {
    if shouldRun && started && ran && status == 0 && !bySignal { return "ran" }
    if ran { return "unexpected-run" }
    // A generic launch exception or an application exit alone is not denial.
    // These fixtures only write the marker or return a normal exit, not SIGKILL.
    if !shouldRun && started && bySignal && status == SIGKILL { return "denied" }
    return "unknown"
}

@available(macOS 14.4, *)
func runFixture(_ root: URL, _ hashes: [Data]) throws {
    let cases = [
        FixtureCase(name: "match-a", binary: 0, requirement: 0, shouldRun: true),
        FixtureCase(name: "match-b", binary: 1, requirement: 1, shouldRun: true),
        FixtureCase(name: "cross-a", binary: 0, requirement: 1, shouldRun: false),
        FixtureCase(name: "cross-b", binary: 1, requirement: 0, shouldRun: false),
    ]
    var accepted = true
    for fixtureCase in cases {
        let marker = root.appendingPathComponent("marker-" + fixtureCase.name)
        let executable = root.appendingPathComponent(fixtureCase.binary == 0 ? "fixture-a" : "fixture-b")
        let hash = hashes[fixtureCase.requirement]
        let diskVerdict = diskIdentity(executable, hash)
        diagnostic("fixture-disk=\(fixtureCase.name) verdict=\(diskVerdict)")
        guard diskVerdict == (fixtureCase.shouldRun ? "match" : "mismatch") else {
            accepted = false
            continue
        }
        let child = Process()
        child.executableURL = executable
        child.arguments = [marker.path]
        child.environment = [:]
        child.launchRequirement = try LaunchCodeRequirement.allOf { CodeDirectoryHash(hash) }
        guard child.launchRequirement != nil else {
            accepted = false
            continue
        }
        var started = false
        do {
            try child.run()
            started = true
            child.waitUntilExit()
        } catch { }
        let ran = FileManager.default.fileExists(atPath: marker.path)
        let status = started ? child.terminationStatus : nil
        let bySignal = started && child.terminationReason == .uncaughtSignal
        let verdict = launchVerdict(shouldRun: fixtureCase.shouldRun, started: started, ran: ran, status: status, bySignal: bySignal)
        let reason = started ? (bySignal ? "signal" : "exit") : "run-error"
        diagnostic("fixture-case=\(fixtureCase.name) started=\(started) status=\(status.map { String($0) } ?? "none") marker=\(ran) terminal=\(reason) verdict=\(verdict)")
        if verdict != (fixtureCase.shouldRun ? "ran" : "denied") { accepted = false }
        print(fixtureCase.name + ":" + verdict)
    }
    guard accepted else { throw NSError(domain: "BezLaunchFixture", code: 3) }
}
func decodeHash(_ encoded: String) throws -> Data {
    guard encoded.utf8.count == 40 else { throw NSError(domain: "BezLaunchFixtureInvalidHash", code: 4) }
    var bytes = Data()
    var cursor = encoded.startIndex
    while cursor < encoded.endIndex {
        let next = encoded.index(cursor, offsetBy: 2)
        guard let byte = UInt8(encoded[cursor..<next], radix: 16) else {
            throw NSError(domain: "BezLaunchFixtureInvalidHash", code: 4)
        }
        bytes.append(byte)
        cursor = next
    }
    return bytes
}

guard CommandLine.arguments.count == 4, #available(macOS 14.4, *) else {
    throw NSError(domain: "BezLaunchFixtureRequiresMacOS14_4", code: 1)
}
try runFixture(URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true), CommandLine.arguments[2...3].map(decodeHash))
