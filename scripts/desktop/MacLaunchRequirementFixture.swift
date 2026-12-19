import Foundation
import LightweightCodeRequirements

@available(macOS 14.4, *)
func runFixture(_ root: URL, _ hashes: [Data]) throws {
    for (name, binary, requirement, shouldRun) in [
        ("match-a", 0, 0, true), ("match-b", 1, 1, true),
        ("cross-a", 0, 1, false), ("cross-b", 1, 0, false)
    ] {
        let marker = root.appendingPathComponent("marker-" + name)
        let child = Process()
        child.executableURL = root.appendingPathComponent(binary == 0 ? "fixture-a" : "fixture-b")
        child.arguments = [marker.path]
        child.environment = [:]
        child.launchRequirement = try LaunchCodeRequirement.allOf {
            CodeDirectoryHash(hashes[requirement])
        }
        var started = false
        var launchFailed = false
        do {
            try child.run()
            started = true
            child.waitUntilExit()
        } catch {
            launchFailed = true
        }
        let ran = FileManager.default.fileExists(atPath: marker.path)
        let status = started ? String(child.terminationStatus) : "none"
        let reason = started ? (child.terminationReason == .exit ? "exit" : "signal") :
            (launchFailed ? "run-error" : "not-started")
        let diagnostic = "fixture-case=\(name) started=\(started) status=\(status) marker=\(ran) terminal=\(reason)\n"
        FileHandle.standardError.write(Data(diagnostic.utf8))
        if shouldRun {
            guard started, ran, child.terminationStatus == 0 else {
                throw NSError(domain: "BezLaunchFixture", code: 2)
            }
        } else {
            guard !ran, !started || child.terminationStatus != 0 else {
                throw NSError(domain: "BezLaunchFixture", code: 3)
            }
        }
        print(name + (ran ? ":ran" : ":denied"))
    }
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
