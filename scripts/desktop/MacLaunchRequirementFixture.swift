import Foundation
import LightweightCodeRequirements

@available(macOS 14.4, *)
func runFixture(_ root: URL) throws {
    let labels = ["com.bezrabotnyi.fixture.launch-a", "com.bezrabotnyi.fixture.launch-b"]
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
            SigningIdentifier(labels[requirement])
        }
        var started = false
        do {
            try child.run()
            started = true
            child.waitUntilExit()
        } catch {
            if shouldRun { throw error }
        }
        let ran = FileManager.default.fileExists(atPath: marker.path)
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
guard CommandLine.arguments.count == 2, #available(macOS 14.4, *) else {
    throw NSError(domain: "BezLaunchFixtureRequiresMacOS14_4", code: 1)
}
try runFixture(URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true))
