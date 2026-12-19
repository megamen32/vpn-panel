// Appended to the production helper only for the disposable native test.
import Darwin

func requireFixture(_ condition: Bool, _ why: String) throws {
    if !condition { throw DnsError.failed(why) }
}
func inactiveDNS(_ preferences: SCPreferences, _ id: String) throws -> SCNetworkProtocol {
    guard SCNetworkSetCopyCurrent(preferences) == nil,
          let service = SCNetworkServiceCopy(preferences, id as CFString),
          !SCNetworkServiceGetEnabled(service),
          let dns = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) else {
        throw DnsError.failed("fixture DNS does not belong to an inactive service in an inactive store")
    }
    return dns
}
func fixture(_ directory: URL, port: Int) throws {
    let addressKey = kSCPropNetDNSServerAddresses as String
    let portKey = kSCPropNetDNSServerPort as String
    let domains = kSCPropNetDNSSearchDomains as String
    guard let inventory = SCPreferencesCreate(nil, "Read-only interface inventory" as CFString, nil),
          let active = SCNetworkSetCopyCurrent(inventory),
          let services = SCNetworkSetCopyServices(active) as? [SCNetworkService],
          let interface = services.compactMap({ SCNetworkServiceGetInterface($0) }).first else {
        throw DnsError.failed("fixture could not read an interface")
    }
    let preimages: [[String: Any]] = [[addressKey: ["192.0.2.53"], portKey: 5353], [:]]
    for (index, original) in preimages.enumerated() {
        let path = directory.appendingPathComponent("isolated-\(index).plist")
        let journal = directory.appendingPathComponent("restore-\(index).plist")
        try requireFixture(!FileManager.default.fileExists(atPath: path.path), "fixture plist already present")
        let prefsID = path.path as CFString
        let serviceID: String
        do {
            guard let draft = SCPreferencesCreate(nil, "Private DNS fixture seed" as CFString, prefsID),
                  let service = SCNetworkServiceCreate(draft, interface),
                  let id = SCNetworkServiceGetServiceID(service) as String? else {
                throw DnsError.failed("could not create fixture service")
            }
            serviceID = id
            try requireFixture(SCNetworkServiceSetEnabled(service, false), "cannot disable fixture service")
            if SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS) == nil {
                try requireFixture(SCNetworkServiceAddProtocolType(service, kSCNetworkProtocolTypeDNS), "cannot add fixture DNS")
            }
            let dns = try inactiveDNS(draft, serviceID)
            let owned: [String: Any] = [addressKey: ["127.0.0.1"], portKey: port, domains: ["untouched.invalid"]]
            try requireFixture(SCNetworkProtocolSetConfiguration(dns, owned as CFDictionary), "cannot seed fixture DNS")
            guard SCPreferencesCommitChanges(draft) else {
                throw DnsError.failed("cannot commit isolated fixture preferences (SCError \(SCError()))")
            }
        }
        try PropertyListSerialization.data(fromPropertyList: [serviceID: original], format: .binary, options: 0)
          .write(to: journal, options: .atomic)
        try configure(action: "restore", snapshot: journal, target: serviceID, preferencesID: prefsID)
        guard let verify = SCPreferencesCreate(nil, "Independent DNS fixture readback" as CFString, prefsID) else {
            throw DnsError.failed("cannot reopen fixture store")
        }
        let dns = try inactiveDNS(verify, serviceID)
        let actual = SCNetworkProtocolGetConfiguration(dns) as? [String: Any] ?? [:]
        let actualPreimage = actual.filter { $0.key == addressKey || $0.key == portKey }
        try requireFixture(NSDictionary(dictionary: actualPreimage).isEqual(to: original), "DNS preimage differs")
        try requireFixture(actual[domains] as? [String] == ["untouched.invalid"], "unrelated search domains changed")
        let journalValue = try PropertyListSerialization.propertyList(from: Data(contentsOf: journal), format: nil)
        try requireFixture((journalValue as? [String: Any])?.isEmpty == true, "rollback journal not completed")
        print(index == 0 ? "explicit-preimage:restored" : "missing-preimage:restored")
    }
}
func physicalPath(_ path: String) throws -> String {
    guard let resolved = realpath(path, nil) else {
        throw DnsError.failed("fixture scratch path cannot be resolved")
    }
    defer { free(resolved) }
    return String(cString: resolved)
}

guard CommandLine.arguments.count == 2 else { exit(2) }
do {
    let path = try physicalPath(CommandLine.arguments[1])
    let scratchRoot = try physicalPath("/tmp")
    let name = String(path.split(separator: "/").last ?? "")
    guard geteuid() == 0 else { throw DnsError.failed("fixture must have sudo on its hosted runner") }
    guard name.range(of: "^bez-dns-restore-[A-Za-z0-9]{6}$", options: .regularExpression) != nil,
          path == scratchRoot + "/" + name else {
        throw DnsError.failed("fixture scratch path must be a uniquely named direct child of the system temp root")
    }
    let canonical = URL(fileURLWithPath: path, isDirectory: true)
    var directory = stat()
    guard lstat(canonical.path, &directory) == 0, directory.st_mode & S_IFMT == S_IFDIR else {
        throw DnsError.failed("fixture scratch path is not a directory")
    }
    guard directory.st_uid >= 500, directory.st_mode & 0o077 == 0 else {
        throw DnsError.failed("fixture scratch must be non-root-owned and private")
    }
    try fixture(canonical, port: __BEZ_FIXTURE_DNS_PORT__)
} catch {
    FileHandle.standardError.write(Data("DNS fixture: \(error)\n".utf8))
    exit(1)
}
