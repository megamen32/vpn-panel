// Appended to exact checked-in preference functions only on a disposable runner.
import Darwin
let ownedRoot = URL(fileURLWithPath:"/Library/Application Support/BezVPN/isolated-expiry")
let isolatedID = ownedRoot.appendingPathComponent("isolated-dns.plist").path as CFString
let dnsJournal = ownedRoot.appendingPathComponent("dns-preimage.plist")
func require(_ value: Bool, _ why: String) throws { if !value { throw DnsError.failed(why) } }
func seed() throws {
    guard !FileManager.default.fileExists(atPath: isolatedID as String),
          let inventory = SCPreferencesCreate(nil, "Read-only interface inventory" as CFString, nil),
          let active = SCNetworkSetCopyCurrent(inventory),
          let services = SCNetworkSetCopyServices(active) as? [SCNetworkService],
          let interface = services.compactMap({ SCNetworkServiceGetInterface($0) }).first,
          let draft = SCPreferencesCreate(nil, "Isolated fixture writer" as CFString, isolatedID),
          let location = SCNetworkSetCreate(draft), let service = SCNetworkServiceCreate(draft,interface) else {
        throw DnsError.failed("no isolated fixture service")
    }
    try require(SCNetworkSetSetName(location,"Bez disposable" as CFString), "could not name isolated location")
    try require(SCNetworkSetAddService(location,service) && SCNetworkServiceSetEnabled(service,true)
                && SCNetworkSetSetCurrent(location), "could not configure isolated location")
    if SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeDNS) == nil {
        try require(SCNetworkServiceAddProtocolType(service,kSCNetworkProtocolTypeDNS),"could not add isolated DNS")
    }
    guard let dns = SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeDNS) else { throw DnsError.failed("no isolated DNS") }
    let prior:[String:Any] = [kSCPropNetDNSServerAddresses as String:["192.0.2.53"],
                              kSCPropNetDNSServerPort as String:5353,
                              kSCPropNetDNSSearchDomains as String:["untouched.invalid"]]
    try require(SCNetworkProtocolSetConfiguration(dns,prior as CFDictionary) && SCPreferencesCommitChanges(draft),
                "could not commit isolated preimage")
}
func isolatedDomains() throws -> [String]? {
    guard let prefs = SCPreferencesCreate(nil,"Fixture fresh readback" as CFString,isolatedID),
          let location = SCNetworkSetCopyCurrent(prefs),
          let services = SCNetworkSetCopyServices(location) as? [SCNetworkService], services.count == 1,
          let proto = SCNetworkServiceCopyProtocol(services[0], kSCNetworkProtocolTypeDNS) else { throw DnsError.failed("isolated readback unavailable") }
    return (SCNetworkProtocolGetConfiguration(proto) as? [String:Any])?[kSCPropNetDNSSearchDomains as String] as? [String]
}
do {
    var info=stat()
    guard geteuid()==0, lstat(ownedRoot.path,&info)==0, info.st_uid==0, info.st_mode & S_IFMT == S_IFDIR,
          info.st_mode & 0o777 == 0o700, CommandLine.arguments.count == 2 else { exit(2) }
    switch CommandLine.arguments[1] {
    case "seed": try seed()
    case "fixture-apply": try configure(action:"apply",snapshot:dnsJournal,target:nil,preferencesID:isolatedID)
    case "fixture-restore":
        try configure(action:"restore",snapshot:dnsJournal,target:nil,preferencesID:isolatedID)
        try require(try isolatedDomains() == ["untouched.invalid"], "unrelated search domains changed")
    case "watchdog-preimage": FileHandle.standardOutput.write(try watchdogDnsPreimage(preferencesID:isolatedID))
    default: exit(2)
    }
} catch {
    FileHandle.standardError.write(Data("isolated DNS fixture: \(error)\n".utf8))
    exit(1)
}
