import Foundation
import Darwin
import SystemConfiguration

// Disposable test service in the actual current set, with DNS only and no
// IPv4/IPv6 protocol of its own. Never edit the original service.
enum LabError: Error { case refused }
let name = "Bez hosted package watchdog DNS fixture"
let dnsType = kSCNetworkProtocolTypeDNS

func primaryIDs() -> Set<String> {
    guard let store = SCDynamicStoreCreate(nil, name as CFString, nil, nil) else { return [] }
    return Set(["IPv4", "IPv6"].compactMap { family in
        let key = "State:/Network/Global/\(family)" as CFString
        return (SCDynamicStoreCopyValue(store, key) as? [String:Any])?["PrimaryService"] as? String
    })
}
func fixture(_ args: [String]) throws {
    guard getuid() == 0, geteuid() == 0,
          let prefs = SCPreferencesCreate(nil, name as CFString, nil), SCPreferencesLock(prefs, true)
    else { throw LabError.refused }
    defer { SCPreferencesUnlock(prefs) }
    SCPreferencesSynchronize(prefs)
    guard let location = SCNetworkSetCopyCurrent(prefs),
          let locationID = SCNetworkSetGetSetID(location) as String?,
          let services = SCNetworkSetCopyServices(location) as? [SCNetworkService], !primaryIDs().isEmpty
    else { throw LabError.refused }
    if args == ["create"] {
        guard !services.contains(where: { SCNetworkServiceGetName($0) as String? == name }),
              let primary = primaryIDs().sorted().first,
              let source = SCNetworkServiceCopy(prefs, primary as CFString),
              let interface = SCNetworkServiceGetInterface(source),
              let child = SCNetworkServiceCreate(prefs, interface),
              let protocols = SCNetworkServiceCopyProtocols(child) as? [SCNetworkProtocol]
        else { throw LabError.refused }
        for item in protocols {
            guard let kind = SCNetworkProtocolGetProtocolType(item), CFEqual(kind, dnsType) || SCNetworkServiceRemoveProtocolType(child, kind)
            else { throw LabError.refused }
        }
        if SCNetworkServiceCopyProtocol(child, dnsType) == nil {
            guard SCNetworkServiceAddProtocolType(child, dnsType) else { throw LabError.refused }
        }
        guard SCNetworkServiceCopyProtocol(child, kSCNetworkProtocolTypeIPv4) == nil,
              SCNetworkServiceCopyProtocol(child, kSCNetworkProtocolTypeIPv6) == nil,
              SCNetworkServiceSetName(child, name as CFString), SCNetworkServiceSetEnabled(child, true),
              let id = SCNetworkServiceGetServiceID(child) as String?, !primaryIDs().contains(id),
              SCNetworkSetAddService(location, child), SCPreferencesCommitChanges(prefs)
        else { throw LabError.refused }
        print(locationID); print(id)
    } else {
        guard args.count == 3, args[1] == locationID,
              let service = services.first(where: { SCNetworkServiceGetServiceID($0) as String? == args[2] }),
              SCNetworkServiceGetName(service) as String? == name,
              !primaryIDs().contains(args[2]),
              SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeIPv4) == nil,
              SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeIPv6) == nil,
              let dns = SCNetworkServiceCopyProtocol(service, dnsType) else { throw LabError.refused }
        switch args[0] {
        case "read":
            let configuration = SCNetworkProtocolGetConfiguration(dns) as? [String:Any] ?? [:]
            let target = configuration[kSCPropNetDNSServerAddresses as String] as? [String]
            let port = configuration[kSCPropNetDNSServerPort as String] as? Int
            print(target == ["127.0.0.1"] && port == 28153 ? "guarded-dns-applied" : "guarded-dns-not-applied")
        case "remove":
            guard SCNetworkServiceRemove(service), SCPreferencesCommitChanges(prefs), SCPreferencesApplyChanges(prefs)
            else { throw LabError.refused }
        default: throw LabError.refused
        }
    }
}

do { try fixture(Array(CommandLine.arguments.dropFirst())) }
catch { FileHandle.standardError.write(Data("disposable DNS-only test service refused\n".utf8)); exit(1) }
