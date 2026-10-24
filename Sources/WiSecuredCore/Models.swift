import Foundation

/// How one check came out. Ordered by severity for the verdict (unknown = could not run).
public enum CheckStatus: Int, Sendable, Comparable, Codable {
    case ok, info, warn, danger, unknown

    public static func < (a: CheckStatus, b: CheckStatus) -> Bool { a.rawValue < b.rawValue }
}

/// The ten checks, in the order the dropdown shows them.
public enum CheckID: String, CaseIterable, Sendable, Codable {
    case captivePortal, dnsInterception, dnsAnswers, dnssec, certificates,
         routerIdentity, networkDNS, systemProxy, pageIntegrity, wifiSecurity, networkMemory, routingHealth

    public var title: String {
        switch self {
        case .captivePortal: return "Captive portal"
        case .dnsInterception: return "DNS interception"
        case .dnsAnswers: return "DNS answers"
        case .dnssec: return "DNSSEC"
        case .certificates: return "Certificates"
        case .routerIdentity: return "Router identity"
        case .networkDNS: return "Network DNS server"
        case .systemProxy: return "System proxy"
        case .pageIntegrity: return "Page integrity"
        case .wifiSecurity: return "Wi-Fi security"
        case .networkMemory: return "Known network"
        case .routingHealth: return "Routing health"
        }
    }
}

/// One check's result in plain language: what was seen, what it most likely means (including
/// the harmless explanation when there is one) and what to do.
public struct Finding: Sendable, Identifiable, Equatable {
    public var id: CheckID
    public var status: CheckStatus
    /// Short result for the dropdown row, e.g. "Match Quad9".
    public var summary: String
    public var seen: String
    public var meaning: String
    public var action: String

    public init(_ id: CheckID, _ status: CheckStatus, summary: String, seen: String, meaning: String, action: String = "") {
        self.id = id
        self.status = status
        self.summary = summary
        self.seen = seen
        self.meaning = meaning
        self.action = action
    }
}

public enum Verdict: Sendable, Equatable {
    case safe, careful, danger, checking, offline

    public var title: String {
        switch self {
        case .safe: return "Looks safe"
        case .careful: return "Be careful"
        case .danger: return "Don't trust this network"
        case .checking: return "Checking…"
        case .offline: return "No network"
        }
    }
}

/// What the Mac's own connection looks like right now (all read locally).
public struct NetworkContext: Sendable, Equatable {
    public var interfaceName: String?
    public var isWiFi: Bool
    public var ssid: String?
    public var bssid: String?
    public var securityRaw: Int?
    public var security: String
    public var isExpensive: Bool
    public var router: String?
    public var routerMAC: String?
    public var otherIPsWithRouterMAC: [String]
    /// DNS servers the Mac actually uses right now (what lookups go to).
    public var dnsServers: [String]
    /// DNS servers the network handed out (DHCP) for the physical interface.
    public var dnsFromNetwork: [String]
    /// DNS servers set by hand on this Mac for that interface (System Settings or a script).
    public var dnsSetOnMac: [String]
    /// Tunnel interfaces that carry routes (utun/ppp/ipsec), e.g. corporate VPN clients, Tailscale.
    public var vpnInterfaces: [String]
    /// Interface the default route uses (a utun here means a full-tunnel VPN).
    public var defaultRouteInterface: String?
    /// The network's IPv6 router on the physical interface (link-local, without the %interface tag).
    public var routerIPv6: String?
    /// IPv6-only network: macOS translates IPv4 for apps (CLAT46, e.g. an iPhone hotspot on an
    /// IPv6-only mobile network). The IPv4 "router" 192.0.0.1 is then virtual.
    public var ipv6Only: Bool

    public init(interfaceName: String? = nil, isWiFi: Bool = false, ssid: String? = nil, bssid: String? = nil,
                securityRaw: Int? = nil, security: String = "unknown", isExpensive: Bool = false,
                router: String? = nil, routerMAC: String? = nil, otherIPsWithRouterMAC: [String] = [],
                dnsServers: [String] = [], dnsFromNetwork: [String] = [], dnsSetOnMac: [String] = [], vpnInterfaces: [String] = [], defaultRouteInterface: String? = nil,
                routerIPv6: String? = nil, ipv6Only: Bool = false) {
        self.interfaceName = interfaceName
        self.isWiFi = isWiFi
        self.ssid = ssid
        self.bssid = bssid
        self.securityRaw = securityRaw
        self.security = security
        self.isExpensive = isExpensive
        self.router = router
        self.routerMAC = routerMAC
        self.otherIPsWithRouterMAC = otherIPsWithRouterMAC
        self.dnsServers = dnsServers
        self.dnsFromNetwork = dnsFromNetwork
        self.dnsSetOnMac = dnsSetOnMac
        self.vpnInterfaces = vpnInterfaces
        self.defaultRouteInterface = defaultRouteInterface
        self.routerIPv6 = routerIPv6
        self.ipv6Only = ipv6Only
    }

    public var vpnOn: Bool { !vpnInterfaces.isEmpty }
    /// The router address the identity check watches: the real IPv6 router on an IPv6-only
    /// network (or one with no IPv4 router), else the IPv4 router.
    public var identityAddress: String? { (ipv6Only || router == nil) ? (routerIPv6 ?? router) : router }
    /// Every address the router answers on (IPv4 and IPv6), for "is this DNS the router?".
    public var routerAddresses: [String] { [router, routerIPv6].compactMap { $0 } }
    public var displayName: String { ssid ?? (isWiFi ? "Wi-Fi (name hidden)" : (interfaceName ?? "Network")) }
}

/// A device on the local network, by address and hardware ID.
public struct LocalDevice: Sendable, Equatable {
    public var address: String
    public var mac: String
    public init(address: String, mac: String) { self.address = address; self.mac = mac }
}

/// One full check: the network, every finding and the overall verdict.
public struct Report: Sendable {
    public var date: Date
    public var network: NetworkContext
    public var findings: [Finding]
    public var verdict: Verdict
    /// One or two sentences under the verdict.
    public var reason: String
    /// Who owns this network's public address (its internet provider), when looked up.
    public var provider: OwnerInfo?
    /// Public addresses the DNS answers check found rewritten, and their owners when known.
    public var rewrites: [String]
    public var owners: [String: OwnerInfo]
    /// A local DNS device the user could confirm as their filter (option D).
    public var filterCandidate: LocalDevice?

    public init(date: Date, network: NetworkContext, findings: [Finding], verdict: Verdict, reason: String,
                provider: OwnerInfo? = nil, rewrites: [String] = [], owners: [String: OwnerInfo] = [:], filterCandidate: LocalDevice? = nil) {
        self.date = date
        self.network = network
        self.findings = findings
        self.verdict = verdict
        self.reason = reason
        self.provider = provider
        self.rewrites = rewrites
        self.owners = owners
        self.filterCandidate = filterCandidate
    }

    public func finding(_ id: CheckID) -> Finding? { findings.first { $0.id == id } }
}
