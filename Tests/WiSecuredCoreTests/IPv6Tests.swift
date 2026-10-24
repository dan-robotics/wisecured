import XCTest
@testable import WiSecuredCore

// 0.5.1: IPv6-only networks (an iPhone hotspot on an IPv6-only mobile network, measured
// 2026-10-24: CLAT46, virtual IPv4 router 192.0.0.1, real router + DNS at fe80::…; example addresses below), the
// false-green fix, IPv6 owner lookups and IPv6 masking. Simulated readings only.

final class IPv6OnlyTests: XCTestCase {
    let iPhone = "fe80::1234:56ff:fe78:9abc"

    func testInterceptionNeverGreenWithoutATest() {
        let down: (answered: Bool, outcome: DNSOutcome) = (false, .error("Network is down"))
        let quiet: (answered: Bool, outcome: DNSOutcome) = (false, .noAnswer)
        let answered: (answered: Bool, outcome: DNSOutcome) = (true, .addresses(["1.1.1.1"]))
        XCTAssertNil(Checks.interceptionAnswered(v4: down, v6: down), "nothing could be sent")
        XCTAssertEqual(Checks.dnsInterception(testNetAnswered: Checks.interceptionAnswered(v4: down, v6: down)).status, .unknown)
        XCTAssertEqual(Checks.interceptionAnswered(v4: down, v6: quiet), false, "IPv6-only: the IPv6 test ran")
        XCTAssertEqual(Checks.interceptionAnswered(v4: quiet, v6: down), false, "IPv4-only: the IPv4 test ran")
        XCTAssertEqual(Checks.interceptionAnswered(v4: down, v6: answered), true)
        XCTAssertEqual(Checks.dnsInterception(testNetAnswered: true).status, .warn)
    }

    func testIdentityUsesTheRealRouter() {
        let clat = NetworkContext(router: "192.0.0.1", routerIPv6: iPhone, ipv6Only: true)
        XCTAssertEqual(clat.identityAddress, iPhone)
        XCTAssertEqual(clat.routerAddresses, ["192.0.0.1", iPhone])
        XCTAssertEqual(NetworkContext(router: "192.168.1.1", routerIPv6: "fe80::1", ipv6Only: false).identityAddress, "192.168.1.1")
        XCTAssertEqual(NetworkContext(router: nil, routerIPv6: "fe80::1").identityAddress, "fe80::1", "IPv6 without any IPv4 router")
        let f = Checks.routerIdentity(router: clat.identityAddress, mac: "02:11:22:33:44:55", otherIPs: [], previousMAC: nil)
        XCTAssertEqual(f.status, .ok)
        XCTAssertTrue(f.seen.contains(iPhone), f.seen)
    }

    func testNetworkDNSRecognisesTheIPv6Router() {
        let f = Checks.networkDNS(servers: [iPhone], router: "192.0.0.1", routerAlternatives: [iPhone])
        XCTAssertEqual(f.summary, "The router")
        XCTAssertEqual(Checks.networkDNS(servers: [iPhone + "%en0"], router: "192.0.0.1", routerAlternatives: [iPhone]).summary, "The router")
        // Without knowing the IPv6 router it was "Another local device" (0.5.0).
        XCTAssertEqual(Checks.networkDNS(servers: [iPhone], router: "192.0.0.1").summary, "Another local device")
    }

    func testLinkLocalScope() {
        XCTAssertEqual(NetIO.scoped(iPhone, interface: "en0"), iPhone + "%en0")
        XCTAssertEqual(NetIO.scoped(iPhone + "%en0", interface: "en0"), iPhone + "%en0")
        XCTAssertEqual(NetIO.scoped("FE80::1", interface: "en0"), "FE80::1%en0")
        XCTAssertEqual(NetIO.scoped("192.168.1.1", interface: "en0"), "192.168.1.1")
        XCTAssertEqual(NetIO.scoped("2620:fe::fe", interface: "en0"), "2620:fe::fe")
        XCTAssertEqual(NetIO.scoped(iPhone, interface: nil), iPhone)
    }

    func testReferencesOverIPv6() {
        XCTAssertEqual(Checker.Reference.quad9.plainDNSv6, "2620:fe::fe")
        XCTAssertEqual(Checker.Reference.quad9.dohV6.absoluteString, "https://[2620:fe::fe]/dns-query")
        XCTAssertEqual(Checker.Reference.adguard.dohV6CertificateName, "dns.adguard-dns.com")
        XCTAssertEqual(Checker.Reference.dns4eu.dohV6CertificateName, "protective.joindns4.eu")
        XCTAssertNil(Checker.Reference.google.dohV6CertificateName)
        XCTAssertEqual(Checks.testNetDNS6, "2001:db8::53")
    }
}

final class IPv6OwnerAndMaskTests: XCTestCase {
    func testIPv6Registries() {
        XCTAssertEqual(Owners.registry(for: "2a00:aaaa:bbbb:cccc::1"), .ripe)
        XCTAssertEqual(Owners.registry(for: "2606:4700:4700::1111"), .arin)
        XCTAssertEqual(Owners.registry(for: "2400:cb00::1"), .apnic)
        XCTAssertEqual(Owners.registry(for: "2800:3f0::1"), .lacnic)
        XCTAssertEqual(Owners.registry(for: "2c0f:fb50::1"), .afrinic)
        XCTAssertNil(Owners.registry(for: "fe80::1"))
        XCTAssertNil(Owners.registry(for: "2001:db8::53"), "documentation prefix")
        XCTAssertTrue(Owners.isPublic("2620:fe::fe"))
        XCTAssertTrue(Owners.isPublic("90.207.238.183"))
        XCTAssertFalse(Owners.isPublic("fd7a:115c:a1e0::53"), "unique local (Tailscale)")
        XCTAssertTrue(Owners.ipv6(Owners.ipv6Bytes("2001:4201::1")!, in: "2001:4200::/23"))
        XCTAssertFalse(Owners.ipv6(Owners.ipv6Bytes("2001:4400::1")!, in: "2001:4200::/23"))
    }

    func testCopyReportMasksIPv6() {
        let text = "DNS fe80::1234:56ff:fe78:9abc%en0 · this Mac 2a00:aaaa:bbbb:cccc:1:2:3:4 · Quad9 2620:fe::fe · at 12:21:05 · hw aa:bb:cc:dd:ee:ff"
        let masked = ReportText.mask(text, names: [])
        XCTAssertFalse(masked.contains("fe80"), masked)
        XCTAssertFalse(masked.contains("2a00:aaaa"), masked)
        XCTAssertTrue(masked.contains("2620:fe::fe"), "public DNS service stays: \(masked)")
        XCTAssertTrue(masked.contains("12:21:05"), "times are not addresses: \(masked)")
        XCTAssertFalse(masked.contains("aa:bb:cc"), masked)
        XCTAssertEqual(masked.components(separatedBy: "‹ipv6›").count - 1, 2)
    }

    func testRewriteWordingShowsTheRightAnswer() {
        let r = Checks.AnchorReading(name: "one.one.one.one", expected: ["1.1.1.1", "1.0.0.1"],
                                     network: .addresses(["90.207.238.183"]), reference: .addresses(["1.1.1.1", "1.0.0.1"]))
        let f = Checks.dnsAnswers([r], server: "192.168.0.1")
        XCTAssertTrue(f.seen.hasPrefix("Your DNS (192.168.0.1) answered 1 of the 1 test names differently from encrypted Quad9."), f.seen)
        XCTAssertTrue(f.seen.contains("Quad9 says 1.0.0.1, 1.1.1.1"), f.seen)
    }
}
