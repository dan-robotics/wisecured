import Foundation

/// P8 "Copy report": the latest check as plain text for sharing (e.g. a tester sending results).
/// Network names, hardware IDs and local addresses are masked; public addresses (the evidence,
/// e.g. where a DNS answer was sent) and owners stay.
public enum ReportText {
    public static func make(_ report: Report, version: String, names: [String]) -> String {
        var lines: [String] = []
        lines.append("WiSecured \(version) report — \(report.date.formatted(date: .abbreviated, time: .shortened))")
        lines.append("Verdict: \(report.verdict.title)")
        lines.append(report.reason)
        var network = report.network.isWiFi ? "Wi-Fi · \(report.network.security)" : (report.network.interfaceName == nil ? "No network" : "Wired")
        network += report.network.vpnOn ? " · VPN on" : " · VPN off"
        lines.append("Network: \(network)")
        if let provider = report.provider { lines.append("Internet provider: \(provider.labelWithCountry)") }
        lines.append("")
        for f in report.findings {
            lines.append("[\(symbol(f.status))] \(f.id.title): \(f.summary)")
            lines.append("    Seen: \(f.seen)")
        }
        lines.append("")
        lines.append("Masked: network names, hardware IDs and local addresses. Public addresses are kept as evidence.")
        return mask(lines.joined(separator: "\n"), names: names + [report.network.ssid].compactMap { $0 })
    }

    static func symbol(_ status: CheckStatus) -> String {
        switch status {
        case .ok: return "OK"
        case .info: return "INFO"
        case .warn: return "WARN"
        case .danger: return "RED"
        case .unknown: return "?"
        }
    }

    /// Public DNS services' IPv6 addresses: evidence, not personal — kept.
    static let knownIPv6 = Set(Checker.Reference.allCases.map(\.plainDNSv6) + ["2606:4700:4700::1111", "2620:fe::9", "2001:4860:4860::8844"])

    /// Pure, tested: hides network names, MAC addresses, private/link-local IPv4 addresses and
    /// every IPv6 address except public DNS services' (an IPv6 address can identify a connection).
    public static func mask(_ text: String, names: [String]) -> String {
        var out = text
        for name in Set(names).filter({ !$0.isEmpty }).sorted(by: { $0.count > $1.count }) {
            out = out.replacingOccurrences(of: name, with: "‹network›")
        }
        let patterns = [
            #"\b[0-9a-fA-F]{1,2}(:[0-9a-fA-F]{1,2}){5}\b"#: "‹hw-id›",
            #"\b(10\.\d{1,3}|192\.168|172\.(1[6-9]|2\d|3[01])|169\.254)\.\d{1,3}\.\d{1,3}\b"#: "‹local›",
        ]
        for (pattern, replacement) in patterns {
            out = out.replacingOccurrences(of: pattern, with: replacement, options: .regularExpression)
        }
        // IPv6: candidates with at least two colons, checked by the system parser before masking.
        let v6 = try! NSRegularExpression(pattern: #"(?<![0-9A-Za-z:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:%[A-Za-z0-9]+)?"#)
        let source = out as NSString
        var result = "", last = 0
        for match in v6.matches(in: out, range: NSRange(location: 0, length: source.length)) {
            let found = source.substring(with: match.range)
            let bare = found.split(separator: "%").first.map(String.init) ?? found
            guard Owners.ipv6Bytes(bare) != nil, !knownIPv6.contains(bare.lowercased()) else { continue }
            result += source.substring(with: NSRange(location: last, length: match.range.location - last)) + "‹ipv6›"
            last = match.range.location + match.range.length
        }
        return result + source.substring(from: last)
    }
}
