import Foundation
import CNetInfo

/// 0.6.0 Speed widget: live download / upload speed from macOS's own interface byte counters.
/// Read-only, no network traffic, no permissions.

/// One reading of the counters (bytes since boot).
public struct ByteCounters: Sendable, Equatable {
    public var received: UInt64
    public var sent: UInt64
    public var at: Date
    public init(received: UInt64, sent: UInt64, at: Date) {
        self.received = received
        self.sent = sent
        self.at = at
    }

    /// Reads the physical links' counters now; nil if the kernel refused or no link is up.
    public static func read(now: Date = Date()) -> ByteCounters? {
        var bytesIn: UInt64 = 0, bytesOut: UInt64 = 0
        guard wn_link_bytes(&bytesIn, &bytesOut) > 0 else { return nil }
        return ByteCounters(received: bytesIn, sent: bytesOut, at: now)
    }
}

/// Download / upload speed in bytes per second.
public struct Speed: Sendable, Equatable {
    public var down: Double
    public var up: Double
    public init(down: Double, up: Double) {
        self.down = down
        self.up = up
    }
    public static let zero = Speed(down: 0, up: 0)

    /// Bytes moved between two readings; a counter that went backwards counts as 0.
    public static func bytes(_ old: ByteCounters, _ new: ByteCounters) -> (down: UInt64, up: UInt64) {
        (new.received >= old.received ? new.received - old.received : 0,
         new.sent >= old.sent ? new.sent - old.sent : 0)
    }

    /// Speed between two readings. A counter that went backwards (a link went down, you switched
    /// networks, the Mac woke from sleep) counts as 0 for that tick, never as a huge spike.
    public static func between(_ old: ByteCounters, _ new: ByteCounters) -> Speed {
        let seconds = new.at.timeIntervalSince(old.at)
        guard seconds > 0.05 else { return .zero }
        func rate(_ a: UInt64, _ b: UInt64) -> Double { b >= a ? Double(b - a) / seconds : 0 }
        return Speed(down: rate(old.received, new.received), up: rate(old.sent, new.sent))
    }
}

/// How speeds are shown: a fixed unit or Auto, in bytes (MB/s) or bits (Mb/s, like broadband ads).
public enum SpeedUnit: String, CaseIterable, Sendable {
    case auto, kb, mb, gb

    public var label: String {
        switch self {
        case .auto: return "Auto"
        case .kb: return "KB"
        case .mb: return "MB"
        case .gb: return "GB"
        }
    }

    /// "12.4 MB/s" (bytes) or "99.2 Mb/s" (bits). 1 KB = 1000 bytes, as macOS shows sizes.
    public func format(_ bytesPerSecond: Double, bits: Bool = false) -> String {
        let value = max(0, bytesPerSecond) * (bits ? 8 : 1)
        let unit: SpeedUnit
        if self == .auto {
            unit = value >= 1e9 ? .gb : value >= 1e6 ? .mb : .kb
        } else {
            unit = self
        }
        let divisor: Double = unit == .gb ? 1e9 : unit == .mb ? 1e6 : 1e3
        let scaled = value / divisor
        let digits = scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2
        let number = String(format: "%.\(digits)f", scaled)
        let suffix = bits ? unit.label.replacingOccurrences(of: "B", with: "b") : unit.label
        return "\(number) \(suffix)/s"
    }
}

/// A total amount: "850 KB", "12.4 MB", "1.24 GB", "2.05 TB" (1 KB = 1000 bytes).
public func formatTotal(_ bytes: Double) -> String {
    let v = max(0, bytes)
    let (div, unit): (Double, String) = v >= 1e12 ? (1e12, "TB") : v >= 1e9 ? (1e9, "GB") : v >= 1e6 ? (1e6, "MB") : (1e3, "KB")
    let scaled = v / div
    let digits = scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2
    return String(format: "%.\(digits)f", scaled) + " " + unit
}

/// A fixed-length history for the mini graphs (oldest first).
public struct SpeedHistory: Sendable {
    public private(set) var samples: [Speed] = []
    public let capacity: Int
    public init(capacity: Int = 60) { self.capacity = capacity }

    public mutating func append(_ speed: Speed) {
        samples.append(speed)
        if samples.count > capacity { samples.removeFirst(samples.count - capacity) }
    }

    public var peakDown: Double { samples.map(\.down).max() ?? 0 }
    public var peakUp: Double { samples.map(\.up).max() ?? 0 }
}
