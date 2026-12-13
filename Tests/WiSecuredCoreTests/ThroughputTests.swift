import XCTest
@testable import WiSecuredCore

// 0.6.0 Speed widget: rate maths and unit formatting (simulated counters only).

final class ThroughputTests: XCTestCase {
    let t0 = Date(timeIntervalSince1970: 1_000_000)

    func testRateFromTwoReadings() {
        let a = ByteCounters(received: 1_000_000, sent: 500_000, at: t0)
        let b = ByteCounters(received: 13_400_000, sent: 800_000, at: t0.addingTimeInterval(1))
        let s = Speed.between(a, b)
        XCTAssertEqual(s.down, 12_400_000, accuracy: 0.1)
        XCTAssertEqual(s.up, 300_000, accuracy: 0.1)
    }

    func testCounterResetIsZeroNotASpike() {
        let a = ByteCounters(received: 9_000_000_000, sent: 9_000_000_000, at: t0)
        let b = ByteCounters(received: 1_000, sent: 2_000, at: t0.addingTimeInterval(1))
        XCTAssertEqual(Speed.between(a, b), .zero, "switching networks / waking from sleep")
    }

    func testNoTimePassedIsZero() {
        let a = ByteCounters(received: 0, sent: 0, at: t0)
        XCTAssertEqual(Speed.between(a, ByteCounters(received: 5_000, sent: 0, at: t0)), .zero)
    }

    func testFixedUnits() {
        XCTAssertEqual(SpeedUnit.kb.format(12_400_000), "12400 KB/s")
        XCTAssertEqual(SpeedUnit.mb.format(12_400_000), "12.4 MB/s")
        XCTAssertEqual(SpeedUnit.gb.format(12_400_000), "0.01 GB/s")
        XCTAssertEqual(SpeedUnit.mb.format(300_000), "0.30 MB/s")
    }

    func testAutoUnits() {
        XCTAssertEqual(SpeedUnit.auto.format(0), "0.00 KB/s")
        XCTAssertEqual(SpeedUnit.auto.format(850), "0.85 KB/s")
        XCTAssertEqual(SpeedUnit.auto.format(450_000), "450 KB/s")
        XCTAssertEqual(SpeedUnit.auto.format(12_400_000), "12.4 MB/s")
        XCTAssertEqual(SpeedUnit.auto.format(1_250_000_000), "1.25 GB/s")
    }

    func testBits() {
        XCTAssertEqual(SpeedUnit.mb.format(12_400_000, bits: true), "99.2 Mb/s")
        XCTAssertEqual(SpeedUnit.auto.format(125_000_000, bits: true), "1.00 Gb/s")
    }

    func testBytesForTotals() {
        let a = ByteCounters(received: 1_000, sent: 2_000, at: t0)
        let b = ByteCounters(received: 5_000, sent: 2_500, at: t0.addingTimeInterval(5))
        XCTAssertEqual(Speed.bytes(a, b).down, 4_000)
        XCTAssertEqual(Speed.bytes(a, b).up, 500)
        XCTAssertEqual(Speed.bytes(b, a).down, 0, "counter reset adds nothing")
    }

    func testTotalFormat() {
        XCTAssertEqual(formatTotal(850_000), "850 KB")
        XCTAssertEqual(formatTotal(12_400_000), "12.4 MB")
        XCTAssertEqual(formatTotal(1_240_000_000), "1.24 GB")
        XCTAssertEqual(formatTotal(2_050_000_000_000), "2.05 TB")
    }

    func testHistoryKeepsLast60() {
        var h = SpeedHistory(capacity: 60)
        for i in 0..<75 { h.append(Speed(down: Double(i), up: 0)) }
        XCTAssertEqual(h.samples.count, 60)
        XCTAssertEqual(h.samples.first?.down, 15)
        XCTAssertEqual(h.peakDown, 74)
    }

    func testLiveCountersReadable() {
        // Real read on this Mac: must not crash; at least one link is up on a dev machine.
        if let c = ByteCounters.read() { XCTAssertGreaterThan(c.received, 0) }
    }
}
