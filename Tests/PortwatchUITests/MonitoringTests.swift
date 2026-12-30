import Foundation
import PortwatchCore
import SwiftUI
import Testing

@testable import Portwatch

@Test func oneMinuteBetweenAutomaticChecks() {
  let start = ContinuousClock.now
  var schedule = CheckSchedule()
  #expect(schedule.isDue(at: start))
  schedule.record(start: start, failed: false)
  #expect(!schedule.isDue(at: start.advanced(by: .seconds(59))))
  #expect(schedule.isDue(at: start.advanced(by: .seconds(60))))
  let manual = start.advanced(by: .seconds(20))
  schedule.record(start: manual, failed: false)
  #expect(!schedule.isDue(at: start.advanced(by: .seconds(61))))
  #expect(schedule.isDue(at: manual.advanced(by: .seconds(60))))
}

@Test func failedChecksBackOffAndRecover() {
  var time = ContinuousClock.now
  var schedule = CheckSchedule()
  for delay in [120, 240, 480, 600, 600] {
    schedule.record(start: time, failed: true)
    time = time.advanced(by: .seconds(delay))
    #expect(!schedule.isDue(at: time.advanced(by: .seconds(-1))))
    #expect(schedule.isDue(at: time))
  }
  schedule.record(start: time, failed: false)
  #expect(schedule.isDue(at: time.advanced(by: .seconds(60))))
}

@Test func trafficZeroIsNumeric() {
  #expect(bytes(0).contains("0"))
}

@Test func aggregateUsesBothProtocolsOnceAcrossModes() {
  let now = Date(timeIntervalSince1970: 1_800_000_000)
  var profile = Profile(serverID: UUID(), name: "Fixture")
  profile.credentials = [
    .vlessXHTTP(uuid: UUID(), modes: [.packetUp, .auto]), .hysteria2(auth: "fixture-only"),
  ]
  profile.bindings = [.vless: "a", .hysteria2: "b"]
  var first = Traffic()
  first.up = 100
  first.active = 1_799_999_800
  var second = Traffic()
  second.down = 250
  second.active = 1_799_999_900
  var reading = Reading()
  reading.totals[.all] = ["a": first, "b": second]
  reading.totals[.month] = reading.totals[.all]
  let summary = ProfileSummary([profile], reading: reading, period: .month, now: now)
  #expect(summary.active == 1)
  #expect(summary.traffic?.volume == 350)
  #expect(summary.peak == 350)
  #expect(
    ProfileSummary([profile], reading: reading, period: .all, now: now.addingTimeInterval(301))
      .active == 0)
  #expect(ProfileSummary([profile], reading: Reading(), period: .month, now: now).traffic == nil)
}

@Test func ratesUseOnlyConsecutiveSamples() throws {
  func sample(_ at: Int64, _ volume: Int64) throws -> Reading {
    var reading = Reading()
    let status = try JSONDecoder().decode(
      Status.self,
      from: Data(
        """
        {"schema":1,"version":"0.3.1","xray":"active","hysteria":"active","tcp":true,"udp":true,"collected":\(at),"rate":3}
        """.utf8))
    reading.state.record(status, external: true, at: Date())
    var traffic = Traffic()
    traffic.down = volume
    traffic.up = volume * 2
    reading.totals[.all] = ["a": traffic]
    return reading
  }
  var next = try sample(1_800_000_060, 120)
  next.updateRates(from: try sample(1_800_000_000, 60))
  #expect(next.rates?.down == 1)
  #expect(next.rates?.up == 2)
  next.updateRates(from: try sample(1_799_999_940, 0))
  #expect(next.rates == nil)
  next.updateRates(from: try sample(1_800_000_000, 500))
  #expect(next.rates == nil)
}

@Test func devicesFitWithoutScrollingAtRestoredHeight() {
  let layout = RowLayout(count: 5, available: 269)
  #expect(!layout.scrolls)
  #expect(layout.height * 5 <= 269)
  #expect(RowLayout(count: 5, available: 230).scrolls == false)
  #expect(RowLayout(count: 5, available: 229).scrolls)
  #expect(RowLayout(count: 0, available: 0).scrolls == false)
  #expect(RowLayout(count: 50, available: 400).scrolls)
}

@MainActor @Test func searchDoesNotOfferAnEditorOnLaunch() {
  _ = NSApplication.shared
  let host = NSHostingView(rootView: DeviceSearch(query: .constant("")))
  host.frame = NSRect(x: 0, y: 0, width: 195, height: 32)
  host.layoutSubtreeIfNeeded()
  func hasEditor(_ view: NSView) -> Bool {
    if let field = view as? NSTextField, field.isEditable { return true }
    return view.subviews.contains { hasEditor($0) }
  }
  #expect(host.fittingSize.height > 0)
  #expect(!hasEditor(host))
}

@MainActor @Test func clickOutsideSearchEndsEditing() throws {
  _ = NSApplication.shared
  let window = NSWindow(
    contentRect: NSRect(x: 0, y: 0, width: 440, height: 140), styleMask: [.borderless],
    backing: .buffered, defer: false)
  let view = SearchClickBoundary.Boundary(frame: NSRect(x: 200, y: 60, width: 190, height: 32))
  window.contentView?.addSubview(view)
  var count = 0
  view.dismiss = { count += 1 }
  func click(_ x: CGFloat) throws {
    let event = try #require(
      NSEvent.mouseEvent(
        with: .leftMouseDown, location: .init(x: x, y: 70), modifierFlags: [], timestamp: 0,
        windowNumber: window.windowNumber, context: nil, eventNumber: 1, clickCount: 1, pressure: 1)
    )
    view.handle(event)
  }
  try click(255)
  #expect(count == 0)
  try click(15)
  #expect(count == 1)
}
@Test func unmatchedCounterAlert() {
  var reading = Reading()
  var traffic = Traffic()
  traffic.down = 123
  reading.totals[.today] = ["test": traffic]
  #expect(reading.hasUnmatchedCounters([]))
  var profile = Profile(serverID: UUID(), name: "Test")
  profile.bindings[.vless] = "test"
  #expect(!reading.hasUnmatchedCounters([profile]))
}

@Test func transportActivityUsesRecentAndSelectedPeriodSeparately() {
  let now = Date(timeIntervalSince1970: 1_800_000_000)
  var traffic = Traffic()
  traffic.down = 123
  #expect(
    TransportActivity.classify(traffic, last: 1_799_999_700, now: now, current: true) == .recent)
  #expect(
    TransportActivity.classify(traffic, last: 1_799_999_699, now: now, current: true) == .used)
  #expect(
    TransportActivity.classify(traffic, last: 1_799_999_999, now: now, current: false) == .used)
  #expect(TransportActivity.classify(nil, last: 1_799_999_699, now: now, current: true) == .idle)
  #expect(TransportActivity.classify(nil, last: 1_799_999_999, now: now, current: true) == .recent)
  #expect(TransportActivity.classify(Traffic(), last: nil, now: now, current: true) == .idle)
}
