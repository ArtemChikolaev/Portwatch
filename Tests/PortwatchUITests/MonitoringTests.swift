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
  schedule.record(start: time, failed: true)
  #expect(!schedule.isDue(at: time.advanced(by: .seconds(15))))
  schedule.recover(at: time.advanced(by: .seconds(5)), cooldown: .seconds(10))
  #expect(!schedule.isDue(at: time.advanced(by: .seconds(9))))
  #expect(schedule.isDue(at: time.advanced(by: .seconds(10))))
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
  #expect(summary.active == nil)
  #expect(summary.traffic?.volume == 350)
  #expect(summary.peak == 350)
  #expect(
    ProfileSummary([profile], reading: reading, period: .all, now: now.addingTimeInterval(301))
      .active == nil)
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
  traffic.active = 1_800_000_100
  reading.totals[.today] = ["test": traffic]
  #expect(reading.hasUnmatchedCounters([]))
  reading.revoked["test"] = 1_800_000_100
  #expect(!reading.hasUnmatchedCounters([]))
  reading.totals[.today]?["test"]?.active = 1_800_000_101
  #expect(reading.hasUnmatchedCounters([]))
  var profile = Profile(serverID: UUID(), name: "Test")
  profile.bindings[.vless] = "test"
  #expect(!reading.hasUnmatchedCounters([profile]))
}

@MainActor @Test func editingServerMetadataPreservesMonitoringState() throws {
  let monitor = HealthMonitor()
  var server = Server(name: "Amsterdam", host: "example.org")
  server.ssh.hostKey = "ssh-ed25519 fixture"
  server.ssh.monitoringPaused = true
  var library = Library()
  library.servers = [server]
  var reading = Reading()
  let now = Date()
  let ts = Int64(now.timeIntervalSince1970)
  let status = try JSONDecoder().decode(
    Status.self,
    from: Data(
      """
      {"schema":1,"version":"0.4.4","xray":"active","hysteria":"active","tcp":true,"udp":true,"expiry":\(ts + 400_000),"collected":\(ts)}
      """.utf8))
  reading.state.record(status, external: true, at: now)
  monitor.readings[server.id] = reading
  monitor.configure(library)
  var edited = library
  edited.servers[0].name = "Amsterdam · Primary"
  edited.servers[0].countryCode = "NL"
  edited.servers[0].notes = "synthetic note"
  monitor.configure(edited)
  #expect(monitor.readings[server.id]?.state.status?.xray == "active")
  var relocated = edited
  relocated.servers[0].host = "other.example.org"
  monitor.configure(relocated)
  #expect(monitor.readings[server.id] == nil)
}

private let sampleTime: Int64 = 1_800_000_000

private func liveReading() throws -> Reading {
  var reading = Reading()
  let status = try JSONDecoder().decode(
    Status.self,
    from: Data(
      """
      {"schema":1,"version":"0.5.0","live":true,"xray":"active","hysteria":"active","tcp":true,"udp":true,"collected":1800000000,"expiry":1800500000}
      """.utf8))
  reading.state.record(status, external: true, at: Date(timeIntervalSince1970: Double(sampleTime)))
  return reading
}

private func measurement(_ bytes: Int64, _ offset: Int64 = 0) -> Traffic {
  var traffic = Traffic()
  traffic.down = bytes
  traffic.active = sampleTime + offset
  return traffic
}

private func summary(_ reading: Reading, after offset: Int64 = 0) -> ProfileSummary {
  var profile = Profile(serverID: UUID(), name: "Phone")
  profile.credentials = [
    .vlessXHTTP(uuid: UUID(), modes: [.packetUp, .auto]), .hysteria2(auth: "fixture-only"),
  ]
  profile.bindings = [.vless: "a", .hysteria2: "b"]
  return ProfileSummary(
    [profile], reading: reading, period: .month,
    now: Date(timeIntervalSince1970: Double(sampleTime + offset)))
}

@Test func firstLiveSampleAndMinuteHistoryNeverLightUpBadges() throws {
  var reading = try liveReading()
  let old = ["a": measurement(50, -5), "b": measurement(10, -5)]
  reading.totals = [.all: old, .month: old]
  #expect(summary(reading).active == nil)
  #expect(summary(reading).traffic?.volume == 60)
  reading.receiveLive(at: sampleTime, totals: [.all: ["a": measurement(400)]], gaps: [])
  #expect(summary(reading).active == nil)
  #expect(summary(reading).activity == nil)
}

@Test func liveHighlightsOnlyNewBytesAndCountsEachProfileOnce() throws {
  var reading = try liveReading()
  let old = ["a": measurement(50, -5), "b": measurement(10, -5)]
  reading.receiveLive(at: sampleTime - 5, totals: [.all: old], gaps: [])
  var incoming = measurement(10)
  incoming.up = 10
  let both = ["a": measurement(60), "b": incoming]
  reading.receiveLive(at: sampleTime, totals: [.all: both], gaps: [])
  #expect(summary(reading).activity?.seconds == 5)
  #expect(summary(reading).activity?.counters == ["a": true, "b": true])
  #expect(summary(reading).active == 1)
  let one = ["a": measurement(80, 5), "b": incoming]
  reading.receiveLive(at: sampleTime + 5, totals: [.all: one], gaps: [])
  #expect(summary(reading, after: 5).activity?.counters == ["a": true, "b": false])
  reading.receiveLive(at: sampleTime + 10, totals: [.all: one], gaps: [])
  #expect(summary(reading, after: 10).active == 0)
  #expect(summary(reading, after: 10).activity?.counters == ["a": false, "b": false])
}

@Test func resumeRequiresTwoNewFramesEvenWhenTotalsGrewInBackground() throws {
  var reading = try liveReading()
  reading.receiveLive(at: sampleTime - 5, totals: [.all: ["a": measurement(50, -5)]], gaps: [])
  reading.receiveLive(at: sampleTime, totals: [.all: ["a": measurement(100)]], gaps: [])
  #expect(summary(reading).active == 1)
  #expect(summary(reading, after: 10).active == nil)
  reading.endLive()
  #expect(reading.liveAt == nil)
  #expect(reading.rates == nil)
  #expect(summary(reading).activity == nil)
  let caughtUp = ["a": measurement(300, 5)]
  reading.receiveLive(at: sampleTime + 5, totals: [.all: caughtUp], gaps: [])
  #expect(summary(reading, after: 5).active == nil)
  reading.receiveLive(at: sampleTime + 10, totals: [.all: caughtUp], gaps: [])
  #expect(summary(reading, after: 10).active == 0)
}

@Test func uncertainSamplesCannotShowLiveTraffic() throws {
  var reading = try liveReading()
  let old = ["a": measurement(50, -5), "b": measurement(10, -5)]
  reading.receiveLive(at: sampleTime - 5, totals: [.all: old], gaps: [])
  var reset = measurement(5)
  reset.up = 100
  reading.receiveLive(
    at: sampleTime, totals: [.all: ["a": reset, "b": measurement(80)]], gaps: ["b"])
  #expect(summary(reading).activity?.counters.isEmpty == true)
  #expect(summary(reading).active == nil)
  reading.receiveLive(
    at: sampleTime + 5,
    totals: [.all: ["a": measurement(10, -20), "b": measurement(80)]], gaps: [])
  #expect(summary(reading, after: 5).activity?.counters == ["b": false])
  reading.receiveLive(at: sampleTime + 20, totals: [.all: ["a": measurement(100, 20)]], gaps: [])
  #expect(summary(reading, after: 20).activity == nil)
  reading.receiveLive(at: sampleTime + 25, totals: [.all: ["a": measurement(200, 25)]], gaps: [])
  #expect(summary(reading, after: 25).active == 1)
  reading.missing = true
  #expect(summary(reading, after: 25).activity == nil)
  reading.missing = false
  reading.state.record(nil, external: false, at: Date())
  #expect(summary(reading, after: 25).activity == nil)
}
