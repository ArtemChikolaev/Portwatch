import Foundation

package struct Status: Decodable, Sendable {
  package var live: Bool?
  package var profileRevision: String?
  package var schema: Int
  package var version: String
  package var xray: String
  package var hysteria: String
  package var tcp: Bool
  package var udp: Bool
  package var expiry: Int64?
  package var collected: Int64?
  package var lastActive: Int64?
  package var rate: Int64?
  package var uptime: Int64?
  package var diskFree: Int64?
  package var ramFree: Int64?
  package var online: Int?
}

package enum Health: Int, Sendable {
  case healthy, unknown, partial, down
  package var symbol: String {
    switch self {
    case .healthy: "checkmark.circle.fill"
    case .partial: "exclamationmark.triangle.fill"
    case .down: "xmark.octagon.fill"
    case .unknown: "questionmark.circle"
    }
  }
}

package struct HealthState: Sendable {
  package private(set) var status: Status?
  package private(set) var checked: Date?
  package private(set) var failures = 0
  package private(set) var unreachable = false
  package private(set) var external = false
  package init() {}
  package mutating func record(_ response: Status?, external: Bool, at now: Date) {
    self.external = external
    guard let response, response.schema == 1 else {
      failures = 0
      unreachable = true
      return
    }
    status = response
    checked = now
    unreachable = false
    let bothDown =
      (response.xray != "active" || !response.tcp)
      && (response.hysteria != "active" || !response.udp)
    failures = bothDown && !response.xray.isEmpty && !response.hysteria.isEmpty ? failures + 1 : 0
  }
  package func value(at now: Date) -> Health {
    guard !unreachable, let status, let checked, now.timeIntervalSince(checked) < 120,
      !status.xray.isEmpty, !status.hysteria.isEmpty
    else { return .unknown }
    if failures >= 2 { return .down }
    guard external, status.tcp, status.udp, status.xray == "active", status.hysteria == "active",
      status.version.compare("0.3.0", options: .numeric) != .orderedAscending,
      let expiry = status.expiry, Double(expiry) - now.timeIntervalSince1970 >= 172800
    else { return .partial }
    guard let collected = status.collected, abs(now.timeIntervalSince1970 - Double(collected)) < 120
    else { return .unknown }
    return .healthy
  }
}

package struct UsagePage: Decodable, Sendable {
  package struct Item: Decodable, Sendable {
    package var id: String
    package var start: Int64
    package var span: Int64
    package var up: Int64
    package var down: Int64
    package var gap: Bool
    package var active: Int64
  }
  package var schema: Int
  package var sampled: Int64?
  package var history: String
  package var next: Int64
  package var more: Bool
  package var items: [Item]
}
package enum Period: String, CaseIterable, Sendable {
  case today = "Today"
  case week = "7 days"
  case month = "30 days"
  case all = "Since tracking began"
  package func since(_ now: Date) -> Int64 {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = .gmt
    let midnight = Int64(calendar.startOfDay(for: now).timeIntervalSince1970)
    switch self {
    case .today: return midnight
    case .week: return midnight - 6 * 86400
    case .month: return midnight - 29 * 86400
    case .all: return 0
    }
  }
}

package struct Traffic: Sendable {
  package var up: Int64 = 0
  package var down: Int64 = 0
  package var gap = false
  package var active: Int64 = 0
  package init() {}
  package mutating func merge(_ other: Self) {
    guard up <= Int64.max - other.up, down <= Int64.max - other.down else {
      gap = true
      return
    }
    up += other.up
    down += other.down
    gap = gap || other.gap
    active = max(active, other.active)
  }
}
