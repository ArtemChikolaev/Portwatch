import Foundation
import SQLite3

package enum Incident: String, Sendable {
  case ssh, tls, xray, hysteria, both

  package init?(_ state: HealthState) {
    guard !state.unreachable, let status = state.status else {
      self = .ssh
      return
    }
    let tcp = !status.xray.isEmpty && (status.xray != "active" || !status.tcp)
    let udp = !status.hysteria.isEmpty && (status.hysteria != "active" || !status.udp)
    if tcp && udp {
      self = .both
    } else if tcp {
      self = .xray
    } else if udp {
      self = .hysteria
    } else if !state.external {
      self = .tls
    } else {
      return nil
    }
  }
}

package struct TrafficBucket: Identifiable, Sendable {
  package let id: Int64
  package var traffic: Traffic?
  package var dailyOnly = false
  package var firstGap: Int64?
  package var incidents: [(at: Int64, kind: Incident)] = []
  package var warning: Bool { firstGap != nil || !incidents.isEmpty }
}

extension History {
  // Save only failed checks made by this Mac. A silent profile is not an outage.
  package func recordCheck(_ state: HealthState, at date: Date) throws {
    let at = Int64(date.timeIntervalSince1970)
    if let incident = Incident(state) {
      try execute(
        "INSERT OR REPLACE INTO incidents(at,kind) VALUES(?2,?1)",
        strings: [incident.rawValue], numbers: [at])
    }
    try execute("DELETE FROM incidents WHERE at<?", numbers: [at - 366 * 86400])
  }

  package func earliestDay() throws -> Int64? {
    var first: Int64?
    try execute(
      "SELECT min(t) FROM (SELECT min(start) AS t FROM usage UNION ALL SELECT min(at) FROM incidents)"
    ) {
      if sqlite3_column_type($0, 0) != SQLITE_NULL {
        first = sqlite3_column_int64($0, 0) / 86400 * 86400
      }
    }
    return first
  }

  // UTC days and hours are half-open intervals. Keep missing buckets empty
  // and never attribute an older, compacted day to its midnight hour.
  package func buckets(ids: Set<String>, start: Int64, days: Int, hourly: Bool) throws
    -> [TrafficBucket]
  {
    guard start >= 0, start <= 253_402_214_400, start % 86400 == 0,
      (1...31).contains(days), !hourly || days == 1
    else { throw Failure.database }
    let end = start + Int64(days) * 86400
    let width: Int64 = hourly ? 3600 : 86400
    var result = stride(from: start, to: end, by: Int(width)).map { TrafficBucket(id: $0) }
    if !ids.isEmpty {
      let placeholders = Array(repeating: "?", count: ids.count).joined(separator: ",")
      try execute(
        """
        SELECT start/\(width),sum(up),sum(down),max(span),min(CASE WHEN gap THEN start END)
        FROM usage WHERE id IN (\(placeholders)) AND start>=? AND start<?
        GROUP BY start/\(width)
        """, strings: Array(ids), numbers: [start, end]
      ) { row in
        let index = Int(sqlite3_column_int64(row, 0) - start / width)
        let daily = sqlite3_column_int64(row, 3) == 86400
        if daily && hourly {
          for i in result.indices { result[i].dailyOnly = true }
          return
        }
        var traffic = Traffic()
        traffic.up = sqlite3_column_int64(row, 1)
        traffic.down = sqlite3_column_int64(row, 2)
        traffic.gap = sqlite3_column_type(row, 4) != SQLITE_NULL
        if traffic.gap { result[index].firstGap = sqlite3_column_int64(row, 4) }
        result[index].traffic = traffic
        result[index].dailyOnly = daily
      }
    }
    try execute(
      "SELECT at,kind FROM incidents WHERE at>=? AND at<? ORDER BY at",
      numbers: [start, end]
    ) { row in
      let at = sqlite3_column_int64(row, 0)
      if let kind = Incident(rawValue: String(cString: sqlite3_column_text(row, 1))) {
        result[Int((at - start) / width)].incidents.append((at, kind))
      }
    }
    return result
  }
}
