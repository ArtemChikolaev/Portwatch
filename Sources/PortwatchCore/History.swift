import Foundation
import SQLite3

package actor History {
  private final class Connection {
    var handle: OpaquePointer?
    deinit { sqlite3_close(handle) }
    init(path: String) throws {
      guard sqlite3_open(path, &handle) == SQLITE_OK else { throw Failure.database }
    }
  }
  package enum Failure: Error { case database, reset }
  private var cached: (day: Int64, values: [Period: [String: Traffic]])?
  private let connection: Connection
  private var database: OpaquePointer? { connection.handle }
  package static func open(at url: URL) async throws -> History { try History(at: url) }

  package init(at url: URL) throws {
    connection = try Connection(path: url.path)
    let create = """
      CREATE TABLE IF NOT EXISTS state(history TEXT,cursor INTEGER);
      CREATE TABLE IF NOT EXISTS usage(id TEXT,start INTEGER,span INTEGER,up INTEGER,down INTEGER,gap INTEGER,active INTEGER,PRIMARY KEY(id,start));
      CREATE TABLE IF NOT EXISTS incidents(at INTEGER PRIMARY KEY,kind TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS revoked(id TEXT PRIMARY KEY,at INTEGER);
      """
    guard sqlite3_exec(connection.handle, create, nil, nil, nil) == SQLITE_OK else {
      throw Failure.database
    }
  }
  func execute(
    _ sql: String, strings: [String] = [], numbers: [Int64] = [],
    read: ((OpaquePointer) -> Void)? = nil
  ) throws {
    var pointer: OpaquePointer?
    guard sqlite3_prepare_v2(database, sql, -1, &pointer, nil) == SQLITE_OK, let pointer else {
      throw Failure.database
    }
    defer { sqlite3_finalize(pointer) }
    for (index, value) in strings.enumerated() {
      guard
        sqlite3_bind_text(
          pointer, Int32(index + 1), value, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
          == SQLITE_OK
      else { throw Failure.database }
    }
    for (index, value) in numbers.enumerated() {
      guard sqlite3_bind_int64(pointer, Int32(strings.count + index + 1), value) == SQLITE_OK else {
        throw Failure.database
      }
    }
    while true {
      switch sqlite3_step(pointer) {
      case SQLITE_ROW: read?(pointer)
      case SQLITE_DONE: return
      default: throw Failure.database
      }
    }
  }
  package func cursor() throws -> Int64 {
    var cursor: Int64 = 0
    try execute("SELECT cursor FROM state") { cursor = sqlite3_column_int64($0, 0) }
    return cursor
  }
  package func apply(_ page: UsagePage, requested: Int64) throws {
    guard page.schema == 1, page.next >= requested, !page.more || page.next > requested else {
      throw Failure.database
    }
    try execute("BEGIN IMMEDIATE")
    do {
      var previous: String?
      try execute("SELECT history FROM state") {
        previous = String(cString: sqlite3_column_text($0, 0))
      }
      if let previous, previous != page.history {
        guard requested == 0 else { throw Failure.reset }
        cached = nil
        try execute("DELETE FROM usage")
      } else if try cursor() != requested {
        try execute("ROLLBACK")
        return
      }
      for item in page.items {
        guard [60, 86400].contains(item.span), item.start >= 0, item.start <= 253_402_214_400,
          item.start % item.span == 0,
          item.up >= 0, item.down >= 0, item.active >= 0, item.active <= 253_402_300_800,
          item.id.count <= 64
        else { throw Failure.database }
        if item.span == 86400 {
          cached = nil
          try execute(
            "DELETE FROM usage WHERE id=? AND start>=? AND start<?", strings: [item.id],
            numbers: [item.start, item.start + 86400])
        } else if cached != nil {
          try updateCache(item)
        }
        try execute(
          "INSERT OR REPLACE INTO usage VALUES(?,?,?,?,?,?,?)", strings: [item.id],
          numbers: [item.start, item.span, item.up, item.down, item.gap ? 1 : 0, item.active])
      }
      try execute("DELETE FROM state")
      try execute("INSERT INTO state VALUES(?,?)", strings: [page.history], numbers: [page.next])
      try execute("COMMIT")
    } catch {
      cached = nil
      try? execute("ROLLBACK")
      throw error
    }
  }
  // Live pages replace whole minutes. Apply only their increase to the
  // cached periods. A correction or compaction needs a fresh SQL aggregate.
  private func updateCache(_ item: UsagePage.Item) throws {
    guard let day = cached?.day else { return }
    var old = Traffic()
    try execute(
      "SELECT up,down,gap,active FROM usage WHERE id=? AND start=?",
      strings: [item.id], numbers: [item.start]
    ) { row in
      old.up = sqlite3_column_int64(row, 0)
      old.down = sqlite3_column_int64(row, 1)
      old.gap = sqlite3_column_int(row, 2) != 0
      old.active = sqlite3_column_int64(row, 3)
    }
    guard item.up >= old.up, item.down >= old.down, item.active >= old.active,
      !old.gap || item.gap
    else {
      cached = nil
      return
    }
    var delta = Traffic()
    delta.up = item.up - old.up
    delta.down = item.down - old.down
    delta.gap = item.gap
    delta.active = item.active
    let date = Date(timeIntervalSince1970: Double(day))
    for period in Period.allCases where item.start >= period.since(date) {
      cached?.values[period, default: [:]][item.id, default: Traffic()].merge(delta)
    }
  }

  package func totals(at date: Date) throws -> [Period: [String: Traffic]] {
    let day = Period.today.since(date)
    if let cached, cached.day == day { return cached.values }
    var result: [Period: [String: Traffic]] = [:]
    for period in Period.allCases {
      try execute(
        "SELECT id,sum(up),sum(down),max(gap),max(active) FROM usage WHERE start>=? GROUP BY id",
        numbers: [period.since(date)]
      ) { statement in
        let key = String(cString: sqlite3_column_text(statement, 0))
        var value = Traffic()
        value.up = sqlite3_column_int64(statement, 1)
        value.down = sqlite3_column_int64(statement, 2)
        value.gap = sqlite3_column_int(statement, 3) != 0
        value.active = sqlite3_column_int64(statement, 4)
        result[period, default: [:]][key] = value
      }
    }
    cached = (day, result)
    return result
  }
  package func markRevoked(_ ids: [String], at timestamp: Int64) throws {
    let valid = ids.filter { !$0.isEmpty && $0.count <= 64 }
    guard !valid.isEmpty else { return }
    try execute("BEGIN IMMEDIATE")
    do {
      for id in valid {
        try execute(
          "INSERT INTO revoked VALUES(?,?) ON CONFLICT(id) DO UPDATE SET at=max(at,excluded.at)",
          strings: [id], numbers: [timestamp])
      }
      try execute("COMMIT")
    } catch {
      try? execute("ROLLBACK")
      throw error
    }
  }
  package func revokedCounters() throws -> [String: Int64] {
    var result: [String: Int64] = [:]
    try execute("SELECT id,at FROM revoked") { statement in
      let key = String(cString: sqlite3_column_text(statement, 0))
      result[key] = sqlite3_column_int64(statement, 1)
    }
    return result
  }
}
