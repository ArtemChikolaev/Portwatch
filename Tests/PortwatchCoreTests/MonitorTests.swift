import Foundation
import Testing

@testable import PortwatchCore

@Test func healthTransitions() {
  let now = Date()
  var state = HealthState()
  #expect(state.value(at: now) == .unknown)
  var status = Status(
    schema: 1, version: "0.3.0", xray: "active", hysteria: "active", tcp: true, udp: true,
    expiry: Int64(now.timeIntervalSince1970 + 400000), collected: Int64(now.timeIntervalSince1970))
  state.record(status, external: true, at: now)
  #expect(state.value(at: now) == .healthy)
  #expect(state.value(at: now.addingTimeInterval(121)) == .unknown)
  state.record(status, external: false, at: now)
  #expect(state.value(at: now) == .partial)
  status.tcp = false
  state.record(status, external: false, at: now)
  #expect(state.value(at: now) == .partial)
  status.udp = false
  state.record(status, external: false, at: now)
  #expect(state.value(at: now) == .partial)
  state.record(status, external: false, at: now)
  #expect(state.value(at: now) == .down)
  state.record(nil, external: false, at: now)
  #expect(state.value(at: now) == .unknown)
  status.tcp = true
  status.udp = true
  state.record(status, external: true, at: now)
  #expect(state.value(at: now) == .healthy)
  status.expiry = Int64(now.timeIntervalSince1970 + 100)
  state.record(status, external: true, at: now)
  #expect(state.value(at: now) == .partial)
}

@Test func replayAndCompaction() async throws {
  let url = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: url) }
  let history = try History(at: url)
  let minute = UsagePage.Item(
    id: "test", start: 60, span: 60, up: 8, down: 32, gap: true, active: 65)
  var page = UsagePage(schema: 1, history: "test", next: 1, more: false, items: [minute])
  try await history.apply(page, requested: 0)
  try await history.apply(page, requested: 0)
  page.items[0].up = 10
  page.next = 2
  try await history.apply(page, requested: 1)
  page.items[0].start = 0
  page.items[0].span = 86400
  page.next = 3
  try await history.apply(page, requested: 2)
  let reopened = try History(at: url)
  #expect(try await reopened.cursor() == 3)
  let totals = try await reopened.totals(at: Date())
  #expect(totals[.all]?["test"]?.up == 10)
  #expect(totals[.all]?["test"]?.down == 32)
  #expect(totals[.all]?["test"]?.gap == true)
  #expect(totals[.today] == nil)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["PW_LAB"] != nil))
func loopbackVM() async throws {
  let root = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["PW_LAB"]))
  let path = root.appending(path: "ssh test")
  try FileManager.default.createDirectory(at: path, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: path) }
  var server = Server(name: "lab", host: "127.0.0.1")
  server.ssh.port = 51287
  server.ssh.keyFile = root.appending(path: "read").path
  server.ssh.hostKey = try String(contentsOf: root.appending(path: "pin"), encoding: .utf8)
    .trimmingCharacters(in: .whitespacesAndNewlines)
  let client = ServerClient(server, directory: path)
  #expect(try await client.scan() == server.ssh.hostKey)
  let status = try await client.status()
  #expect(status.xray == "active" && status.hysteria == "active")
  let history = try History(at: path.appending(path: "test.db"))
  try await client.sync(history)
  try await client.sync(history)
  let totals = try await history.totals(at: Date())
  #expect(totals[.all]?.values.filter { $0.down > 0 }.count == 2)
  server.ssh.hostKey = "ssh-ed25519 fixture-only"
  await #expect(throws: SSHFailure.changed) {
    try await ServerClient(server, directory: path).status()
  }
  server.ssh.hostKey = client.server.ssh.hostKey
  server.ssh.user = NSUserName()
  server.ssh.keyFile = root.appending(path: "state/_config/user").path
  let admin = ServerClient(server, directory: path)
  let inventory = try await admin.administer(.inventory, resources: root)
  #expect(inventory.matches.count == 10)
  let preview = try await admin.administer(
    .preview, resources: root, previous: inventory,
    publicKey: Data(contentsOf: root.appending(path: "read.pub")))
  if ProcessInfo.processInfo.environment["PW_INSTALL_LAB"] == "1" && !preview.diff.isEmpty {
    let report = try await admin.administer(
      .install, resources: root, previous: inventory,
      publicKey: Data(contentsOf: root.appending(path: "read.pub")))
    #expect(report.steps?.last == "collector ready")
  } else {
    #expect(preview.diff.isEmpty)
  }
  var profile = Profile(serverID: server.id, name: "lab")
  profile.credentials = [.hysteria2(auth: "fixture0:test-only0")]
  let bound = inventory.bind(profile)
  let identifier = try #require(bound.bindings[.hysteria2])
  #expect((totals[.all]?[identifier]?.down ?? 0) > 0)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["PW_ROTATION_LAB"] != nil))
func changedVMHostKey() async throws {
  let root = URL(
    fileURLWithPath: try #require(ProcessInfo.processInfo.environment["PW_ROTATION_LAB"]))
  var server = Server(name: "isolated lab", host: "127.0.0.1")
  server.ssh.port = 51287
  server.ssh.keyFile = root.appending(path: "read").path
  server.ssh.hostKey = try String(contentsOf: root.appending(path: "pin"), encoding: .utf8)
    .trimmingCharacters(in: .whitespacesAndNewlines)
  let client = ServerClient(server, directory: root)
  #expect(try await client.scan() != server.ssh.hostKey)
  await #expect(throws: SSHFailure.changed) { try await client.status() }
}

@Test func historyChangeAndRollback() async throws {
  let url = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: url) }
  let history = try History(at: url)
  let minute = UsagePage.Item(
    id: "test", start: 60, span: 60, up: 10, down: 20, gap: false, active: 70)
  var page = UsagePage(schema: 1, history: "first", next: 1, more: false, items: [minute])
  try await history.apply(page, requested: 0)
  page.items[0].up = 90
  page.items.append(minute)
  page.items[1].up = -1
  page.next = 2
  await #expect(throws: History.Failure.database) { try await history.apply(page, requested: 1) }
  #expect(try await history.cursor() == 1)
  #expect(try await history.totals(at: Date())[.all]?["test"]?.up == 10)
  page.history = "second"
  page.items = []
  await #expect(throws: History.Failure.reset) { try await history.apply(page, requested: 1) }
  try await history.apply(page, requested: 0)
  #expect(try await history.totals(at: Date()).isEmpty)
}
