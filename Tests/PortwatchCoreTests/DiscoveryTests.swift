import Foundation
import Testing

@testable import PortwatchCore

private let host = Server(name: "Fixture", host: "vpn.example.org")
private func fixture(_ n: Int = 5, labels: Bool = true, password: String = "fixture:+@")
  -> DiscoveredServer
{
  let x = (1...n).map { i in
    DiscoveredServer.XClient(
      uuid: UUID(uuidString: "00000000-0000-4000-8000-00000000000\(i)")!,
      label: labels ? "device\(i)-TCP" : "pw-\(i)")
  }
  let h = (1...n).reversed().map {
    DiscoveredServer.HClient(login: "device\($0)", password: password)
  }
  return .init(
    schema: 1, path: "/fixture", host: "", sni: "", mode: .auto,
    salamander: "fixture+only", vless: x, hy2: h)
}

private func importAll(_ plan: DiscoveryPlan) throws -> Library {
  try plan.applying(selected: Set(plan.items.map(\.id)), pairs: plan.suggested)
}

@Test func discoverWithoutTXT() throws {
  let plan = try DiscoveryPlan(fixture(), server: host, library: Library())
  #expect(plan.items.count == 10)
  #expect(plan.suggested.count == 5)
  let result = try importAll(plan)
  #expect(result.servers == [host])
  #expect(result.profiles.count == 5)
  for profile in result.profiles {
    #expect(profile.variants == ["packet-up", "udp"])
    #expect(profile.bindings.count == 2)
    for variant in profile.variants {
      let link = try #require(result.link(profile, variant))
      let parsed = try Access(link)
      #expect(profile.credentials.contains(parsed.credential))
      if variant == "udp" { #expect(parsed.credential.identity.hasPrefix(profile.name + ":")) }
    }
  }
}

@Test func discoveryPreservesRenamesAndModes() throws {
  let first = try DiscoveryPlan(fixture(1), server: host, library: Library())
  var local = try importAll(first)
  let profile = local.profiles[0]
  let extra = try #require(local.link(profile, "packet-up")).replacingOccurrences(
    of: "packet-up", with: "stream-up")
  local = ImportPreview(extra, into: local).library
  local.profiles[0].name = "Мой телефон"
  local.profiles[0].deviceKind = .phone
  let second = try DiscoveryPlan(fixture(2), server: host, library: local)
  let updated = try importAll(second)
  #expect(updated.profiles.count == 2)
  #expect(updated.profiles[0] == local.profiles[0])
  #expect(updated.profiles[0].variants.count == 3)
  let repeated = try DiscoveryPlan(fixture(2), server: host, library: updated)
  #expect(try importAll(repeated) == updated)
  let removed = try DiscoveryPlan(fixture(1), server: host, library: updated)
  #expect(removed.missingCount == 2)
  #expect(try importAll(removed) == updated)
  #expect(throws: DiscoveryError.self) {
    try DiscoveryPlan(fixture(1, password: "changed"), server: host, library: local)
  }
}

@Test func neverPairByPosition() throws {
  let plan = try DiscoveryPlan(fixture(2, labels: false), server: host, library: Library())
  #expect(plan.suggested.isEmpty)
  #expect(try importAll(plan).profiles.count == 4)
  let keys = plan.items.map(\.id)
  let manual = try plan.applying(selected: [keys[0], keys[3]], pairs: [keys[3]: keys[0]])
  #expect(manual.profiles.count == 1)
  #expect(manual.profiles[0].bindings.count == 2)
  #expect(throws: DiscoveryError.self) {
    try plan.applying(selected: Set(keys), pairs: [keys[2]: keys[0], keys[3]: keys[0]])
  }
}

@MainActor @Test func discoverySecretsStayInVault() throws {
  let path = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: path) }
  let vault = Vault()
  let store = try ServerStore(directory: path, secrets: vault)
  let library = try importAll(DiscoveryPlan(fixture(), server: host, library: store.library))
  try store.save(library)
  let metadata = try String(contentsOf: path.appending(path: "servers.json"), encoding: .utf8)
  for value in ["fixture:+@", "fixture+only", "device1", "vless://", "/fixture"] {
    #expect(!metadata.contains(value))
  }
  #expect(try ServerStore(directory: path, secrets: vault).library == library)
}

// Optional isolated SSH fixture, with no route to a production server.
@Test(.enabled(if: ProcessInfo.processInfo.environment["PW_DISCOVERY_LAB"] != nil))
@MainActor func discoverViaLoopbackSSH() async throws {
  let dir = URL(
    fileURLWithPath: try #require(ProcessInfo.processInfo.environment["PW_DISCOVERY_LAB"]))
  var admin = Server(name: "Fixture", host: "127.0.0.1")
  admin.ssh.port = try #require(
    Int(String(contentsOf: dir.appending(path: "port"), encoding: .utf8)))
  admin.ssh.user = "fixture"
  admin.ssh.keyFile = dir.appending(path: "test-key").path
  admin.ssh.hostKey = try String(contentsOf: dir.appending(path: "pin"), encoding: .utf8)
  let client = ServerClient(admin, directory: dir)
  let resources = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appending(
    path: "agent")
  let streamHistory = try History(at: dir.appending(path: "stream.sqlite"))
  let stream = Task {
    try await client.watch(since: 0) { page in
      try await streamHistory.apply(page, requested: page.next - 1)
    }
  }
  let deadline = ContinuousClock.now.advanced(by: .seconds(5))
  while try await streamHistory.cursor() < 2, ContinuousClock.now < deadline {
    try await Task.sleep(for: .milliseconds(50))
  }
  let cancelled = ContinuousClock.now
  stream.cancel()
  _ = await stream.result
  #expect(cancelled.duration(to: .now) < .seconds(2))
  #expect(try await streamHistory.totals(at: Date())[.all]?["test"]?.down == 6)
  let data = try await client.discover(resources: resources)
  let server = Server(name: "Lab", host: admin.host)
  let imported = try importAll(DiscoveryPlan(data, server: server, library: Library()))
  #expect(imported.profiles.count == 5)
  #expect(imported.profiles.allSatisfy { $0.bindings.count == 2 })
  #expect(imported.servers.first?.ssh.keyFile == "")
  let draft = ProfileChange(revoking: nil)
  let result = try await client.changeProfile(draft, resources: resources, password: false)
  #expect(result.completed)
  let added = try draft.reconciled(
    try await client.discover(resources: resources), server: server, library: imported,
    target: nil, alias: "Lab tablet", kind: .tablet)
  #expect(added.profiles.count == 6)
  let target = try #require(added.profiles.first { $0.alias == "Lab tablet" })
  let revoke = ProfileChange(revoking: target)
  let reply = try await client.changeProfile(revoke, resources: resources, password: false)
  #expect(reply.completed)
  let finalSnapshot = try await client.discover(resources: resources)
  #expect(finalSnapshot.vless.count == 5 && finalSnapshot.hy2.count == 5)
  let restored = try revoke.reconciled(
    finalSnapshot, server: server, library: added, target: target, alias: "", kind: .other)
  #expect(restored == imported)
  // Each write opens a different SSH connection. Only the first in each
  // application session receives the fixture password from the caller.
  let session = AdminSession.shared
  defer { session.close() }
  let bundle = dir.appending(path: "Resources")
  var passwordServer = admin
  passwordServer.ssh.keyFile = ""
  let interactive = ServerClient(passwordServer, directory: dir)
  for n in 1...2 {
    let create = ProfileChange(revoking: nil)
    let change = try await interactive.changeProfile(
      create, resources: bundle, password: true, reuse: true, supplied: Data("fixture-only".utf8))
    #expect(change.completed)
    #expect(session.login(for: admin)?.user == "fixture")
    var differentUser = passwordServer
    differentUser.ssh.user = "another"
    await #expect(throws: SSHFailure.authentication) {
      try await ServerClient(differentUser, directory: dir).changeProfile(
        ProfileChange(revoking: nil), resources: bundle, password: true, reuse: true)
    }
    await #expect(throws: SSHFailure.authentication) {
      try await interactive.changeProfile(
        ProfileChange(revoking: nil), resources: bundle, password: true, reuse: false)
    }
    var other = admin
    other.ssh.port += 1
    #expect(session.login(for: other) == nil)
    other = admin
    other.ssh.hostKey = "changed"
    #expect(session.login(for: other) == nil)
    let next = try create.reconciled(
      try await client.discover(resources: resources), server: server, library: imported,
      target: nil, alias: "SSH session", kind: .phone)
    let profile = try #require(next.profiles.first { $0.alias == "SSH session" })
    let deleted = try await interactive.changeProfile(
      ProfileChange(revoking: profile), resources: bundle, password: true, reuse: true)
    #expect(deleted.completed)
    #expect(session.active)
    if n == 1 { session.close() } else { session.validate([other]) }
    #expect(!session.active)
  }
  for invalid in [nil, Data("incorrect-fixture".utf8), Data("invalid\ninput".utf8)] {
    await #expect(throws: SSHFailure.authentication) {
      try await interactive.changeProfile(
        ProfileChange(revoking: nil), resources: bundle, password: true, reuse: true,
        supplied: invalid)
    }
  }
  #expect(!session.active)
  let afterFailure = try await client.discover(resources: resources)
  #expect(afterFailure.vless.count == 5 && afterFailure.hy2.count == 5)
  admin.ssh.hostKey = "ssh-ed25519 invalid"
  await #expect(throws: SSHFailure.changed) {
    try await ServerClient(admin, directory: dir).discover(resources: resources)
  }
}

@Test func autoSyncKeepsExistingAndAddsInactiveClients() throws {
  let first = try DiscoveryPlan(fixture(1), server: host, library: Library()).synchronized()
  let updated = try DiscoveryPlan(fixture(2), server: host, library: first).synchronized()
  #expect(updated.profiles.count == 2)
  #expect(updated.profiles[0] == first.profiles[0])
  #expect(updated.profiles[1].bindings.count == 2)
  #expect(try DiscoveryPlan(fixture(2), server: host, library: updated).synchronized() == updated)
  let afterRemoval = try DiscoveryPlan(fixture(1), server: host, library: updated)
  #expect(afterRemoval.missingCount == 2)
  #expect(try afterRemoval.synchronized() == updated)
}

@MainActor @Test func profileNameAppearsInSharesAndSurvivesRefresh() throws {
  let path = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: path) }
  let vault = Vault()
  let store = try ServerStore(directory: path, secrets: vault)
  var before = try DiscoveryPlan(fixture(1), server: host, library: Library()).synchronized()
  before.profiles[0].name = "Legacy"
  before.profiles[0].localAlias = nil
  before.profiles[0].technicalNames = [:]
  try store.save(before)
  let data = fixture(1, labels: false)
  let updated = try DiscoveryPlan(data, server: host, library: before).synchronized()
  #expect(updated.profiles[0].displayName == "Legacy")
  #expect(updated.profiles[0].technicalNames[.vless] == "pw-1")
  #expect(updated.profiles[0].technicalNames[.hysteria2] == "device1")
  try store.saveSynced(updated)
  var changed = updated
  changed.profiles[0].alias = "Мама планшет"
  let profile = changed.profiles[0]
  #expect(profile.matches("мама") && profile.matches("pw-1") && profile.matches("DEVICE1"))
  for variant in profile.variants {
    let url = try #require(changed.link(profile, variant))
    let prior = try #require(updated.link(updated.profiles[0], variant))
    #expect(url.split(separator: "#").first == prior.split(separator: "#").first)
    #expect(try Access(url).name == "Мама планшет")
  }
  try store.save(changed)
  let reloaded = try ServerStore(directory: path, secrets: vault)
  #expect(reloaded.library == changed)
  let refreshed = try DiscoveryPlan(data, server: host, library: changed).synchronized()
  #expect(refreshed == changed)
  changed.profiles[0].alias = ""
  #expect(changed.profiles[0].displayName == "device1")
  let backup = try ServerStore(
    directory: path.appending(path: "Backups/Before-profile-sync"), secrets: vault)
  #expect(backup.library == before)
  let file = try String(contentsOf: path.appending(path: "servers.json"), encoding: .utf8)
  for secret in ["pw-1", "device1", "Мама планшет", "Legacy"] { #expect(!file.contains(secret)) }
}

@Test func createAndRevokeMustMatchFreshSnapshot() throws {
  let create = ProfileChange(revoking: nil)
  let login = try #require(create.login)
  let uuid = try #require(UUID(uuidString: create.uuid ?? ""))
  let password = try #require(create.password)
  let original = fixture(1)
  let local = try DiscoveryPlan(original, server: host, library: Library()).synchronized()
  let snapshot = DiscoveredServer(
    schema: 1, path: original.path, host: "", sni: "", mode: .auto, salamander: original.salamander,
    vless: original.vless + [.init(uuid: uuid, label: login)],
    hy2: original.hy2 + [.init(login: login, password: password)])
  let updated = try create.reconciled(
    snapshot, server: host, library: local, target: nil, alias: "My device", kind: .tablet)
  #expect(updated.profiles.count == 2)
  let added = updated.profiles[1]
  #expect(added.deviceKind == .tablet)
  #expect(added.alias == "My device")
  #expect(added.variants == ["packet-up", "udp"])
  #expect(
    try create.reconciled(
      snapshot, server: host, library: updated, target: nil, alias: "My device", kind: .tablet)
      == updated)
  let remove = ProfileChange(revoking: added)
  #expect(remove.targets?.count == 2)
  let outbound = String(decoding: try JSONEncoder().encode(remove), as: UTF8.self)
  #expect(!outbound.contains(password) && !outbound.contains("My device"))
  #expect(throws: DiscoveryError.self) {
    try remove.reconciled(
      snapshot, server: host, library: updated, target: added, alias: "", kind: .other)
  }
  let revoked = try remove.reconciled(
    original, server: host, library: updated, target: added, alias: "", kind: .other)
  #expect(revoked == local)
}

@MainActor @Test func deleteProfileRequiresBothTransportsAndSurvivesReload() throws {
  let path = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: path) }
  let vault = Vault()
  let store = try ServerStore(directory: path, secrets: vault)
  let original = fixture(2)
  let before = try DiscoveryPlan(original, server: host, library: store.library).synchronized()
  try store.save(before)
  let references = Set(vault.data.keys)
  let target = before.profiles[1]
  let deletion = ProfileChange(revoking: target)
  func reconcile(_ snapshot: DiscoveredServer) throws -> Library {
    try deletion.reconciled(
      snapshot, server: host, library: before, target: target, alias: "", kind: .other)
  }
  let after = fixture(1)
  for keepTCP in [true, false] {
    let partial = DiscoveredServer(
      schema: 1, path: original.path, host: "", sni: "", mode: .auto,
      salamander: original.salamander, vless: keepTCP ? original.vless : after.vless,
      hy2: keepTCP ? after.hy2 : original.hy2)
    #expect(throws: DiscoveryError.conflict) { try reconcile(partial) }
    #expect(store.library == before)
  }
  try store.save(reconcile(after))
  let reopened = try ServerStore(directory: path, secrets: vault).library
  #expect(reopened.profiles == [before.profiles[0]])
  #expect(references.isDisjoint(with: vault.data.keys))
  for variant in target.variants {
    #expect(reopened.link(target, variant) == nil)
    #expect(reopened.link(before.profiles[0], variant) != nil)
  }
  #expect(try DiscoveryPlan(after, server: host, library: reopened).synchronized() == reopened)
}

@MainActor @Test func adminSessionIsolationAndKeyPreference() throws {
  let suite = "test." + UUID().uuidString
  let defaults = try #require(UserDefaults(suiteName: suite))
  defer { defaults.removePersistentDomain(forName: suite) }
  let session = AdminSession(defaults: defaults)
  var server = Server(name: "Fixture", host: "example.org")
  server.ssh.hostKey = "fixture"
  server.ssh.user = "admin"
  let login = try #require(AdminSession.Login(server, password: true))
  session.remember(login, secret: Data("test-only".utf8))
  #expect(defaults.persistentDomain(forName: suite)?.isEmpty != false)
  #expect(session.login(for: server) == login)
  #expect(AdminSession(defaults: defaults).login(for: server) == nil)
  var other = server
  other.ssh.user = "root"
  #expect(AdminSession.Login(other, password: true) != login)
  other = server
  other.host = "other.example.org"
  #expect(session.login(for: other) == nil)
  other = server
  other.id = UUID()
  #expect(session.login(for: other) == nil)
  session.forget(server.id)
  #expect(session.login(for: server) == nil)
  server.ssh.keyFile = "/fixture/admin"
  let key = try #require(AdminSession.Login(server, password: false))
  session.remember(key, secret: nil)
  session.close()
  var monitor = server
  monitor.ssh.keyFile = "/fixture/monitor"
  monitor.ssh.user = "portwatch-read"
  let restarted = AdminSession(defaults: defaults)
  #expect(restarted.preferredKey(for: monitor) == key)
  monitor.ssh.port += 1
  #expect(restarted.preferredKey(for: monitor) == nil)
  monitor.ssh.port -= 1
  restarted.forget(server.id)
  #expect(restarted.preferredKey(for: monitor) == nil)
  restarted.remember(key, secret: nil)
  #expect(restarted.preferredKey(for: monitor) == key)
  restarted.forgetAll()
  #expect(!restarted.active)
  #expect(restarted.preferredKey(for: monitor) == nil)
}

@Test func sshUserAndKeyPathValidation() throws {
  #expect(SSHEndpoint.isValidUser("root"))
  #expect(SSHEndpoint.isValidUser("portwatch-read"))
  #expect(SSHEndpoint.isValidUser("_admin_01"))
  for invalid in ["", "123root", "bad user", "-flag", "user;id", String(repeating: "a", count: 64)]
  {
    #expect(!SSHEndpoint.isValidUser(invalid))
  }
  let dir = URL.temporaryDirectory.appending(path: UUID().uuidString)
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: dir) }
  let original = dir.appending(path: "monitor_key")
  let link = dir.appending(path: "alias_key")
  try Data("fixture".utf8).write(to: original)
  try FileManager.default.createSymbolicLink(at: link, withDestinationURL: original)
  #expect(SSHEndpoint.sameKeyPath(original.path, link.path))
  #expect(SSHEndpoint.sameKeyPath(original.path, dir.path + "/./monitor_key"))
  #expect(!SSHEndpoint.sameKeyPath(original.path, ""))
}

@Test func askPassRejectsUnrelatedPeerProcess() throws {
  let dir = URL.temporaryDirectory.appending(path: "pw-" + UUID().uuidString.prefix(8))
  try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
  defer { try? FileManager.default.removeItem(at: dir) }
  let fakeHelper = dir.appending(path: "PasswordPrompt")
  try Data().write(to: fakeHelper)
  let ask = try AskPass(directory: dir, helper: fakeHelper)
  let client = socket(AF_UNIX, SOCK_STREAM, 0)
  #expect(client >= 0)
  defer { Darwin.close(client) }
  var address = sockaddr_un()
  address.sun_family = sa_family_t(AF_UNIX)
  address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
  let bytes = Array(ask.path.utf8) + [0]
  withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
  let connected = withUnsafePointer(to: &address) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
      connect(client, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
    }
  }
  #expect(connected == 0)
  let dummy = Process()
  try ask.respond(to: dummy, password: Data("fixture-secret".utf8))
  #expect(!ask.sent)
  var buffer = [UInt8](repeating: 0, count: 32)
  #expect(Darwin.read(client, &buffer, buffer.count) == 0)
}

@MainActor @Test func independentSSHPreferencesAndMemoryOnlyPasswords() throws {
  let suite = "test." + UUID().uuidString
  let defaults = try #require(UserDefaults(suiteName: suite))
  defer { defaults.removePersistentDomain(forName: suite) }
  defaults.set(false, forKey: "reuseSSH")
  AdminSession.migratePreferences(defaults)
  #expect(!defaults.bool(forKey: "reuseVPSPassword"))
  defaults.set(true, forKey: "reuseSSH")
  AdminSession.migratePreferences(defaults)
  #expect(!defaults.bool(forKey: "reuseVPSPassword"))
  let session = AdminSession(defaults: defaults)
  var server = Server(name: "Fixture", host: "example.org")
  server.ssh.hostKey = "fixture"
  var admin = server
  admin.ssh.user = "root"
  admin.ssh.keyFile = "/fixture/admin"
  let key = try #require(AdminSession.Login(admin, password: false))
  let login = try #require(AdminSession.Login(admin, password: true))
  session.remember(key, secret: nil)
  let persisted = defaults.data(forKey: "adminKey." + server.id.uuidString)
  session.remember(login, secret: Data("fixture-only".utf8))
  #expect(defaults.data(forKey: "adminKey." + server.id.uuidString) == persisted)
  #expect(session.login(for: server) == login)
  #expect(session.login(for: server, password: false) == key)
  session.forgetAll(password: false)
  #expect(session.preferredKey(for: server) == nil)
  #expect(session.login(for: server) == login)
  session.remember(key, secret: nil)
  session.forgetAll(password: true)
  #expect(session.login(for: server, password: true) == nil)
  #expect(session.login(for: server) == key)
  #expect(AdminSession(defaults: defaults).preferredKey(for: server) == key)
}
