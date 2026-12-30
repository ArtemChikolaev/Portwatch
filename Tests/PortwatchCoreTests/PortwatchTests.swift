import Foundation
import Testing

@testable import PortwatchCore

func vless(_ id: UUID, _ mode: String = "packet-up", _ label: String = "desk") -> String {
  "VLESS://\(id)@[2001:db8::1]:8443?security=tls&type=xhttp&path=%2Ffixture&mode=\(mode)#\(label)"
}
let udp = "hysteria2://fixture-only@example.org:2443/?obfs=salamander&obfs-password=fixture-only"

@Test func roundTrip() throws {
  for input in [
    udp, "HY2://test:fiction%40l%3Aonly@[2001:db8::2]:443/#Mac-UDP",
    vless(UUID(), "auto", "desk-auto"), vless(UUID()),
  ] {
    let access = try Access(input)
    let preview = ImportPreview(input, into: Library())
    let profile = try #require(preview.library.profiles.first)
    #expect(!profile.name.isEmpty)
    #expect(profile.originals.values.first == input)
    let generated = try #require(preview.library.link(profile, profile.variants[0]))
    let result = try Access(generated)
    #expect(result.host == access.host)
    #expect(result.template == access.template)
    #expect(result.credential == access.credential)
    #expect(result.name == profile.displayName)
  }
}
@Test func validation() throws {
  #expect(try Access(udp).name == nil)
  #expect(try Access(vless(UUID())).host == Host.normalize("2001:db8::1"))
  #expect(Host.normalize("[2001:db8::1]") == Host.normalize("2001:db8::1"))
  for host in [
    "", "127.1", "1.2.3.999", "a..b", "host:443", "https://example.org/a", "user@a.b", "-a.example",
  ] {
    #expect(Host.normalize(host) == nil)
  }
  for input in [
    udp + ":%", udp.replacingOccurrences(of: "2443", with: "65536"), vless(UUID(), "broken"),
    vless(UUID()).replacingOccurrences(of: "xhttp", with: "ws"),
    vless(UUID()).replacingOccurrences(of: "xhttp", with: "xhttp&type=xhttp"),
  ] {
    #expect(throws: LinkIssue.self) { try Access(input) }
  }
}
@Test func batch() {
  var lines = Array(repeating: udp, count: 500)
  lines[323] = "broken"
  let preview = ImportPreview(lines.joined(separator: "\r\n"), into: Library())
  #expect(preview.lines.count == 500)
  #expect(preview.accepted == 499)
  #expect(preview.lines[323].id == 324)
  #expect(preview.lines[323].issue != nil)
  #expect(preview.library.profiles.count == 1)
}
@Test func conflicts() throws {
  let id = UUID()
  let preview = ImportPreview(
    [vless(id), vless(id, "auto", "desk-auto"), vless(id, "stream-up", "tv")].joined(
      separator: "\n"), into: Library())
  #expect(preview.lines.last?.issue == .shared)
  #expect(preview.library.profiles.count == 1)
  let original = try #require(preview.library.profiles.first)
  #expect(original.variants == ["packet-up", "auto", "stream-up"])
  let change = vless(UUID())
  let kept = ImportPreview(change, into: preview.library)
  #expect(kept.lines.first?.issue == .conflict)
  #expect(kept.library == preview.library)
  let updated = ImportPreview(change, into: preview.library, replacing: [1])
  #expect(updated.library.profiles.first?.id == original.id)
  #expect(updated.library.profiles.first?.variants == ["packet-up"])
  #expect(updated.library.profiles.first?.credentials != original.credentials)
}
final class Vault: SecretStore {
  var data: [UUID: Data] = [:]
  var fail = false
  var reads = 0
  func read(_ reference: UUID) throws -> Data {
    reads += 1
    return try #require(data[reference])
  }
  func insert(_ value: Data, at reference: UUID) throws {
    if fail { throw CocoaError(.fileWriteUnknown) }
    data[reference] = value
  }
  func remove(_ reference: UUID) throws { data[reference] = nil }
}
@MainActor @Test func restartAndMigration() throws {
  let path = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: path) }
  let vault = Vault()
  let store = try ServerStore(directory: path, secrets: vault)
  let id = UUID()
  let original = ImportPreview(udp + "\n" + vless(id), into: Library()).library
  try store.save(original)
  let url = path.appending(path: "servers.json")
  let json = try String(contentsOf: url, encoding: .utf8)
  for marker in ["fixture", id.uuidString, "hysteria2://", "VLESS:"] {
    #expect(!json.contains(marker))
  }
  vault.fail = true
  #expect(throws: Error.self) { try store.save(original) }
  vault.fail = false
  try json.replacingOccurrences(of: "\"schema\":2", with: "\"schema\":1").write(
    to: url, atomically: true, encoding: .utf8)
  let migrated = try ServerStore(directory: path, secrets: vault)
  #expect(migrated.library == original)
  #expect(try String(contentsOf: url, encoding: .utf8).contains("\"schema\":2"))
  try migrated.save(Library())
  #expect(vault.data.isEmpty)
}

@MainActor @Test(.enabled(if: ProcessInfo.processInfo.environment["PW_KEYCHAIN_LAB"] != nil))
func keychainAcrossLaunches() throws {
  let directory = URL(
    fileURLWithPath: try #require(ProcessInfo.processInfo.environment["PW_KEYCHAIN_LAB"])
  )
  .appending(path: "keychain-lab")
  let store = try ServerStore(directory: directory)
  if ProcessInfo.processInfo.environment["PW_LAB_WRITE"] == "1" {
    let preview = ImportPreview(udp + "\n" + vless(UUID()), into: Library())
    try store.save(preview.library)
  } else {
    #expect(store.library.servers.count == 2)
    #expect(store.library.profiles.count == 2)
    #expect(store.library.profiles.first?.originals["udp"] == udp)
    try store.save(Library())
  }
}

@Test func distinctUnlabelledImportsAndEscaping() throws {
  let first = ImportPreview(udp, into: Library())
  let second = ImportPreview(
    udp.replacingOccurrences(of: "//fixture-only", with: "//second-fixture"), into: first.library)
  #expect(second.library.profiles.count == 2)
  #expect(Set(second.library.profiles.map(\.name)).count == 2)
  let access = try Access(udp + "&sni=host.example.org&extra=a%2Bb%26c")
  let raw = try #require(
    access.template.generate(
      host: access.host, name: "Телефон #1", credential: access.credential, variant: "udp"))
  #expect(raw.contains("a%2Bb%26c"))
  #expect(try Access(raw).name == "Телефон #1")
}

@MainActor @Test func notesAndFutureSchema() throws {
  let url = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: url) }
  let vault = Vault()
  let store = try ServerStore(directory: url, secrets: vault)
  var server = Server(name: "Fixture", host: "example.org")
  server.notes = "private-fixture"
  var library = Library()
  library.servers = [server]
  try store.save(library)
  let metadata = url.appending(path: "servers.json")
  let json = try String(contentsOf: metadata, encoding: .utf8)
  #expect(!json.contains(server.notes))
  #expect(try ServerStore(directory: url, secrets: vault).library == library)
  try json.replacingOccurrences(of: "\"schema\":2", with: "\"schema\":99").write(
    to: metadata, atomically: true, encoding: .utf8)
  #expect(throws: Error.self) { try ServerStore(directory: url, secrets: vault) }
}

@Test func countryAndProfileNameInLinks() throws {
  var server = Server(name: "Амстердам · Fixture", host: "example.org")
  #expect(server.linkCountry == "NL")
  #expect(server.linkTitle(name: "NL-iPhone", variant: "stream-one") == "NL-iPhone-stream-one")
  #expect(server.linkTitle(name: "iphone test", variant: "packet-up") == "NL-iphone test-TCP")
  #expect(server.linkTitle(name: "iphone test", variant: "udp") == "NL-iphone test-UDP")
  server.countryCode = "DE"
  #expect(
    try JSONDecoder().decode(Server.self, from: JSONEncoder().encode(server)).linkCountry == "DE")
  #expect(server.linkTitle(name: "Телефон", variant: "udp") == "DE-Телефон-UDP")
  server.countryCode = ""
  #expect(server.linkTitle(name: "Телефон", variant: "udp") == "Телефон-UDP")
  let title = String(repeating: "я", count: 100)
  #expect(server.linkTitle(name: title, variant: "stream-one").count <= 100)
  #expect(Server(name: "Fixture", host: "example.org").linkCountry.isEmpty)
}

@Test func longEmojiNameRoundTripsUnderURLLimit() throws {
  var server = Server(name: "Amsterdam", host: "example.org")
  let emoji = String(repeating: "👨‍👩‍👧‍👦", count: 86)
  let preview = ImportPreview(udp, into: Library())
  var library = preview.library
  library.servers[0].name = server.name
  library.profiles[0].alias = emoji
  let generated = try #require(library.link(library.profiles[0], "udp"))
  #expect(generated.utf8.count <= 2048)
  let parsed = try Access(generated)
  #expect(parsed.credential == library.profiles[0].credentials[0])
  server.countryCode = "NL"
  #expect(server.linkTitle(name: "nl-  iPhone", variant: "packet-up") == "NL-iPhone-TCP")
  #expect(server.linkTitle(name: "NL-", variant: "udp") == "NL-Device-UDP")
  server.countryCode = "FI"
  #expect(server.linkTitle(name: "ﬁ-", variant: "packet-up") == "FI-ﬁ--TCP")
  server.countryCode = "SS"
  #expect(server.linkTitle(name: "ß-", variant: "udp") == "SS-ß--UDP")
  #expect(server.linkTitle(name: "ß-Phone", variant: "packet-up") == "SS-ß-Phone-TCP")
}

@Test func caseInsensitiveHy2ImportAvoidsDuplicateCounter() throws {
  let first = ImportPreview(
    "hysteria2://Phone:secret@example.org:443/#Phone-UDP", into: Library())
  let sameCaseChanged = ImportPreview(
    "hysteria2://phone:secret@example.org:443/#Phone-UDP", into: first.library)
  #expect(sameCaseChanged.lines[0].issue == nil)
  #expect(sameCaseChanged.library.profiles.count == 1)
  let differentPassOtherName = ImportPreview(
    "hysteria2://phone:other@example.org:443/#Renamed-UDP", into: first.library)
  #expect(differentPassOtherName.lines[0].issue == .conflict)
  #expect(differentPassOtherName.library.profiles.count == 1)
  var renamed = first.library
  renamed.servers[0].name = "Amsterdam"
  renamed.profiles[0].alias = "Мой телефон"
  let exported = try #require(renamed.link(renamed.profiles[0], "udp"))
  let reimported = ImportPreview(exported, into: renamed)
  #expect(reimported.lines[0].issue == nil)
  #expect(reimported.library.profiles.count == 1)
  let snapshot = DiscoveredServer(
    schema: 1, path: "/fixture", host: "", sni: "", mode: .packetUp, salamander: nil,
    vless: [], hy2: [.init(login: "Phone", password: "secret")])
  let plan = try DiscoveryPlan(
    snapshot, server: reimported.library.servers[0], library: reimported.library)
  let synced = try plan.synchronized()
  #expect(synced.profiles.count == 1)
  #expect(synced.profiles[0].bindings[.hysteria2] != nil)
  #expect(synced.profiles[0].technicalNames[.hysteria2] == "Phone")
  #expect(
    try DiscoveryPlan(snapshot, server: synced.servers[0], library: synced).synchronized() == synced
  )
}

@MainActor @Test func storeResetsCleanupFlagPrunesTemplatesAndRestrictsPermissions() throws {
  final class FlakyDeleteVault: SecretStore {
    var data: [UUID: Data] = [:]
    var failRemove = false
    func read(_ reference: UUID) throws -> Data { try #require(data[reference]) }
    func insert(_ value: Data, at reference: UUID) throws { data[reference] = value }
    func remove(_ reference: UUID) throws {
      if failRemove { throw CocoaError(.fileWriteNoPermission) }
      data[reference] = nil
    }
  }
  let path = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: path) }
  let vault = FlakyDeleteVault()
  let store = try ServerStore(directory: path, secrets: vault)
  var library = ImportPreview(udp, into: Library()).library
  let orphanID = UUID()
  library.templates[orphanID] = library.templates[library.servers[0].id]
  try store.save(library)
  #expect(store.library.templates[orphanID] == nil)
  let attrs = try FileManager.default.attributesOfItem(
    atPath: path.appending(path: "servers.json").path)
  #expect((attrs[.posixPermissions] as? Int) == 0o600)
  vault.failRemove = true
  try store.save(store.library)
  #expect(store.cleanupFailed)
  vault.failRemove = false
  try store.save(store.library)
  #expect(!store.cleanupFailed)
}

@MainActor @Test func compactKeychainReadOnce() throws {
  let path = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: path) }
  let vault = Vault()
  let store = try ServerStore(directory: path, secrets: vault)
  var original = ImportPreview(udp + "\n" + vless(UUID()), into: Library()).library
  original.servers[0].notes = String(repeating: "private-fixture ", count: 800)
  try store.save(original)
  #expect(vault.data.count == 1)
  let reloaded = try ServerStore(directory: path, secrets: vault)
  #expect(reloaded.library == original)
  try reloaded.save(original)
  #expect(vault.reads == 1)
  let metadata = try String(contentsOf: path.appending(path: "servers.json"), encoding: .utf8)
  #expect(metadata.contains("lzfse"))
  #expect(!metadata.contains("private-fixture"))
  let id = try #require(vault.data.keys.first)
  vault.data[id] = Data([1, 2, 3])
  #expect(throws: Error.self) { try ServerStore(directory: path, secrets: vault) }
}

@MainActor @Test func initialLoadReadsSecretsOffMainThread() async throws {
  struct Snapshot: SecretStore, Sendable {
    let values: [UUID: Data]
    func read(_ reference: UUID) throws -> Data {
      #expect(!Thread.isMainThread)
      return try #require(values[reference])
    }
    func insert(_ data: Data, at reference: UUID) { Issue.record("Unexpected write on load") }
    func remove(_ reference: UUID) { Issue.record("Unexpected deletion on load") }
  }
  let dir = URL.temporaryDirectory.appending(path: UUID().uuidString)
  defer { try? FileManager.default.removeItem(at: dir) }
  let mock = Vault()
  let store = try ServerStore(directory: dir, secrets: mock)
  let original = ImportPreview(udp, into: Library()).library
  try store.save(original)
  let loaded = try await ServerStore.open(directory: dir, secrets: Snapshot(values: mock.data))
  #expect(loaded.library == original)
}
