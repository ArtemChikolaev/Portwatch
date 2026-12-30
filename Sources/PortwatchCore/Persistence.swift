import Foundation
import Observation
import Security

package protocol SecretStore {
  func read(_ reference: UUID) throws -> Data
  func insert(_ data: Data, at reference: UUID) throws
  func remove(_ reference: UUID) throws
}

package struct Keychain: SecretStore, Sendable {
  package init() {}
  private func query(_ id: UUID) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: "com.artemchikolaev.Portwatch.library",
      kSecAttrAccount as String: id.uuidString,
      kSecAttrSynchronizable as String: false,
    ]
  }
  private func check(_ code: OSStatus) throws {
    guard code == errSecSuccess else {
      throw NSError(domain: NSOSStatusErrorDomain, code: Int(code))
    }
  }
  package func read(_ reference: UUID) throws -> Data {
    var request = query(reference)
    request[kSecReturnData as String] = true
    var item: CFTypeRef?
    try check(SecItemCopyMatching(request as CFDictionary, &item))
    guard let data = item as? Data else { throw CocoaError(.fileReadCorruptFile) }
    return data
  }
  package func insert(_ data: Data, at reference: UUID) throws {
    var request = query(reference)
    request[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    request[kSecValueData as String] = data
    try check(SecItemAdd(request as CFDictionary, nil))
  }
  package func remove(_ reference: UUID) throws {
    let code = SecItemDelete(query(reference) as CFDictionary)
    if code != errSecItemNotFound { try check(code) }
  }
}

private struct Metadata: Codable {
  struct Entry: Codable {
    var id: UUID
    var serverID: UUID
    var createdAt: Date
    var deviceKind: DeviceKind
    var bindings: [Transport: String]?
  }
  var schema: Int
  var servers: [Server]
  var profiles: [Entry]
  var references: [UUID]
  var compression: String?
}

private struct Secrets: Codable {
  struct Entry: Codable {
    var name: String
    var credentials: [Credential]
    var originals: [String: String]
    var localAlias: String?
    var technicalNames: [Transport: String]?
  }
  var profiles: [UUID: Entry]
  var templates: [UUID: [String: LinkTemplate]]
  var notes: [UUID: String]?
}

@MainActor @Observable package final class ServerStore {
  package static let directory = URL.applicationSupportDirectory.appending(
    path: "Portwatch", directoryHint: .isDirectory)
  package private(set) var library = Library()
  package private(set) var cleanupFailed = false
  private let file: URL
  private let secrets: any SecretStore
  private var references: [UUID] = []
  private struct Loaded: Sendable {
    var library = Library()
    var references: [UUID] = []
    var migrate = false
  }

  private init(directory: URL, secrets: any SecretStore, loaded: Loaded) throws {
    file = directory.appending(path: "servers.json")
    self.secrets = secrets
    references = loaded.references
    library = loaded.library
    if loaded.migrate { try save(library) }
  }

  package convenience init(
    directory: URL = ServerStore.directory, secrets: any SecretStore = Keychain()
  ) throws {
    try self.init(
      directory: directory, secrets: secrets,
      loaded: Self.read(directory: directory, secrets: secrets))
  }

  // Read and decode the entire snapshot off the UI thread, then publish it
  // once. Keep the existing serialized commit path for edits and migrations.
  package static func open(
    directory: URL = ServerStore.directory, secrets: some SecretStore & Sendable = Keychain()
  ) async throws -> ServerStore {
    let loaded = try await Task.detached(priority: .userInitiated) {
      try read(directory: directory, secrets: secrets)
    }.value
    return try ServerStore(directory: directory, secrets: secrets, loaded: loaded)
  }

  private nonisolated static func read(directory: URL, secrets: any SecretStore) throws -> Loaded {
    let file = directory.appending(path: "servers.json")
    var library = Library()
    try FileManager.default.createDirectory(
      at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    guard FileManager.default.fileExists(atPath: file.path) else { return Loaded() }
    let metadata = try JSONDecoder().decode(Metadata.self, from: Data(contentsOf: file))
    guard (1...2).contains(metadata.schema) else { throw CocoaError(.fileReadUnsupportedScheme) }
    let references = metadata.references
    library.servers = metadata.servers
    if !references.isEmpty {
      var data = Data()
      for reference in references { data.append(try secrets.read(reference)) }
      if let compression = metadata.compression {
        guard compression == "lzfse" else { throw CocoaError(.fileReadUnsupportedScheme) }
        data = try (data as NSData).decompressed(using: .lzfse) as Data
      }
      let payload = try JSONDecoder().decode(Secrets.self, from: data)
      library.templates = payload.templates
      for index in library.servers.indices {
        let id = library.servers[index].id
        if let note = payload.notes?[id] { library.servers[index].notes = note }
      }
      library.profiles = try metadata.profiles.map { entry in
        guard let secret = payload.profiles[entry.id] else {
          throw CocoaError(.fileReadCorruptFile)
        }
        var profile = Profile(serverID: entry.serverID, name: secret.name)
        profile.id = entry.id
        profile.createdAt = entry.createdAt
        profile.deviceKind = entry.deviceKind
        profile.bindings = entry.bindings ?? [:]
        profile.credentials = secret.credentials
        profile.originals = secret.originals
        profile.localAlias = secret.localAlias
        profile.technicalNames = secret.technicalNames ?? [:]
        return profile
      }
    } else if !metadata.profiles.isEmpty {
      throw CocoaError(.fileReadCorruptFile)
    }
    return Loaded(library: library, references: references, migrate: metadata.schema == 1)
  }

  // Retain the old Keychain references only for the pre-sync backup. Copying
  // the JSON alone would be insufficient after the first successful save.
  package func saveSynced(_ next: Library) throws {
    let path = file.deletingLastPathComponent().appending(path: "Backups/Before-profile-sync")
    let backup = path.appending(path: "servers.json")
    let manager = FileManager.default
    let first = !references.isEmpty && !manager.fileExists(atPath: backup.path)
    if first {
      try manager.createDirectory(
        at: path, withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700])
      try manager.copyItem(at: file, to: backup)
    }
    do { try commit(next, retainPrevious: first) } catch {
      if first { try? manager.removeItem(at: backup) }
      throw error
    }
  }

  package func save(_ next: Library) throws {
    try commit(next, retainPrevious: false)
  }

  private func commit(_ next: Library, retainPrevious: Bool) throws {
    var next = next
    cleanupFailed = false
    let serverIDs = Set(next.servers.map(\.id))
    next.templates = next.templates.filter { serverIDs.contains($0.key) }
    for server in next.servers {
      let variants = Set(next.profiles.filter { $0.serverID == server.id }.flatMap(\.variants))
      next.templates[server.id] = next.templates[server.id]?.filter { variants.contains($0.key) }
      if variants.isEmpty { next.templates[server.id] = nil }
    }
    var payload = Secrets(profiles: [:], templates: next.templates)
    var metadata = Metadata(schema: 2, servers: next.servers, profiles: [], references: [])
    for index in metadata.servers.indices where !metadata.servers[index].notes.isEmpty {
      let server = metadata.servers[index]
      if payload.notes == nil { payload.notes = [:] }
      payload.notes?[server.id] = server.notes
      metadata.servers[index].notes = ""
    }
    for profile in next.profiles {
      payload.profiles[profile.id] = .init(
        name: profile.name, credentials: profile.credentials, originals: profile.originals,
        localAlias: profile.localAlias,
        technicalNames: profile.technicalNames.isEmpty ? nil : profile.technicalNames)
      metadata.profiles.append(
        .init(
          id: profile.id, serverID: profile.serverID, createdAt: profile.createdAt,
          deviceKind: profile.deviceKind, bindings: profile.bindings))
    }
    // Publish the new references only after every Keychain write succeeds.
    do {
      if !next.profiles.isEmpty || payload.notes != nil {
        var data = try JSONEncoder().encode(payload)
        // Each separate Keychain read may trigger its own macOS access prompt.
        // Keep the original format unless packing actually saves a lookup.
        let chunk = 3000
        if data.count > chunk,
          let packed = try? (data as NSData).compressed(using: .lzfse) as Data,
          (packed.count - 1) / chunk < (data.count - 1) / chunk
        {
          metadata.compression = "lzfse"
          data = packed
        }
        for offset in stride(from: 0, to: data.count, by: chunk) {
          let reference = UUID()
          try secrets.insert(
            data.subdata(in: offset..<min(data.count, offset + chunk)), at: reference)
          metadata.references.append(reference)
        }
      }
      try JSONEncoder().encode(metadata).write(to: file, options: .atomic)
      try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    } catch {
      cleanup(metadata.references)
      throw error
    }
    let old = references
    references = metadata.references
    library = next
    if !retainPrevious { cleanup(old) }
  }
  private func cleanup(_ obsolete: [UUID]) {
    for reference in obsolete {
      do { try secrets.remove(reference) } catch { cleanupFailed = true }
    }
  }
}
