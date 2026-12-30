import Darwin
import Foundation
import Observation

/// Passwords never enter defaults, the library or Keychain. Reconnecting
/// after a VPN restart uses only a previously authenticated in-memory login.
@MainActor @Observable package final class AdminSession {
  package static let shared = AdminSession()

  package struct Login: Equatable, Codable {
    let id: UUID
    let host: String
    let port: Int
    let pin: String
    package let user: String
    package let key: String
    package let password: Bool

    init?(_ server: Server, password: Bool) {
      guard let pin = server.ssh.hostKey, !pin.isEmpty else { return nil }
      id = server.id
      host = server.host
      port = server.ssh.port
      self.pin = pin
      user = server.ssh.user
      key = password ? "" : server.ssh.keyFile
      self.password = password
    }

    func matches(_ server: Server) -> Bool {
      id == server.id && host == server.host && port == server.ssh.port && pin == server.ssh.hostKey
    }
  }

  private let defaults: UserDefaults
  private var logins: [UUID: [Login]] = [:]
  private var passwords: [UUID: Data] = [:]
  private var process: Process?
  private var folder: URL?
  private var connecting: Login?
  private var generation = 0

  init(defaults: UserDefaults = .standard) { self.defaults = defaults }
  package static func migratePreferences(_ defaults: UserDefaults = .standard) {
    if defaults.object(forKey: "reuseVPSPassword") == nil {
      defaults.set(defaults.object(forKey: "reuseSSH") as? Bool ?? true, forKey: "reuseVPSPassword")
    }
  }

  package var active: Bool { !logins.isEmpty }
  private func preference(_ id: UUID) -> String { "adminKey." + id.uuidString }
  package func login(for server: Server, password: Bool? = nil) -> Login? {
    logins[server.id]?.last { $0.matches(server) && (password == nil || $0.password == password) }
  }
  package func preferredKey(for server: Server) -> Login? {
    guard let data = defaults.data(forKey: preference(server.id)),
      let login = try? JSONDecoder().decode(Login.self, from: data),
      !login.password, login.matches(server),
      login.key.isEmpty || !SSHEndpoint.sameKeyPath(login.key, server.ssh.keyFile)
    else { return nil }
    return login
  }

  private static func scrub(_ data: inout Data?) {
    guard var value = data else { return }
    data = nil
    scrub(&value)
  }

  private static func scrub(_ data: inout Data) {
    let count = data.count
    guard count > 0 else { return }
    data.withUnsafeMutableBytes { raw in
      if let base = raw.baseAddress { _ = memset_s(base, raw.count, 0, raw.count) }
    }
    data.removeAll(keepingCapacity: false)
  }

  private func clearPassword(for id: UUID) {
    if var existing = passwords.removeValue(forKey: id) { Self.scrub(&existing) }
  }

  func remember(_ login: Login, secret: Data?) {
    if login.password {
      guard let secret else { return }
      clearPassword(for: login.id)
      passwords[login.id] = secret
    } else {
      defaults.set(try? JSONEncoder().encode(login), forKey: preference(login.id))
    }
    logins[login.id, default: []].removeAll { $0.password == login.password }
    logins[login.id, default: []].append(login)
  }

  package func forget(_ id: UUID, password: Bool? = nil) {
    logins[id]?.removeAll { password == nil || $0.password == password }
    if logins[id]?.isEmpty == true { logins[id] = nil }
    if password != false { clearPassword(for: id) }
    if password != true { defaults.removeObject(forKey: preference(id)) }
    if connecting?.id == id && (password == nil || connecting?.password == password) {
      generation += 1
    }
  }

  package func validate(_ servers: [Server]) {
    for login in logins.values.joined() where !servers.contains(where: login.matches) {
      forget(login.id)
    }
  }

  package func close() {
    generation += 1
    logins.removeAll()
    for id in Array(passwords.keys) { clearPassword(for: id) }
  }

  package func forgetAll(password: Bool? = nil) {
    if let password {
      for id in Set(logins.keys).union([connecting?.id].compactMap { $0 }) {
        forget(id, password: password)
      }
      if password { return }
    } else {
      close()
    }
    for key in defaults.dictionaryRepresentation().keys where key.hasPrefix("adminKey.") {
      defaults.removeObject(forKey: key)
    }
  }

  private func disconnect() {
    if let process {
      if process.isRunning {
        process.terminate()
        let pid = process.processIdentifier
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 1.5) {
          if process.isRunning && pid > 1 { _ = Darwin.kill(pid, SIGKILL) }
        }
      }
      DispatchQueue.global(qos: .utility).async { process.waitUntilExit() }
    }
    process = nil
    connecting = nil
    if let folder { try? FileManager.default.removeItem(at: folder) }
    folder = nil
  }

  package func terminate() {
    close()
    disconnect()
  }

  // Scope the privileged control socket to a single confirmed operation.
  // Never reuse a connection or replay a write after losing the response.
  func perform(
    server: Server, arguments: [String], helper: URL?, supplied: Data?, reuse: Bool,
    operation: @Sendable (String) async throws -> Data
  ) async throws -> Data {
    guard connecting == nil, let login = Login(server, password: helper != nil) else {
      throw SSHFailure.configuration
    }
    // A settings change may have happened during the host-key scan.
    let setting = login.password ? "reuseVPSPassword" : "reuseSSH"
    let mayRemember = reuse && defaults.object(forKey: setting) as? Bool != false
    let previous =
      login.password && mayRemember && logins[server.id]?.contains(login) == true
      ? passwords[server.id] : nil
    var secret = supplied ?? previous
    defer { Self.scrub(&secret) }
    if login.password {
      guard let secret, !secret.isEmpty, secret.count <= 1024,
        !secret.contains(0), !secret.contains(10), !secret.contains(13)
      else { throw SSHFailure.authentication }
    }
    let start = generation
    connecting = login
    defer { disconnect() }
    var template = Array("/tmp/portwatch-XXXXXXXXXXXX".utf8CString)
    guard mkdtemp(&template) != nil else { throw SSHFailure.unavailable }
    let dir = template.withUnsafeBufferPointer {
      URL(fileURLWithPath: String(cString: $0.baseAddress!))
    }
    folder = dir
    let socket = dir.appending(path: "ssh").path
    let input = Pipe()
    let master = Process()
    process = master
    master.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
    master.arguments =
      arguments + [
        "-M", "-S", socket, "-o", "ControlPersist=no", "--", server.host, "/bin/cat",
      ]
    master.standardInput = input
    master.standardOutput = FileHandle.nullDevice
    master.standardError = FileHandle.nullDevice
    defer { try? input.fileHandleForWriting.close() }
    do {
      let handoff = try helper.map { try AskPass(directory: dir, helper: $0) }
      if let helper, let handoff {
        master.environment = [
          "SSH_ASKPASS": helper.path, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0",
          "PORTWATCH_ASK_SOCKET": handoff.path,
        ]
      }
      try master.run()
      let clock = ContinuousClock()
      let deadline = clock.now + .seconds(30)
      while master.isRunning, !FileManager.default.fileExists(atPath: socket),
        clock.now < deadline, generation == start
      {
        if let secret { try handoff?.respond(to: master, password: secret) }
        try await Task.sleep(for: .milliseconds(40))
      }
      try Task.checkCancellation()
      guard generation == start, master.isRunning, FileManager.default.fileExists(atPath: socket)
      else { throw SSHFailure.authentication }
    } catch {
      if logins[login.id]?.contains(login) == true { forget(login.id, password: login.password) }
      throw SSHFailure.authentication
    }
    if mayRemember { remember(login, secret: secret) }
    secret = nil
    return try await operation(socket)
  }
}
