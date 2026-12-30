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
  private var logins: [UUID: Login] = [:]
  private var passwords: [UUID: Data] = [:]
  private var process: Process?
  private var folder: URL?
  private var connecting: Login?
  private var generation = 0

  init(defaults: UserDefaults = .standard) { self.defaults = defaults }
  package var active: Bool { !logins.isEmpty }
  private func preference(_ id: UUID) -> String { "adminKey." + id.uuidString }
  package func login(for server: Server) -> Login? {
    guard let login = logins[server.id], login.matches(server) else { return nil }
    return login
  }
  package func preferredKey(for server: Server) -> Login? {
    guard let data = defaults.data(forKey: preference(server.id)),
      let login = try? JSONDecoder().decode(Login.self, from: data),
      !login.password, login.matches(server),
      login.key.isEmpty || login.key != server.ssh.keyFile
    else { return nil }
    return login
  }

  func remember(_ login: Login, secret: Data?) {
    logins[login.id] = login
    passwords[login.id] = login.password ? secret : nil
    if login.password {
      defaults.removeObject(forKey: preference(login.id))
    } else {
      defaults.set(try? JSONEncoder().encode(login), forKey: preference(login.id))
    }
  }

  package func forget(_ id: UUID) {
    logins[id] = nil
    passwords[id] = nil
    defaults.removeObject(forKey: preference(id))
    if connecting?.id == id { generation += 1 }
  }

  package func validate(_ servers: [Server]) {
    for login in Array(logins.values) where !servers.contains(where: login.matches) {
      forget(login.id)
    }
  }

  package func close() {
    generation += 1
    logins.removeAll()
    passwords.removeAll()
  }

  private func disconnect() {
    if let process, process.isRunning { process.terminate() }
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
    let previous = reuse && logins[server.id] == login ? passwords[server.id] : nil
    let secret = supplied ?? previous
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
      let handoff = try helper.map { _ in try AskPass(directory: dir) }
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
      if logins[login.id] == login { forget(login.id) }
      throw SSHFailure.authentication
    }
    if reuse { remember(login, secret: secret) }
    return try await operation(socket)
  }
}
