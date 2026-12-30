import CryptoKit
import Foundation

package enum SSHFailure: Error {
  case changed, authentication, unavailable, untrusted, configuration, agent, installer
}

package struct Inventory: Decodable, Sendable {
  struct Match: Decodable, Sendable {
    let token: String
    let id: String
  }
  package let arch: String
  package let xray: String
  package let hysteria: String
  package let xunit: String
  package let hunit: String
  package let stats: String
  package let diff: String
  package let tcp: Bool
  package let udp: Bool
  package let revision: String
  package let steps: [String]?
  let challenge: String
  let matches: [Match]
  package func bind(_ profile: Profile) -> Profile {
    var profile = profile
    profile.bindings.removeAll()
    for credential in profile.credentials {
      var identity = credential.identity
      if credential.transport == .hysteria2, let colon = identity.firstIndex(of: ":") {
        identity = identity[..<colon].lowercased() + identity[colon...]
      }
      let message = Data((credential.transport.rawValue + ":" + identity).utf8)
      let token = HMAC<SHA256>.authenticationCode(
        for: message, using: SymmetricKey(data: Data(challenge.utf8))
      ).map { String(format: "%02x", $0) }.joined()
      let found = matches.filter { $0.token == token }
      if found.count == 1 { profile.bindings[credential.transport] = found[0].id }
    }
    return profile
  }
}

package struct ServerClient: Sendable {
  package let server: Server
  let directory: URL
  package init(_ server: Server, directory: URL) {
    self.server = server
    self.directory = directory
  }

  private func run(
    _ tool: String, args: [String], input: Data? = nil, limit: Double = 18
  )
    async throws -> Data
  {
    try await withCheckedThrowingContinuation { continuation in
      DispatchQueue.global(qos: .utility).async {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = args
        let output = Pipe()
        let pipe = Pipe()
        // An early SSH authentication failure can close stdin during an installer upload.
        _ = fcntl(pipe.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.standardInput = input == nil ? FileHandle.nullDevice : pipe.fileHandleForReading
        do {
          try process.run()
          try pipe.fileHandleForReading.close()
          DispatchQueue.global().asyncAfter(deadline: .now() + limit) {
            if process.isRunning { process.terminate() }
          }
          if let input {
            DispatchQueue.global().async {
              try? pipe.fileHandleForWriting.write(contentsOf: input)
              try? pipe.fileHandleForWriting.close()
            }
          }
          var data = Data()
          while let chunk = try output.fileHandleForReading.read(upToCount: 65536), !chunk.isEmpty {
            guard data.count + chunk.count <= 4 << 20 else {
              process.terminate()
              throw SSHFailure.agent
            }
            data.append(chunk)
          }
          process.waitUntilExit()
          guard process.terminationStatus == 0 else { throw SSHFailure.unavailable }
          continuation.resume(returning: data)
        } catch { continuation.resume(throwing: SSHFailure.unavailable) }
      }
    }
  }

  package func scan() async throws -> String {
    guard Host.normalize(server.host) == server.host, (1...65535).contains(server.ssh.port) else {
      throw SSHFailure.configuration
    }
    let output = try await run(
      "/usr/bin/ssh-keyscan",
      args: ["-T", "12", "-t", "ed25519", "-p", String(server.ssh.port), server.host])
    let fields =
      String(decoding: output, as: UTF8.self).split(whereSeparator: \.isNewline).first {
        !$0.hasPrefix("#")
      }?.split(separator: " ") ?? []
    guard fields.count == 3, fields[1] == "ssh-ed25519",
      Data(base64Encoded: String(fields[2]))?.count == 51
    else { throw SSHFailure.unavailable }
    return fields[1...].joined(separator: " ")
  }

  private func request(
    _ command: [String], input: Data? = nil, prompt: URL? = nil, reuse: Bool = false,
    profileChange: Bool = false, supplied: Data? = nil
  ) async throws
    -> Data
  {
    let endpoint = server.ssh
    guard let pinned = endpoint.hostKey else { throw SSHFailure.untrusted }
    guard try await scan() == pinned else {
      await AdminSession.shared.forget(server.id)
      throw SSHFailure.changed
    }
    guard
      endpoint.user.range(of: "^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$", options: .regularExpression) != nil
    else { throw SSHFailure.configuration }
    let alias = server.id.uuidString.lowercased()
    let path = directory.appending(path: "known_hosts-" + alias)
    try Data("\(alias) \(pinned)\n".utf8).write(to: path, options: .atomic)
    var args = [
      "-F", "/dev/null", "-T", "-o", prompt == nil ? "BatchMode=yes" : "BatchMode=no", "-o",
      "StrictHostKeyChecking=yes", "-o",
      "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=\"\(path.path)\"", "-o",
      "HostKeyAlias=\(alias)", "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UpdateHostKeys=no",
      "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=12", "-o",
      "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
      "-p", String(endpoint.port), "-l",
      endpoint.user,
    ]
    if input == nil && directory.path.utf8.count < 65 {
      let identity = [
        alias, server.host, endpoint.user, String(endpoint.port), endpoint.keyFile, pinned,
      ].joined(separator: "|")
      let socket = SHA256.hash(data: Data(identity.utf8)).prefix(10).map {
        String(format: "%02x", $0)
      }.joined()
      args += [
        "-o", "ControlMaster=auto", "-o", "ControlPersist=75", "-S",
        directory.appending(path: socket).path,
      ]
    }
    if let prompt {
      guard input != nil, FileManager.default.isExecutableFile(atPath: prompt.path) else {
        throw SSHFailure.configuration
      }
      args += [
        "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", "-o",
        "IdentityAgent=none",
      ]
    } else if !endpoint.keyFile.isEmpty {
      guard endpoint.keyFile.hasPrefix("/"), !endpoint.keyFile.contains("%") else {
        throw SSHFailure.configuration
      }
      args += ["-o", "IdentitiesOnly=yes", "-i", endpoint.keyFile]
    }
    if profileChange, let input {
      let commandArgs = args + ["--", server.host] + command
      return try await AdminSession.shared.perform(
        server: server, arguments: args, helper: prompt, supplied: supplied, reuse: reuse
      ) { socket in
        let control = ["-S", socket, "-o", "BatchMode=yes", "-o", "ProxyCommand=/usr/bin/false"]
        return try await run("/usr/bin/ssh", args: control + commandArgs, input: input, limit: 180)
      }
    }
    args += ["--", server.host] + command
    return try await run(
      "/usr/bin/ssh", args: args, input: input, limit: input == nil ? 18 : 180)
  }

  package func status() async throws -> Status {
    let response = try await request(["status"])
    let status = try JSONDecoder().decode(Status.self, from: response)
    guard status.schema == 1 else { throw SSHFailure.agent }
    return status
  }
  package func profiles(revision: String) async throws -> DiscoveredServer {
    let key = try Data(contentsOf: ProfileSync.keyFile(server.id, directory: directory))
    let response = try await request(["profiles"])
    let encoded = try JSONDecoder().decode(Data.self, from: response)
    return try ProfileSync.decode(encoded, revision: revision, key: key)
  }

  package func sync(_ history: History) async throws {
    var cursor = try await history.cursor()
    for _ in 0..<256 {
      let data = try await request(["usage", "--since", String(cursor)])
      let page = try JSONDecoder().decode(UsagePage.self, from: data)
      do { try await history.apply(page, requested: cursor) } catch History.Failure.reset {
        cursor = 0
        continue
      }
      if !page.more { return }
      cursor = page.next
    }
    throw SSHFailure.agent
  }

  package func discover(resources: URL) async throws -> DiscoveredServer {
    guard server.ssh.user != "portwatch-read" else { throw SSHFailure.configuration }
    let source = try Data(contentsOf: resources.appending(path: "discover.py"))
    let python = ["/usr/bin/python3", "-I", "-B", "-"]
    let command = server.ssh.user == "root" ? python : ["sudo", "-n"] + python
    let data = try await request(command, input: source)
    guard let result = try? JSONDecoder().decode(DiscoveredServer.self, from: data) else {
      throw DiscoveryError.unsupported
    }
    return result
  }

  package func changeProfile(
    _ change: ProfileChange, resources: URL, password: Bool, reuse: Bool = false,
    supplied: Data? = nil
  ) async throws
    -> ChangeReport
  {
    guard server.ssh.user != "portwatch-read", server.ssh.hostKey != nil else {
      throw SSHFailure.configuration
    }
    let payload = try JSONEncoder().encode(change).base64EncodedString()
    var script = Data("profile_request='\(payload)'\n".utf8)
    for name in ["discover.py", "manage.py"] {
      script.append(try Data(contentsOf: resources.appending(path: name)))
      script.append(10)
    }
    let helper = resources.deletingLastPathComponent().appending(path: "Helpers/PasswordPrompt")
    let command =
      (server.ssh.user == "root" ? [] : ["sudo", "-n"]) + [
        "/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect", "/usr/bin/python3",
        "-I", "-B", "-",
      ]
    let data = try await request(
      command, input: script, prompt: password ? helper : nil, reuse: reuse, profileChange: true,
      supplied: password ? supplied : nil)
    return try JSONDecoder().decode(ChangeReport.self, from: data)
  }

  package enum Operation: String, Sendable {
    case inventory = "--inventory"
    case preview = "--dry-run"
    case install = "--install"
  }
  package func administer(
    _ operation: Operation, resources: URL, previous: Inventory? = nil, publicKey: Data? = nil
  ) async throws -> Inventory {
    var source = Data()
    if operation != .inventory {
      guard let previous, let publicKey, ["x86_64", "aarch64"].contains(previous.arch),
        previous.revision.allSatisfy(\.isHexDigit)
      else { throw SSHFailure.configuration }
      let architecture = previous.arch == "aarch64" ? "arm64" : "amd64"
      let binary = try Data(
        contentsOf: resources.appending(path: "portwatch-agent-" + architecture))
      source.append(
        Data(
          "embedded_key='\(publicKey.base64EncodedString())'\nembedded_binary='\(binary.base64EncodedString())'\nembedded_revision='\(previous.revision)'\n"
            .utf8))
    }
    source.append(try Data(contentsOf: resources.appending(path: "install.py")))
    let data = try await request(
      ["sudo", "-n", "/usr/bin/python3", "-I", "-", operation.rawValue], input: source)
    return try JSONDecoder().decode(Inventory.self, from: data)
  }
}
