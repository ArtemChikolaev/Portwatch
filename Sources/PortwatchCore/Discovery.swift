import CryptoKit
import Foundation

// Used for interactive import and after decrypting a profile snapshot.
package struct DiscoveredServer: Decodable, Sendable {
  struct XClient: Decodable, Sendable {
    let uuid: UUID
    let label: String
  }
  struct HClient: Decodable, Sendable {
    let login: String
    let password: String
  }
  let schema: Int
  let path, host, sni: String
  let mode: XHTTPMode
  let salamander: String?
  let vless: [XClient]
  let hy2: [HClient]
}

package enum DiscoveryError: Error { case unsupported, duplicate, conflict, invalidPair }

package struct DiscoveryPlan {
  package struct Item: Identifiable {
    package let id: String
    package let name: String
    package let existing: UUID?
    package let transport: Transport
    package let technicalName: String?
    fileprivate let access: Access
    fileprivate let label: String
  }
  package let items: [Item]
  package let suggested: [String: String]
  package let missingCount: Int
  private let original: Library
  private let server: Server

  package init(_ result: DiscoveredServer, server: Server, library: Library) throws {
    guard result.schema == 1, Host.normalize(server.host) == server.host,
      !library.servers.contains(where: {
        ($0.id == server.id && $0.host != server.host)
          || ($0.host == server.host && $0.id != server.id)
      }),
      result.vless.count + result.hy2.count <= 2000, result.path.hasPrefix("/"),
      result.sni.isEmpty || Host.normalize(result.sni) != nil,
      result.host.rangeOfCharacter(from: .controlCharacters) == nil
    else { throw DiscoveryError.unsupported }
    self.original = library
    self.server = server
    let local = library.profiles.filter { $0.serverID == server.id }
    var known = [String: Profile]()
    for profile in local {
      for credential in profile.credentials {
        guard known.updateValue(profile, forKey: credential.counter) == nil else {
          throw DiscoveryError.duplicate
        }
      }
    }
    var found = [Item]()
    var ids = Set<String>()
    func append(_ credential: Credential, _ rawLabel: String, _ options: [String: String]) throws {
      let id = credential.counter
      guard ids.insert(id).inserted else { throw DiscoveryError.duplicate }
      let prior = known[id]
      if let prior, !prior.credentials.contains(where: { $0.canonical == credential.canonical }) {
        throw DiscoveryError.conflict
      }
      let technicalName =
        !rawLabel.isEmpty && rawLabel.count <= 160
          && rawLabel.rangeOfCharacter(from: .controlCharacters) == nil
          && UUID(uuidString: rawLabel) == nil ? rawLabel : nil
      let label = rawLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        .replacingOccurrences(of: #"(?i)-(tcp|udp)$"#, with: "", options: .regularExpression)
      let safe =
        !label.isEmpty && label.count <= 90 && !label.hasPrefix("pw-")
        && label.rangeOfCharacter(from: .controlCharacters) == nil
        && UUID(uuidString: label) == nil
      let title =
        safe
        ? label : (credential.transport == .vless ? "VLESS " : "HY2 ") + String(found.count + 1)
      let template = LinkTemplate(
        port: 443, path: credential.transport == .hysteria2 ? "/" : "",
        options: options.map {
          LinkTemplate.Option(name: $0.key, value: $0.value)
        })
      let variant = credential.variants[0]
      guard
        let url = template.generate(
          host: server.host, name: title, credential: credential, variant: variant)
      else { throw DiscoveryError.unsupported }
      let access = try Access(url)
      guard access.credential == credential, access.host == server.host else {
        throw DiscoveryError.unsupported
      }
      if let old = library.templates[server.id]?[variant], old != access.template {
        throw DiscoveryError.conflict
      }
      found.append(
        .init(
          id: id, name: prior?.displayName ?? title, existing: prior?.id,
          transport: credential.transport, technicalName: technicalName, access: access,
          label: safe ? label.lowercased() : ""))
    }

    var tcp = [
      "type": "xhttp", "security": "tls", "encryption": "none", "alpn": "h2",
      "path": result.path, "sni": result.sni.isEmpty ? server.host : result.sni,
    ]
    if !result.host.isEmpty { tcp["host"] = result.host }
    let mode: XHTTPMode = result.mode == .auto ? .packetUp : result.mode
    for client in result.vless {
      try append(.vlessXHTTP(uuid: client.uuid, modes: [mode]), client.label, tcp)
    }
    var udp = [String: String]()
    if let secret = result.salamander {
      guard !secret.isEmpty else { throw DiscoveryError.unsupported }
      udp = ["obfs": "salamander", "obfs-password": secret]
    }
    for client in result.hy2 {
      guard !client.login.isEmpty, !client.login.contains(":"), !client.password.isEmpty else {
        throw DiscoveryError.unsupported
      }
      try append(.hysteria2(auth: client.login + ":" + client.password), client.login, udp)
    }
    items = found
    missingCount = Set(known.keys).subtracting(ids).count
    var pairs = [String: String]()
    let groups = Dictionary(grouping: found.filter { !$0.label.isEmpty }, by: \.label)
    for group in groups.values where group.count == 2 {
      if let x = group.first(where: { $0.transport == .vless }),
        let h = group.first(where: { $0.transport == .hysteria2 }),
        x.existing == nil && h.existing == nil
      {
        pairs[h.id] = x.id
      }
    }
    suggested = pairs
  }

  // Never infer pairing by array position or replace a local credential.
  package func applying(selected: Set<String>, pairs: [String: String]) throws -> Library {
    var next = original
    if let index = next.servers.firstIndex(where: { $0.id == server.id }) {
      next.servers[index] = server
    } else {
      next.servers.append(server)
    }
    var targets = [String: UUID]()
    var names = Set(next.profiles.filter { $0.serverID == server.id }.map(\.name))
    for item in items where selected.contains(item.id) {
      let credential = item.access.credential
      if let id = item.existing, let index = next.profiles.firstIndex(where: { $0.id == id }) {
        next.profiles[index].bindings[item.transport] = item.id
        next.profiles[index].technicalNames[item.transport] = item.technicalName
        continue
      }
      let index: Int
      if let target = pairs[item.id], selected.contains(target) {
        guard item.transport == .hysteria2, let id = targets[target],
          let match = next.profiles.firstIndex(where: { $0.id == id }),
          next.profiles[match].credentials.count == 1
        else { throw DiscoveryError.invalidPair }
        index = match
      } else {
        var name = item.name
        var n = 2
        while !names.insert(name).inserted {
          name = String(item.name.prefix(90)) + " (\(n))"
          n += 1
        }
        var profile = Profile(serverID: server.id, name: name)
        profile.localAlias = ""
        if item.transport == .vless { targets[item.id] = profile.id }
        index = next.profiles.count
        next.profiles.append(profile)
      }
      let variant = credential.variants[0]
      next.templates[server.id, default: [:]][variant] = item.access.template
      next.profiles[index].technicalNames[item.transport] = item.technicalName
      next.profiles[index].credentials.append(credential)
      next.profiles[index].bindings[item.transport] = item.id
      next.profiles[index].originals[variant] = item.access.raw
    }
    return next
  }
}

extension Credential {
  var canonical: String {
    if transport == .hysteria2, let colon = identity.firstIndex(of: ":") {
      return identity[..<colon].lowercased() + identity[colon...]
    }
    return identity
  }
  fileprivate var counter: String {
    let source =
      transport == .vless ? "vless:" + identity : "hy2:" + String(canonical.prefix { $0 != ":" })
    return SHA256.hash(data: Data(source.utf8)).prefix(16).map { String(format: "%02x", $0) }
      .joined()
  }
}
