import CryptoKit
import Foundation

package struct ProfileChange: Encodable, Sendable {
  package let operation: String
  package let login: String?
  let uuid: String?
  let password: String?
  let targets: [String: String]?

  package init(revoking profile: Profile?) {
    if let profile {
      operation = "revoke"
      login = nil
      uuid = nil
      password = nil
      var hashes = [String: String]()
      for credential in profile.credentials {
        let kind = credential.transport.rawValue
        hashes[kind] = SHA256.hash(data: Data((kind + ":" + credential.canonical).utf8))
          .map { String(format: "%02x", $0) }.joined()
      }
      targets = hashes
    } else {
      operation = "create"
      login = "device-" + Self.random(8)
      uuid = UUID().uuidString.lowercased()
      password = Self.random(32)
      targets = nil
    }
  }
  private static func random(_ count: Int) -> String {
    var rng = SystemRandomNumberGenerator()
    return (0..<count).map { _ in String(format: "%02x", UInt8.random(in: 0...255, using: &rng)) }
      .joined()
  }

  package func reconciled(
    _ snapshot: DiscoveredServer, server: Server, library: Library, target: Profile?, alias: String,
    kind: DeviceKind
  ) throws -> Library {
    var current = library
    if operation == "revoke" {
      guard snapshot.schema == 1, let target, !target.credentials.isEmpty,
        target.serverID == server.id,
        targets == ProfileChange(revoking: target).targets,
        current.profiles.contains(target)
      else { throw DiscoveryError.conflict }
      for credential in target.credentials {
        switch credential {
        case .vlessXHTTP(let id, _):
          guard !snapshot.vless.contains(where: { $0.uuid == id }) else {
            throw DiscoveryError.conflict
          }
        case .hysteria2:
          let login = credential.canonical.prefix { $0 != ":" }
          guard !snapshot.hy2.contains(where: { $0.login.lowercased() == login }) else {
            throw DiscoveryError.conflict
          }
        }
      }
      current.profiles.removeAll { $0.id == target.id }
      return current
    }
    guard let login, let uuid, let password, target == nil else { throw DiscoveryError.conflict }
    let plan = try DiscoveryPlan(snapshot, server: server, library: current)
    var next = try plan.synchronized()
    guard
      let index = next.profiles.firstIndex(where: { profile in
        profile.serverID == server.id
          && profile.credentials.contains(where: { $0.transport == .vless && $0.identity == uuid })
          && profile.credentials.contains(where: {
            $0.transport == .hysteria2 && $0.identity == login + ":" + password
          })
      })
    else { throw DiscoveryError.conflict }
    next.profiles[index].alias = alias.trimmingCharacters(in: .whitespacesAndNewlines)
    next.profiles[index].deviceKind = kind
    return next
  }
}

package struct ChangeReport: Decodable, Sendable {
  package let result: String
  package let backup: String?
  package var completed: Bool { result == "applied" || result == "unchanged" }
}
