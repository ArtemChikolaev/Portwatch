import CryptoKit
import Foundation
import Network

package enum Host {
  package static func normalize(_ input: String) -> String? {
    let value = input.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
    let bare =
      value.hasPrefix("[") && value.hasSuffix("]") ? String(value.dropFirst().dropLast()) : value
    if bare.contains(":"), !bare.contains("%"), let address = IPv6Address(bare) {
      return address.debugDescription
    }
    guard value == bare, !value.isEmpty, value.utf8.count <= 253 else { return nil }
    let parts = value.split(separator: ".", omittingEmptySubsequences: false)
    if value.allSatisfy({ $0.isNumber || $0 == "." }) {
      guard parts.count == 4,
        parts.allSatisfy({ part in UInt8(part).map { String($0) == part } == true })
      else { return nil }
    }
    guard
      parts.allSatisfy({ part in
        (1...63).contains(part.count) && part.first != "-" && part.last != "-"
          && part.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
      })
    else { return nil }
    return value
  }
}

package struct SSHEndpoint: Codable, Equatable, Sendable {
  package var port = 22
  package var user = "portwatch-read"
  package var keyFile = ""
  package var hostKey: String?
  package var monitoringPaused: Bool?
  package var monitors: Bool { hostKey != nil && monitoringPaused != true }
  package var fingerprint: String? {
    guard let hostKey,
      let bytes = Data(base64Encoded: String(hostKey.split(separator: " ").last ?? ""))
    else { return nil }
    return "SHA256:"
      + Data(SHA256.hash(data: bytes)).base64EncodedString().replacingOccurrences(of: "=", with: "")
  }
  package static func isValidUser(_ user: String) -> Bool {
    user.range(of: "^[a-zA-Z_][a-zA-Z0-9_-]{0,62}$", options: .regularExpression) != nil
  }
  package static func validAdminKey(_ path: String, monitoring: String) async -> Bool {
    path.isEmpty
      || (path.hasPrefix("/") && !path.hasSuffix(".pub")
        && !sameKeyPath(path, monitoring) && FileManager.default.isReadableFile(atPath: path))
  }
  package static func sameKeyPath(_ first: String, _ second: String) -> Bool {
    guard !first.isEmpty, !second.isEmpty else { return false }
    if first == second { return true }
    let lhs = URL(fileURLWithPath: first).standardizedFileURL.resolvingSymlinksInPath().path
    let rhs = URL(fileURLWithPath: second).standardizedFileURL.resolvingSymlinksInPath().path
    return lhs == rhs
  }
  package init() {}
}

package struct Server: Identifiable, Codable, Equatable, Sendable {
  package var id = UUID()
  package var name: String
  package var host: String
  // nil is automatic for older libraries. An explicit empty string omits the country.
  package var countryCode: String?
  package var linkCountry: String {
    if let countryCode { return countryCode.uppercased() }
    let city = name.lowercased().split { !$0.isLetter }.first
    return city == "амстердам" || city == "amsterdam" ? "NL" : ""
  }

  package func linkTitle(name: String, variant: String) -> String {
    let code = linkCountry
    let prefix = code.count == 2 && code.allSatisfy({ $0.isASCII && $0.isLetter }) ? code + "-" : ""
    var label = name.components(separatedBy: .controlCharacters).joined(separator: " ")
      .trimmingCharacters(in: .whitespacesAndNewlines)
    if !prefix.isEmpty, label.count >= prefix.count {
      let head = label.prefix(prefix.count)
      if head.allSatisfy(\.isASCII), head.uppercased() == prefix {
        label = String(label.dropFirst(prefix.count)).trimmingCharacters(
          in: .whitespacesAndNewlines)
      }
    }
    if label.isEmpty { label = "Device" }
    // Leave room for the longest suffix and cap UTF-8 bytes so multi-byte emoji
    // never exceed the 2048-byte URL limit or QR code capacity.
    let maxCharacters = 100 - prefix.count - "-stream-one".count
    let maxUTF8 = 180
    var trimmed = ""
    var utf8Count = 0
    for character in label.prefix(maxCharacters) {
      let size = character.utf8.count
      if utf8Count + size > maxUTF8 { break }
      trimmed.append(character)
      utf8Count += size
    }
    trimmed = trimmed.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty { trimmed = "Device" }
    let base = prefix + trimmed
    switch variant {
    case "udp": return base + "-UDP"
    case "packet-up": return base + "-TCP"
    default: return base + "-" + variant
    }
  }

  package var ssh = SSHEndpoint()
  package var panelURL = ""
  package var notes = ""
  package init(name: String, host: String) {
    self.name = name
    self.host = host
  }
}

package enum DeviceKind: String, Codable, CaseIterable, Sendable {
  case phone, tablet, desktop, tv, other
}
package enum XHTTPMode: String, Codable, CaseIterable, Sendable {
  case packetUp = "packet-up"
  case auto
  case streamUp = "stream-up"
  case streamOne = "stream-one"
}
package enum Transport: String, Codable, Sendable, CaseIterable { case vless, hysteria2 }
package enum Credential: Equatable, Codable, Sendable {
  case vlessXHTTP(uuid: UUID, modes: [XHTTPMode])
  case hysteria2(auth: String)

  package var transport: Transport {
    switch self {
    case .vlessXHTTP: .vless
    case .hysteria2: .hysteria2
    }
  }
  package var identity: String {
    switch self {
    case .vlessXHTTP(let uuid, _): uuid.uuidString.lowercased()
    case .hysteria2(let auth): auth
    }
  }
  package var canonical: String {
    if transport == .hysteria2, let colon = identity.firstIndex(of: ":") {
      return identity[..<colon].lowercased() + identity[colon...]
    }
    return identity
  }
  package var counter: String {
    let source =
      transport == .vless ? "vless:" + identity : "hy2:" + String(canonical.prefix { $0 != ":" })
    return SHA256.hash(data: Data(source.utf8)).prefix(16).map { String(format: "%02x", $0) }
      .joined()
  }
  package var variants: [String] {
    switch self {
    case .hysteria2: ["udp"]
    case .vlessXHTTP(_, let modes): XHTTPMode.allCases.filter { modes.contains($0) }.map(\.rawValue)
    }
  }
}

package struct Profile: Identifiable, Equatable, Sendable {
  package var id = UUID()
  package var serverID: UUID
  package var name: String
  // nil keeps the original name of a pre-sync library as a local alias.
  package var localAlias: String?
  package var technicalNames: [Transport: String] = [:]
  package var alias: String {
    get { localAlias ?? name }
    set { localAlias = newValue }
  }
  package var displayName: String {
    if !alias.isEmpty { return alias }
    return technicalNames[.hysteria2] ?? technicalNames[.vless] ?? name
  }
  package var sharingName: String {
    if !alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return alias }
    // With no explicit name, avoid exporting an SSH-discovered account login.
    return "Device-" + id.uuidString.prefix(4)
  }
  package var technicalSummary: String {
    var parts = [String]()
    if let h = technicalNames[.hysteria2] { parts.append("HY2 · " + h) }
    if let x = technicalNames[.vless] { parts.append("XHTTP · " + x) }
    return parts.joined(separator: "   ")
  }
  package func matches(_ text: String) -> Bool {
    displayName.localizedCaseInsensitiveContains(text)
      || technicalNames.values.contains { $0.localizedCaseInsensitiveContains(text) }
  }
  package var deviceKind = DeviceKind.other
  package var createdAt = Date()
  package var credentials: [Credential] = []
  package var originals: [String: String] = [:]
  package var bindings: [Transport: String] = [:]
  package var variants: [String] {
    Transport.allCases.flatMap { kind in credentials.first { $0.transport == kind }?.variants ?? []
    }
  }
  package init(serverID: UUID, name: String) {
    self.serverID = serverID
    self.name = name
  }
}

package struct LinkTemplate: Codable, Equatable, Sendable {
  package var port: Int
  package var path: String
  package struct Option: Codable, Equatable, Sendable {
    package var name: String
    package var value: String?
  }
  package var options: [Option]

  package func generate(host: String, name: String, credential: Credential, variant: String)
    -> String?
  {
    guard let host = Host.normalize(host), credential.variants.contains(variant) else { return nil }
    var components = URLComponents()
    components.scheme = credential.transport.rawValue
    components.host = host.contains(":") ? "[\(host)]" : host
    components.port = port
    components.percentEncodedPath = path
    components.fragment = name
    var items = options.map { URLQueryItem(name: $0.name, value: $0.value) }
    switch credential {
    case .vlessXHTTP:
      components.user = credential.identity
      items.append(.init(name: "mode", value: variant))
    case .hysteria2(let auth):
      let pieces = auth.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
      components.user = String(pieces[0])
      if pieces.count == 2 { components.password = String(pieces[1]) }
    }
    if !items.isEmpty {
      components.queryItems = items
      // Some clients use form decoding, where an unescaped plus becomes a space.
      components.percentEncodedQuery = components.percentEncodedQuery?.replacingOccurrences(
        of: "+", with: "%2B")
    }
    return components.string
  }
}

package enum LinkIssue: String, Error, Sendable {
  case malformed, host, port, authentication, parameters, unsupported, title, shared, conflict,
    template
}

package struct Access: Sendable {
  package var host: String
  package var name: String?
  package var credential: Credential
  package var template: LinkTemplate
  package var raw: String

  package init(_ input: String) throws {
    let line = input.trimmingCharacters(in: .whitespacesAndNewlines)
    guard line.utf8.count <= 2048, !line.contains(where: { $0.isWhitespace }),
      line.range(of: #"%(?![a-fA-F0-9]{2})"#, options: .regularExpression) == nil,
      let components = URLComponents(string: line)
    else { throw LinkIssue.malformed }
    guard let address = components.host, let host = Host.normalize(address) else {
      throw LinkIssue.host
    }
    guard let port = components.port, (1...65535).contains(port) else { throw LinkIssue.port }
    guard let user = components.user, !user.isEmpty else { throw LinkIssue.authentication }
    let items = components.queryItems ?? []
    guard Set(items.map(\.name)).count == items.count else { throw LinkIssue.parameters }
    func query(_ name: String) -> String? { items.first { $0.name == name }?.value }
    var options = items
    switch components.scheme?.lowercased() {
    case "vless":
      guard let uuid = UUID(uuidString: user), components.password == nil else {
        throw LinkIssue.authentication
      }
      guard query("security") == "tls", query("type") == "xhttp",
        let mode = XHTTPMode(rawValue: query("mode") ?? "auto")
      else { throw LinkIssue.parameters }
      credential = .vlessXHTTP(uuid: uuid, modes: [mode])
      options.removeAll { $0.name == "mode" }
    case "hy2", "hysteria2":
      guard components.password != "", !user.hasSuffix(":") else { throw LinkIssue.authentication }
      credential = .hysteria2(auth: user + (components.password.map { ":" + $0 } ?? ""))
    default: throw LinkIssue.unsupported
    }
    let title = components.fragment ?? ""
    guard title.count <= 100, title.rangeOfCharacter(from: .controlCharacters) == nil else {
      throw LinkIssue.title
    }
    let label = title.replacingOccurrences(
      of: #"(?i)-(tcp|udp|auto|stream-up|stream-one|packet-up)$"#, with: "",
      options: .regularExpression)
    name = label.isEmpty ? nil : label
    self.host = host
    template = LinkTemplate(
      port: port, path: components.percentEncodedPath,
      options: options.map { LinkTemplate.Option(name: $0.name, value: $0.value) }.sorted {
        $0.name < $1.name
      })
    raw = line
  }
}

package struct Library: Equatable, Sendable {
  package var servers: [Server] = []
  package var profiles: [Profile] = []
  package var templates: [UUID: [String: LinkTemplate]] = [:]
  package init() {}
  package mutating func remove(serverID: UUID) {
    servers.removeAll { $0.id == serverID }
    profiles.removeAll { $0.serverID == serverID }
    templates[serverID] = nil
  }
  package func link(_ profile: Profile, _ variant: String) -> String? {
    guard
      let current = profiles.first(where: { $0.id == profile.id && $0.serverID == profile.serverID }
      ),
      let server = servers.first(where: { $0.id == current.serverID }),
      let credential = current.credentials.first(where: { $0.variants.contains(variant) })
    else { return nil }
    let caption = server.linkTitle(name: current.sharingName, variant: variant)
    return templates[server.id]?[variant]?.generate(
      host: server.host, name: caption, credential: credential, variant: variant)
  }
}
