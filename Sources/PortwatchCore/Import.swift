import Foundation

package struct ImportPreview {
  package struct Line: Identifiable {
    package let id: Int
    package var label: String
    package var issue: LinkIssue?
    package var accepted: Bool
  }
  package private(set) var lines: [Line] = []
  package private(set) var library: Library
  package var accepted: Int { lines.filter(\.accepted).count }

  package init(_ text: String, into existing: Library, replacing: Set<Int> = []) {
    library = existing
    for (offset, line) in text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
      .enumerated()
    {
      if line.allSatisfy(\.isWhitespace) { continue }
      let number = offset + 1
      do {
        let link = try Access(String(line))
        lines.append(merge(link, number: number, replace: replacing.contains(number)))
      } catch {
        lines.append(
          Line(id: number, label: "", issue: error as? LinkIssue ?? .malformed, accepted: false))
      }
    }
  }

  private mutating func merge(_ link: Access, number: Int, replace: Bool) -> Line {
    let server =
      library.servers.first { $0.host == link.host } ?? Server(name: link.host, host: link.host)
    let siblings = library.profiles.filter { $0.serverID == server.id }
    let kind = link.credential.transport
    let known = siblings.first { profile in
      profile.credentials.contains {
        $0.transport == kind && $0.identity == link.credential.identity
      }
    }
    var numberForName = number
    var name = link.name ?? known?.name ?? "\(kind.rawValue) · \(numberForName)"
    if link.name == nil && known == nil {
      while siblings.contains(where: { $0.name == name }) {
        numberForName += 1
        name = "\(kind.rawValue) · \(numberForName)"
      }
    }
    let byName = siblings.first { $0.name == name }
    var profile = known ?? byName ?? Profile(serverID: server.id, name: name)
    let variant = link.credential.variants[0]
    var line = Line(
      id: number, label: "\(name) · \(link.host) · \(variant)", issue: nil, accepted: true)
    if let known, known.name != name {
      line.issue = .shared
      line.label += " → \(known.name)"
    }
    if let prior = library.templates[server.id]?[variant], prior != link.template {
      line.issue = .template
      line.accepted = false
      return line
    }
    var credential = link.credential
    if let previous = profile.credentials.first(where: { $0.transport == kind }) {
      if previous.identity != credential.identity {
        line.issue = .conflict
        guard replace else {
          line.accepted = false
          return line
        }
        profile.bindings[kind] = nil
        for key in previous.variants { profile.originals[key] = nil }
      } else if case .vlessXHTTP(let uuid, let modes) = previous {
        credential = .vlessXHTTP(
          uuid: uuid,
          modes: XHTTPMode.allCases.filter { modes.contains($0) || $0.rawValue == variant })
      }
    }
    if !library.servers.contains(server) { library.servers.append(server) }
    library.templates[server.id, default: [:]][variant] = link.template
    profile.credentials.removeAll { $0.transport == kind }
    profile.credentials.append(credential)
    profile.originals[variant] = link.raw
    if let index = library.profiles.firstIndex(where: { $0.id == profile.id }) {
      library.profiles[index] = profile
    } else {
      library.profiles.append(profile)
    }
    return line
  }
}
