import PortwatchCore
import SwiftUI

struct Actions: View {
  let title: String
  var enabled = true
  let apply: () -> Void
  @Environment(\.dismiss) private var dismiss
  var body: some View {
    HStack {
      Spacer()
      Button(localized("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
      Button(title) {
        dismiss()
        apply()
      }.disabled(!enabled).keyboardShortcut(.defaultAction)
    }
  }
}

private struct CountryPicker: View {
  @Binding var server: Server
  private static let countries: [(code: String, name: String)] = Locale.Region.isoRegions.compactMap
  { region in
    let code = region.identifier
    guard code.count == 2, code.allSatisfy({ $0.isLetter }),
      let name = Locale.current.localizedString(forRegionCode: code)
    else { return nil }
    return (code: code, name: name)
  }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }

  var body: some View {
    Picker(
      localized("Server country"),
      selection: Binding(
        get: { server.linkCountry }, set: { server.countryCode = $0 }
      )
    ) {
      Text(localized("No country prefix")).tag("")
      Divider()
      ForEach(Self.countries, id: \.code) { region in
        Text(region.name + " · " + region.code).tag(region.code)
      }
    }
  }
}

struct ServerEditor: View {
  @State var server: Server
  let library: Library
  let save: (Library) -> Void
  var original: Server? { library.servers.first { $0.id == server.id } }
  var valid: Bool {
    guard let host = Host.normalize(server.host),
      !library.servers.contains(where: { $0.host == host && $0.id != server.id }),
      (1...65535).contains(server.ssh.port), SSHEndpoint.isValidUser(server.ssh.user)
    else { return false }
    if server.panelURL.isEmpty { return true }
    guard let url = URL(string: server.panelURL), url.scheme == "https", url.host != nil,
      url.user == nil, url.password == nil, url.query == nil, url.fragment == nil
    else { return false }
    return true
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(original == nil ? localized("Add a server") : localized("Edit server")).font(
        .title2.bold())
      Form {
        TextField(localized("Name"), text: $server.name)
        CountryPicker(server: $server)
        TextField(localized("Host or IP"), text: $server.host).disabled(
          library.profiles.contains { $0.serverID == server.id })
        TextField(localized("SSH port"), value: $server.ssh.port, format: .number.grouping(.never))
        TextField(localized("Monitoring user"), text: $server.ssh.user)
        FileChoice(label: localized("Monitoring key"), path: $server.ssh.keyFile)
        TextField(localized("Hosting panel"), text: $server.panelURL, prompt: Text("https://"))
        TextField(localized("Notes"), text: $server.notes, axis: .vertical).lineLimit(3...5)
      }
      Text(localized("Keep notes free of secrets. Leave the key blank for ssh-agent.")).font(
        .caption
      )
      .foregroundStyle(.secondary)
      if let fingerprint = server.ssh.fingerprint {
        Text(fingerprint).font(.caption.monospaced()).textSelection(.enabled)
      }
      Actions(title: localized("Save"), enabled: valid) {
        var next = library
        guard let host = Host.normalize(server.host) else { return }
        server.host = host
        if server.name.isEmpty { server.name = host }
        if original?.host != host || original?.ssh.port != server.ssh.port {
          server.ssh.hostKey = nil
        }
        if let index = next.servers.firstIndex(where: { $0.id == server.id }) {
          next.servers[index] = server
        } else {
          next.servers.append(server)
        }
        save(next)
      }
    }.padding(22).frame(width: 500)
  }
}

struct FileChoice: View {
  let label: String
  @Binding var path: String
  var body: some View {
    HStack {
      TextField(label, text: $path, prompt: Text("ssh-agent"))
      Button(localized("Choose")) {
        let panel = NSOpenPanel()
        panel.showsHiddenFiles = true
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appending(path: ".ssh")
        if panel.runModal() == .OK, let url = panel.url { path = url.path }
      }
    }
  }
}

struct ProfileEditor: View {
  @State var profile: Profile
  let library: Library
  let save: (Library) -> Void
  var body: some View {
    let alias = profile.alias.trimmingCharacters(in: .whitespacesAndNewlines)
    VStack(alignment: .leading, spacing: 16) {
      Text(localized("Edit local name")).font(.title2.bold())
      if !profile.technicalNames.isEmpty {
        Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 8) {
          ForEach(Transport.allCases, id: \.self) { kind in
            if let value = profile.technicalNames[kind] {
              GridRow {
                Text(kind == .vless ? "XHTTP" : "HY2").foregroundStyle(.secondary)
                Text(value).font(.callout.monospaced()).textSelection(.enabled)
                  .fixedSize(horizontal: false, vertical: true)
              }
            }
          }
        }
        Divider()
      }
      HStack {
        TextField(
          localized("Local name"), text: $profile.alias, prompt: Text(localized("Optional")))
        if !profile.alias.isEmpty {
          Button {
            profile.alias = ""
          } label: {
            Image(systemName: "xmark.circle.fill")
          }
          .buttonStyle(.plain).help(localized("Clear local name"))
          .accessibilityLabel(localized("Clear local name"))
        }
      }
      Text(
        localized("The profile name appears in links and QR codes. Server logins stay unchanged.")
      )
      .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      Picker(localized("Device"), selection: $profile.deviceKind) {
        ForEach(DeviceKind.allCases, id: \.self) { Text(localized($0.rawValue)).tag($0) }
      }
      Actions(
        title: localized("Save"),
        enabled: alias.count <= 100 && alias.rangeOfCharacter(from: .controlCharacters) == nil
      ) {
        profile.alias = alias
        var next = library
        if let index = next.profiles.firstIndex(where: { $0.id == profile.id }) {
          next.profiles[index] = profile
          save(next)
        }
      }
    }.padding(22).frame(width: 458)
  }
}

extension LinkIssue {
  var message: String {
    switch self {
    case .malformed: localized("Malformed link")
    case .host: localized("Invalid host")
    case .port: localized("Invalid port")
    case .authentication: localized("Invalid credentials")
    case .parameters: localized("Invalid or repeated parameters")
    case .unsupported: localized("Unsupported protocol")
    case .title: localized("Invalid name")
    case .shared: localized("Same credential under different names. Shared counter.")
    case .conflict: localized("Different credential. Keep current unless replaced.")
    case .template: localized("Server parameters differ. Skipped.")
    }
  }
}

struct ImportSheet: View {
  @State var input: String
  let library: Library
  let apply: (ImportPreview) -> Void
  @State private var replacing = Set<Int>()
  @State private var editing: Bool
  init(input: String, library: Library, apply: @escaping (ImportPreview) -> Void) {
    self._input = State(initialValue: input)
    self._editing = State(initialValue: input.isEmpty)
    self.library = library
    self.apply = apply
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(localized("Import connection links")).font(.title2.bold())
      if editing {
        Text(localized("One link per line"))
        TextEditor(text: $input).font(.body.monospaced()).autocorrectionDisabled()
        HStack {
          Spacer()
          Cancel()
          Button(localized("Preview")) { editing = false }
            .disabled(input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            .keyboardShortcut(.defaultAction)
        }
      } else {
        let preview = ImportPreview(input, into: library, replacing: replacing)
        Text(localized("Ready to import") + " · \(preview.accepted) / \(preview.lines.count)")
        List(preview.lines) { line in
          HStack {
            Text("#\(line.id)").monospacedDigit().foregroundStyle(.secondary)
            VStack(alignment: .leading) {
              if !line.label.isEmpty { Text(line.label) }
              if let issue = line.issue {
                Text(issue.message).font(.callout).foregroundStyle(
                  line.accepted ? Color.orange : Color.red)
              }
            }
            Spacer()
            if line.issue == .conflict {
              Toggle(
                localized("Replace"),
                isOn: Binding(
                  get: { replacing.contains(line.id) },
                  set: { if $0 { replacing.insert(line.id) } else { replacing.remove(line.id) } }))
            }
          }
        }
        HStack {
          Button(localized("Back")) {
            replacing.removeAll()
            editing = true
          }
          Actions(title: localized("Import"), enabled: preview.accepted > 0) { apply(preview) }
        }
      }
    }.padding(20).frame(width: 610, height: 450)
  }
}
struct Cancel: View {
  @Environment(\.dismiss) private var dismiss
  var body: some View { Button(localized("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction) }
}

// Keep the sheet title and action row visible when errors or a long
// configuration preview push the content beyond the available screen.
struct SheetContent<Content: View>: View {
  @ViewBuilder let content: () -> Content
  @State private var height: CGFloat = 300

  var body: some View {
    let available = (NSScreen.main?.visibleFrame.height ?? 800) - 235
    ScrollView {
      VStack(alignment: .leading, spacing: 16) { content() }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(4)
        .onGeometryChange(for: CGFloat.self) {
          $0.size.height
        } action: {
          height = $0
        }
    }
    .scrollBounceBehavior(.basedOnSize)
    .frame(height: min(height, max(180, min(490, available))))
    .padding(-4)
  }
}
