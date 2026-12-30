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

struct ServerEditor: View {
  @State var server: Server
  let library: Library
  let save: (Library) -> Void
  var original: Server? { library.servers.first { $0.id == server.id } }
  var valid: Bool {
    guard let host = Host.normalize(server.host),
      !library.servers.contains(where: { $0.host == host && $0.id != server.id }),
      (1...65535).contains(server.ssh.port), !server.ssh.user.isEmpty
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
    VStack(spacing: 16) {
      TextField(localized("Name"), text: $profile.name)
      Picker(localized("Device"), selection: $profile.deviceKind) {
        ForEach(DeviceKind.allCases, id: \.self) { Text(localized($0.rawValue)).tag($0) }
      }
      Actions(
        title: localized("Save"),
        enabled: !profile.name.isEmpty
          && !library.profiles.contains {
            $0.serverID == profile.serverID && $0.id != profile.id && $0.name == profile.name
          }
      ) {
        var next = library
        if let index = next.profiles.firstIndex(where: { $0.id == profile.id }) {
          next.profiles[index] = profile
          save(next)
        }
      }
    }.padding(22).frame(width: 390)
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
        Button(localized("Preview")) { editing = false }.disabled(input.isEmpty).keyboardShortcut(
          .defaultAction)
        Cancel()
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
        Actions(title: localized("Import"), enabled: preview.accepted > 0) { apply(preview) }
      }
    }.padding(20).frame(width: 610, height: 450)
  }
}
struct Cancel: View {
  @Environment(\.dismiss) private var dismiss
  var body: some View { Button(localized("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction) }
}
