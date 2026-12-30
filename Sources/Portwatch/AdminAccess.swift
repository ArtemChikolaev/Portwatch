import PortwatchCore
import SwiftUI

struct AdminAccess: View {
  let server: Server
  @Binding var user: String
  @Binding var key: String
  @Binding var password: Bool
  @Binding var entry: String
  let reuse: Bool
  @State private var visible = false
  @FocusState private var focused: Bool
  private var remembered: Bool {
    guard reuse, let login = AdminSession.shared.login(for: server) else { return false }
    return login.user == user && login.password == password && login.key == (password ? "" : key)
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 9) {
      if remembered {
        HStack {
          Label(
            user + " · " + localized(password ? "VPS password" : "SSH key"),
            systemImage: "lock.fill"
          ).foregroundStyle(.secondary)
          Spacer()
          Button(localized("Forget login")) { forget() }
        }
        Text(localized("Signed in for this app session")).font(.callout).foregroundStyle(.secondary)
      } else {
        Form {
          TextField(localized("Administrator"), text: $user)
          Picker("SSH", selection: $password) {
            Text(localized("VPS password")).tag(true)
            Text(localized("SSH key")).tag(false)
          }.pickerStyle(.segmented)
          if password {
            LabeledContent(localized("Password")) {
              HStack(spacing: 8) {
                Group {
                  if visible {
                    TextField(localized("VPS password"), text: $entry)
                      .autocorrectionDisabled().textContentType(.password)
                  } else {
                    SecureField(localized("VPS password"), text: $entry)
                  }
                }.labelsHidden().focused($focused)
                Button {
                  visible.toggle()
                  focused = true
                } label: {
                  Image(systemName: visible ? "eye.slash" : "eye").frame(width: 20)
                }.buttonStyle(.plain)
                  .accessibilityLabel(localized(visible ? "Hide password" : "Show password"))
                Button(localized("Paste")) {
                  if let value = NSPasteboard.general.string(forType: .string) {
                    entry = value.trimmingCharacters(in: .newlines)
                    focused = true
                  }
                }
              }
            }
          } else {
            LabeledContent(localized("Admin key")) {
              HStack {
                Text(key.isEmpty ? "ssh-agent" : URL(fileURLWithPath: key).lastPathComponent)
                  .lineLimit(1).truncationMode(.middle).help(key.isEmpty ? "ssh-agent" : key)
                Spacer()
                if !key.isEmpty {
                  Button("ssh-agent") { key = "" }
                }
                Button(localized("Choose file…")) {
                  let panel = NSOpenPanel()
                  panel.showsHiddenFiles = true
                  panel.directoryURL = URL.homeDirectory.appending(path: ".ssh")
                  if panel.runModal() == .OK, let url = panel.url { key = url.path }
                }
              }
            }
          }
        }
        HStack {
          Text(localized(hint)).font(.callout).foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
          if !password, AdminSession.shared.preferredKey(for: server) != nil {
            Spacer()
            Button(localized("Forget login")) { forget() }
          }
        }
      }
    }
    .onChange(of: password) {
      entry = ""
      visible = false
    }
    .onChange(of: user) {
      entry = ""
      visible = false
    }
    .onDisappear {
      entry = ""
      visible = false
    }
    .task(id: visible) {
      guard visible else { return }
      try? await Task.sleep(for: .seconds(12))
      if !Task.isCancelled { visible = false }
    }
  }

  private func forget() {
    AdminSession.shared.forget(server.id)
    entry = ""
    user = "root"
    key = ""
    visible = false
  }

  private var hint: String {
    if password {
      return reuse
        ? "After sign-in the password stays in memory until you quit Portwatch."
        : "This password will be used once."
    }
    if key.isEmpty { return "Uses ssh-agent. No path required." }
    if key == server.ssh.keyFile || key.hasSuffix(".pub")
      || !FileManager.default.isReadableFile(atPath: key)
    {
      return "Choose a readable private admin key, separate from monitoring."
    }
    return reuse
      ? "After sign-in this Mac remembers the key path, not its contents."
      : "This key will be used once."
  }
}
