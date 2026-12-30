import PortwatchCore
import SwiftUI

struct ConnectSheet: View {
  @State var server: Server
  let library: Library
  let save: (Library) -> Void
  @State private var user = "root"
  @State private var key = ""
  @State private var scanned: String?
  @State private var trusted = false
  @State private var inventory: Inventory?
  @State private var preview: Inventory?
  @State private var running = false
  @State private var readTask: Task<Void, Never>?
  @State private var warning: String?
  @State private var confirm = false
  @State private var installed = false
  @State private var publicKey: Data?
  @Environment(\.dismiss) private var dismiss
  private var profiles: [Profile] { library.profiles.filter { $0.serverID == server.id } }
  private var fingerprint: String? {
    var endpoint = server.ssh
    endpoint.hostKey = scanned
    return endpoint.fingerprint
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      Text(localized("Connect existing server")).font(.title2.bold())
      Text("\(server.host) · SSH \(server.ssh.port)").foregroundStyle(.secondary)
      if !trusted {
        if let fingerprint {
          Text(localized("Compare with the Ed25519 fingerprint in the provider console."))
            .fixedSize(
              horizontal: false, vertical: true)
          Text(fingerprint).font(.body.monospaced()).textSelection(.enabled)
          Button(localized("Fingerprint matches")) {
            server.ssh.hostKey = scanned
            trusted = true
          }
        } else {
          Button(localized("Read host fingerprint")) { scan() }
        }
      } else {
        if let inventory {
          Text(
            "Xray \(inventory.xray) · \(inventory.xunit)\nHysteria \(inventory.hysteria) · \(inventory.hunit)"
          ).font(.callout)
          Text(
            "TCP/443 " + (inventory.tcp ? "✓" : "×") + " · UDP/443 " + (inventory.udp ? "✓" : "×"))
          Text(inventory.stats).font(.caption.monospaced())
          List(profiles) { profile in
            let bound = inventory.bind(profile)
            HStack {
              Text(profile.displayName)
              Spacer()
              Text(
                bound.bindings.count == profile.credentials.count
                  ? localized("Found")
                  : bound.bindings.isEmpty ? localized("Not linked") : localized("Conflict"))
            }
          }.frame(minHeight: 70, maxHeight: 130)
          if let preview {
            if installed || preview.diff.isEmpty {
              Label(
                installed ? localized("Agent installed") : localized("No changes required"),
                systemImage: "checkmark.circle")
            } else {
              ScrollView {
                Text(preview.diff).font(.caption.monospaced()).frame(
                  maxWidth: .infinity, alignment: .leading
                ).textSelection(.enabled)
              }.frame(height: 130)
              Button(localized("Install agent")) { confirm = true }
            }
          } else {
            FileChoice(label: localized("Monitoring key"), path: $server.ssh.keyFile)
            Text(localized("Choose a dedicated Ed25519 private key with an adjacent .pub file."))
              .font(
                .caption)
            Button(localized("Preview installation")) { perform(.preview) }.disabled(
              server.ssh.keyFile.isEmpty)
          }
        } else {
          Form {
            TextField(localized("Administrator"), text: $user)
            FileChoice(label: localized("Admin key"), path: $key)
          }
          Text(
            localized(
              "Read-only inventory requires passwordless sudo. Admin key selection is temporary.")
          ).font(.callout).foregroundStyle(.secondary)
          Button(localized("Read inventory")) { perform(.inventory) }
            .disabled(!SSHEndpoint.isValidUser(user) || user == "portwatch-read")
        }
      }
      if let warning { Text(warning).foregroundStyle(.red) }
      if running { ProgressView().controlSize(.small) }
      HStack {
        Cancel()
        Spacer()
        if trusted {
          Button(localized("Save connection")) {
            var next = library
            if let index = next.servers.firstIndex(where: { $0.id == server.id }) {
              server.ssh.monitoringPaused = nil
              next.servers[index] = server
            }
            if let inventory { next.profiles = profilesMerged(next.profiles, inventory) }
            dismiss()
            save(next)
          }.keyboardShortcut(.defaultAction)
        }
      }
    }.padding(22).frame(width: 610).disabled(running).interactiveDismissDisabled(running)
      .onDisappear { readTask?.cancel() }
      .alert(localized("Restart VPN services?"), isPresented: $confirm) {
        Button(localized("Install agent"), role: .destructive) { perform(.install) }
        Button(localized("Cancel"), role: .cancel) {}
      } message: {
        Text(
          localized(
            "Active connections may briefly disconnect. A backup will be created before changes."))
      }
  }
  private func profilesMerged(_ profiles: [Profile], _ response: Inventory) -> [Profile] {
    profiles.map { $0.serverID == server.id ? response.bind($0) : $0 }
  }
  private func scan() {
    running = true
    warning = nil
    readTask = Task {
      defer {
        running = false
        readTask = nil
      }
      do {
        let value = try await ServerClient(server, directory: ServerStore.directory).scan()
        if let pinned = server.ssh.hostKey, pinned != value {
          warning = localized("Host key changed. SSH blocked.")
          return
        }
        scanned = value
        trusted = server.ssh.hostKey != nil
      } catch { warning = localized("SSH or agent unavailable") }
    }
  }
  private func perform(_ operation: ServerClient.Operation) {
    running = true
    warning = nil
    var admin = server
    admin.ssh.user = user
    admin.ssh.keyFile = key
    let task = Task {
      defer {
        running = false
        readTask = nil
      }
      do {
        if operation == .preview {
          let path = server.ssh.keyFile
          guard !SSHEndpoint.sameKeyPath(path, key), FileManager.default.fileExists(atPath: path)
          else {
            throw SSHFailure.configuration
          }
          let data = try Data(contentsOf: URL(fileURLWithPath: path + ".pub"))
          guard data.count < 8192, data.starts(with: Data("ssh-ed25519 ".utf8)) else {
            throw SSHFailure.configuration
          }
          publicKey = data
        }
        guard let resources = Bundle.main.resourceURL else { throw SSHFailure.configuration }
        let result = try await ServerClient(admin, directory: ServerStore.directory).administer(
          operation, resources: resources, previous: inventory, publicKey: publicKey)
        if operation == .inventory {
          inventory = result
        } else {
          server.ssh.user = "portwatch-read"
          preview = result
          installed = operation == .install
        }
      } catch SSHFailure.changed { warning = localized("Host key changed. SSH blocked.") } catch {
        warning = localized("Setup failed. Check SSH, sudo, key files and service layout.")
      }
    }
    if operation != .install { readTask = task }
  }
}
