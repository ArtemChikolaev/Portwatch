import PortwatchCore
import SwiftUI

struct DiscoverySheet: View {
  let existing: Server?
  let library: Library
  let save: (Library, UUID) -> Bool
  @Environment(\.dismiss) private var dismiss
  @State private var draft: Server
  @State private var port: String
  @State private var administrator = "root"
  @State private var key = ""
  @State private var verified: Server?
  @State private var plan: DiscoveryPlan?
  @State private var busy = false
  @State private var warning: String?
  @State private var selected = Set<String>()
  @State private var pairs = [String: String]()

  init(existing: Server?, library: Library, save: @escaping (Library, UUID) -> Bool) {
    self.existing = existing
    self.library = library
    self.save = save
    _draft = State(initialValue: existing ?? Server(name: "", host: ""))
    _port = State(initialValue: String(existing?.ssh.port ?? 22))
  }

  @State private var usesSnapshot = false
  @State private var validKey = false
  @State private var readTask: Task<Void, Never>?

  private var valid: Bool {
    Host.normalize(draft.host) != nil && (1...65535).contains(Int(port) ?? 0)
      && SSHEndpoint.isValidUser(administrator) && administrator != "portwatch-read"
      && (key.isEmpty || validKey)
  }

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Label(
        localized(existing == nil ? "Import server via SSH" : "Find profiles on VPS"),
        systemImage: "server.rack"
      ).font(.title2.bold())
      SheetContent {
        if let plan, let server = verified {
          Text(server.name + " · " + server.host).foregroundStyle(.secondary).lineLimit(1)
          DiscoveryPreview(plan: plan, selected: $selected, pairs: $pairs)
          if !server.ssh.monitors {
            Text(localized("You can connect monitoring separately after import."))
              .font(.callout).foregroundStyle(.secondary)
          }
        } else if usesSnapshot {
          Text(draft.name).font(.headline)
          if warning == nil { Text(localized("Loading encrypted profiles from the VPS…")) }
        } else if let server = verified, let fingerprint = server.ssh.fingerprint {
          Text(server.host + " · SSH " + String(server.ssh.port))
          Text(localized("Compare with the Ed25519 fingerprint in the provider console."))
          Text(fingerprint).font(.body.monospaced()).textSelection(.enabled)
          Text("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256")
            .font(.callout.monospaced()).textSelection(.enabled).foregroundStyle(.secondary)
        } else {
          Text(
            localized(
              "Read Xray and Hysteria 2 client settings over SSH. No service changes or restarts.")
          )
          .fixedSize(horizontal: false, vertical: true)
          Form {
            if existing == nil {
              TextField(localized("Name"), text: $draft.name, prompt: Text(localized("Optional")))
              TextField(localized("Host or IP"), text: $draft.host)
              TextField(localized("SSH port"), text: $port)
            } else {
              LabeledContent(localized("Server"), value: draft.name + " · " + draft.host)
            }
            TextField(localized("Administrator"), text: $administrator)
            FileChoice(label: localized("Admin key"), path: $key)
          }
          Text(
            localized(
              "Select a private admin key or use ssh-agent. Requires root or sudo without a password. The monitoring key cannot import profiles."
            )
          )
          .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
          Divider()
          Label(
            localized("Only selected profiles are saved in Keychain. Admin access is temporary."),
            systemImage: "lock.shield"
          )
          .font(.callout).fixedSize(horizontal: false, vertical: true)
        }
        if let warning {
          Text(warning).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
        }
      }
      HStack {
        Cancel()
        if verified != nil && !usesSnapshot {
          Button(localized("Back")) {
            readTask?.cancel()
            verified = nil
            plan = nil
            selected = []
            pairs = [:]
            warning = nil
          }
        }
        Spacer()
        if busy { ProgressView().controlSize(.small) }
        if let plan, let server = verified {
          Button(localized("Import selection")) {
            do {
              let next = try plan.applying(selected: selected, pairs: pairs)
              if save(next, server.id) {
                dismiss()
              } else {
                warning = localized("Could not save library. Check Keychain access.")
              }
            } catch { warning = localized("Check device pairing") }
          }.keyboardShortcut(.defaultAction).disabled(selected.isEmpty && !plan.items.isEmpty)
        } else if let server = verified {
          Button(localized("Fingerprint matches · Read profiles")) { start(server) }
            .buttonStyle(.borderedProminent)
        } else {
          Button(localized("Find profiles")) { start(nil) }
            .keyboardShortcut(.defaultAction).disabled(!valid)
        }
      }
    }.padding(24).frame(width: 590).disabled(busy).interactiveDismissDisabled(busy)
      .task {
        guard existing?.ssh.monitors == true else { return }
        let hasKey = await ProfileSync.hasKey(draft.id, directory: ServerStore.directory)
        guard !Task.isCancelled, !busy, plan == nil else { return }
        usesSnapshot = hasKey
        if hasKey { start(nil) }
      }
      .task(id: key) {
        validKey = false
        let valid = await SSHEndpoint.validAdminKey(key, monitoring: draft.ssh.keyFile)
        if !Task.isCancelled { validKey = valid }
      }
      .onDisappear { readTask?.cancel() }
  }

  private func start(_ confirmed: Server?) {
    guard let host = Host.normalize(draft.host), let port = Int(port) else { return }
    busy = true
    warning = nil
    readTask = Task {
      defer {
        busy = false
        readTask = nil
      }
      do {
        let saved = library.servers.first { $0.host == host }
        var server = confirmed ?? saved ?? draft
        if let saved, saved.ssh.port != port { throw SSHFailure.configuration }
        server.host = host
        server.ssh.port = port
        if server.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
          server.name = host
        }
        if saved?.ssh.monitors != true { server.ssh.monitoringPaused = true }
        if server.ssh.hostKey == nil {
          server.ssh.hostKey = try await ServerClient(server, directory: ServerStore.directory)
            .scan()
          verified = server
          return
        }
        let result: DiscoveredServer
        if usesSnapshot {
          let client = ServerClient(server, directory: ServerStore.directory)
          guard let revision = try await client.status().profileRevision else {
            throw SSHFailure.agent
          }
          result = try await client.profiles(revision: revision)
        } else {
          guard key.isEmpty || !SSHEndpoint.sameKeyPath(key, server.ssh.keyFile),
            let resources = Bundle.main.resourceURL
          else { throw SSHFailure.configuration }
          var admin = server
          admin.ssh.user = administrator
          admin.ssh.keyFile = key
          result = try await ServerClient(admin, directory: ServerStore.directory).discover(
            resources: resources)
        }
        try Task.checkCancellation()
        let preview = try DiscoveryPlan(result, server: server, library: library)
        selected = Set(preview.items.map(\.id))
        pairs = preview.suggested
        plan = preview
        verified = server
        key = ""
      } catch SSHFailure.agent {
        warning = localized("Profile sync failed")
      } catch SSHFailure.changed {
        warning = localized("Host key changed. SSH blocked.")
      } catch DiscoveryError.conflict {
        warning = localized(
          "Server settings or credentials changed. Existing profiles are untouched.")
      } catch is DiscoveryError {
        warning = localized(
          "Unsupported or ambiguous VPN settings. Check XHTTP, TLS and Hysteria userpass on port 443."
        )
      } catch SSHFailure.configuration {
        warning = localized("Check the saved SSH port and choose a separate admin key.")
      } catch {
        warning = localized(
          "Could not read the server. Check SSH, admin key, sudo and Python with PyYAML.")
      }
    }
  }
}

struct DiscoveryPreview: View {
  let plan: DiscoveryPlan
  @Binding var selected: Set<String>
  @Binding var pairs: [String: String]
  var body: some View {
    let targets = plan.items.filter {
      $0.transport == .vless && $0.existing == nil && selected.contains($0.id)
    }
    let count = Set(
      plan.items.filter { selected.contains($0.id) }.map { item in
        if let existing = item.existing { return existing.uuidString }
        if let target = pairs[item.id], selected.contains(target) { return target }
        return item.id
      }
    ).count
    HStack {
      Text(localized("Profiles") + " · \(count)").font(.headline)
      Spacer()
      Button(localized(selected.count == plan.items.count ? "Deselect all" : "Select all")) {
        selected = selected.count == plan.items.count ? [] : Set(plan.items.map(\.id))
        pairs = plan.suggested
      }.buttonStyle(.link)
    }
    if plan.items.isEmpty {
      Text(localized("No clients were found. You can still add this server."))
    } else {
      if !targets.isEmpty
        && plan.items.contains(where: { $0.existing == nil && $0.transport == .hysteria2 })
      {
        Text(
          localized(
            "Check the pairs. For each new HY2 account, choose an XHTTP device or keep it separate."
          )
        )
        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
      }
      List(plan.items) { item in
        HStack {
          Toggle(
            isOn: Binding(
              get: { selected.contains(item.id) },
              set: { on in
                if on {
                  selected.insert(item.id)
                } else {
                  selected.remove(item.id)
                  pairs = pairs.filter { $0.key != item.id && $0.value != item.id }
                }
              })
          ) {
            Text(item.technicalName ?? item.name).lineLimit(1).truncationMode(.middle)
              .help(item.technicalName ?? item.name)
          }.toggleStyle(.checkbox)
          Spacer()
          Text(item.transport == .vless ? "XHTTP" : "HY2")
            .font(.caption.bold()).foregroundStyle(
              item.transport == .vless ? Color.blue : Color.mint)
          if item.existing != nil {
            Text(item.name).lineLimit(1).truncationMode(.middle).help(localized("Already saved"))
              .foregroundStyle(.secondary).frame(
                width: 176, alignment: .trailing)
          } else if item.transport == .hysteria2 && !targets.isEmpty {
            Picker(
              localized("Pair with"),
              selection: Binding(
                get: { pairs[item.id] ?? "" },
                set: { pairs[item.id] = $0.isEmpty ? nil : $0 }
              )
            ) {
              Text(localized("Separate profile")).tag("")
              ForEach(targets) { target in
                Text(target.technicalName ?? target.name).tag(target.id)
                  .disabled(pairs.contains { $0.key != item.id && $0.value == target.id })
              }
            }.labelsHidden().frame(width: 176).disabled(!selected.contains(item.id))
          } else {
            Text(localized("New")).foregroundStyle(.blue).frame(width: 176, alignment: .trailing)
          }
        }
      }.listStyle(.bordered).frame(height: 302)
    }
    if plan.missingCount > 0 {
      Text(localized("Missing on VPS · kept locally") + " · \(plan.missingCount)").foregroundStyle(
        .orange)
    }
  }
}
