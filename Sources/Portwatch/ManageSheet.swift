import PortwatchCore
import SwiftUI

extension DeviceKind {
  var exampleName: String {
    switch self {
    case .phone: "iPhone"
    case .desktop: "Mac"
    case .tablet: "iPad"
    case .tv: "Apple TV"
    case .other: localized("Device")
    }
  }

  func preview(_ alias: String, server: Server, variant: String) -> String {
    let name = alias.trimmingCharacters(in: .whitespacesAndNewlines)
    return server.linkTitle(name: name.isEmpty ? exampleName : name, variant: variant)
  }
}

struct ManageSheet: View {
  let server: Server
  let target: Profile?
  let library: Library
  let save: (Library) -> Bool
  @Environment(\.dismiss) private var dismiss
  @State private var draft: ProfileChange
  @State private var alias = ""
  @State private var kind = DeviceKind.phone
  @State private var user = "root"
  @State private var key = ""
  @State private var password = true
  @State private var entry = ""
  @AppStorage("reuseSSH") private var reuseSSH = true
  @State private var confirm = false
  @State private var busy = false
  @State private var failure: String?
  @State private var uncertainRevision: String?
  @State private var verifying = false
  private enum VerificationError: Error { case unchanged }
  @State private var report: ChangeReport?
  @State private var saved: Library?
  @State private var selected: String?
  @State private var period = Period.month

  init(
    server: Server, target: Profile?, library: Library, initialKind: DeviceKind = .phone,
    save: @escaping (Library) -> Bool
  ) {
    _kind = State(initialValue: initialKind)
    self.server = server
    self.target = target
    self.library = library
    self.save = save
    _draft = State(initialValue: ProfileChange(revoking: target))
    if UserDefaults.standard.object(forKey: "reuseSSH") as? Bool != false,
      let login = AdminSession.shared.login(for: server)
        ?? AdminSession.shared.preferredKey(for: server)
    {
      _user = State(initialValue: login.user)
      _password = State(initialValue: login.password)
      _key = State(initialValue: login.key)
    }
  }

  private var created: Profile? {
    guard let login = draft.login else { return nil }
    return saved?.profiles.first {
      $0.serverID == server.id && $0.technicalNames[.hysteria2] == login
    }
  }
  private var title: String { localized(target == nil ? "New profile" : "Delete profile") }
  private var confirmationMessage: String {
    let name = target?.displayName ?? alias
    let warning = localized(
      "A backup will be verified first. Restarting the affected VPN services may briefly disconnect other devices."
    )
    return "\(server.host) · \(name)\n\(warning)"
  }
  private var available: Bool {
    #if DEBUG
      if CommandLine.arguments.contains("--render") { return true }
    #endif
    return server.ssh.monitors
      && FileManager.default.fileExists(
        atPath: ProfileSync.keyFile(server.id, directory: ServerStore.directory).path)
  }
  private var canSignIn: Bool {
    if password {
      if reuseSSH, let login = AdminSession.shared.login(for: server), login.password,
        login.user == user
      {
        return true
      }
      return !entry.isEmpty && entry.utf8.count <= 1024
        && !entry.contains(where: { $0.isNewline || $0 == "\0" })
    }
    return key.isEmpty
      || (key.hasPrefix("/") && key != server.ssh.keyFile
        && !key.hasSuffix(".pub") && FileManager.default.isReadableFile(atPath: key))
  }
  private var valid: Bool {
    available
      && (target != nil
        || (!alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && alias.count <= 100
          && alias.rangeOfCharacter(from: .controlCharacters) == nil))
      && !user.isEmpty && user != "portwatch-read"
      && canSignIn
  }
  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      Text(title).font(.title2.bold())
      Text(server.name + " · " + server.host).foregroundStyle(.secondary)
      if saved != nil {
        Label(
          localized(
            target == nil ? "Profile created" : "Profile deleted from the VPS and this Mac"),
          systemImage: "checkmark.circle.fill"
        )
        .font(.headline).foregroundStyle(.green)
        if let created {
          Text(created.displayName)
          HStack {
            ForEach(created.primaryVariants, id: \.self) { variant in
              Button {
                selected = variant
              } label: {
                Label(variant == "udp" ? "HY2" : "XHTTP", systemImage: "qrcode")
              }
            }
          }
        }
      } else if !available {
        Text(localized("Encrypted profile sync must be configured on this Mac and VPS."))
          .fixedSize(horizontal: false, vertical: true)
      } else if report?.completed != true {
        if let target {
          Text(target.displayName).font(.headline)
          Text(target.technicalSummary).font(.callout.monospaced()).fixedSize(
            horizontal: false, vertical: true)
          Text(
            localized(
              "Portwatch will delete this profile from the VPS and this Mac. All of its links and QR codes will stop working on every device."
            )
          )
          .fixedSize(horizontal: false, vertical: true).foregroundStyle(.red)
        } else {
          Form {
            TextField(localized("Local name"), text: $alias, prompt: Text(kind.exampleName))
            Picker(localized("Device"), selection: $kind) {
              ForEach(DeviceKind.allCases, id: \.self) { Text(localized($0.rawValue)).tag($0) }
            }
            LabeledContent(localized("In links and QR codes")) {
              let name = alias.trimmingCharacters(in: .whitespacesAndNewlines)
              let mode = XHTTPMode.allCases.first {
                library.templates[server.id]?[$0.rawValue] != nil
              }
              let preview = [mode?.rawValue ?? "packet-up", "udp"].map {
                kind.preview(name, server: server, variant: $0)
              }.joined(separator: "  ·  ")
              Text(verbatim: preview).lineLimit(1).truncationMode(.middle).help(preview)
                .foregroundStyle(name.isEmpty ? Color.secondary : Color.primary)
            }
            LabeledContent(localized("Server ID"), value: draft.login ?? "")
          }
        }
        Text(
          target?.primaryVariants.map(variantTitle).joined(separator: "   ·   ")
            ?? "VLESS · XHTTP · TLS     /     Hysteria 2 · UDP"
        )
        .font(.callout.weight(.medium))
        Divider()
        AdminAccess(
          server: server, user: $user, key: $key, password: $password, entry: $entry,
          reuse: reuseSSH
        )
        .onChange(of: password) { failure = nil }
        .onChange(of: key) { failure = nil }
        .onChange(of: entry) { if !entry.isEmpty { failure = nil } }
        Label(
          localized(
            "A backup will be verified first. Restarting the affected VPN services may briefly disconnect other devices."
          ), systemImage: "exclamationmark.triangle"
        )
        .fixedSize(horizontal: false, vertical: true).font(.callout)
      }
      if let backup = report?.backup {
        Text("/var/backups/portwatch/" + backup).textSelection(.enabled).font(.caption.monospaced())
          .foregroundStyle(.secondary)
      }
      if let failure {
        Text(failure).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
      }
      HStack {
        if busy {
          ProgressView().controlSize(.small)
          Text(localized(verifying ? "Verifying profiles…" : "Checking and applying changes…"))
        }
        Spacer()
        Button(localized(saved == nil ? "Cancel" : "Done")) { dismiss() }.keyboardShortcut(
          .cancelAction)
        if saved == nil && available {
          if report?.completed == true || uncertainRevision != nil {
            Button(localized("Refresh from VPS")) { submit(readOnly: true) }
          }
          if report?.completed != true && report?.result != "recovery" && uncertainRevision == nil {
            Button(title, role: target == nil ? nil : .destructive) { confirm = true }
              .buttonStyle(.borderedProminent).tint(target == nil ? Color.accentColor : .red)
              .disabled(!valid)
          }
        }
      }
    }.padding(24).frame(width: 515).disabled(busy).interactiveDismissDisabled(busy)
      .alert(title, isPresented: $confirm) {
        Button(localized("Cancel"), role: .cancel) {}
        Button(
          localized(target == nil ? "Create and restart" : "Delete and restart"),
          role: target == nil ? nil : .destructive
        ) { submit(readOnly: false) }
      } message: {
        Text(confirmationMessage)
      }
      .sheet(isPresented: Binding(get: { selected != nil }, set: { if !$0 { selected = nil } })) {
        if let created, let saved {
          AccessSheet(
            profile: created, library: saved, reading: Reading(), period: $period, initial: selected
          )
        }
      }
  }

  private func submit(readOnly: Bool) {
    guard !busy, let resources = Bundle.main.resourceURL else { return }
    busy = true
    verifying = readOnly
    failure = nil
    Task {
      defer { busy = false }
      do {
        let client = ServerClient(server, directory: ServerStore.directory)
        if !readOnly {
          report = nil
          uncertainRevision = nil
          // Refuse to mutate if the existing sync key cannot read this server.
          guard let revision = try await client.status().profileRevision else {
            throw SSHFailure.agent
          }
          let before = try await client.profiles(revision: revision)
          if target == nil { _ = try DiscoveryPlan(before, server: server, library: library) }
          var admin = server
          admin.ssh.user = user
          admin.ssh.keyFile = password ? "" : key
          do {
            let supplied = password && !entry.isEmpty ? Data(entry.utf8) : nil
            entry = ""
            report = try await ServerClient(admin, directory: ServerStore.directory)
              .changeProfile(
                draft, resources: resources, password: password, reuse: reuseSSH, supplied: supplied
              )
          } catch SSHFailure.authentication {
            failure = localized(
              password
                ? "Check the VPS password and username. No change was sent."
                : "Check the admin key or ssh-agent. No change was sent.")
            return
          } catch SSHFailure.changed {
            throw SSHFailure.changed
          } catch {
            // Restarting the VPN may interrupt the SSH response. Never replay a write.
            uncertainRevision = revision
          }
          if let reply = report, !reply.completed {
            switch reply.result {
            case "conflict":
              failure = localized("Credentials changed. Refresh profiles before trying again.")
            case "restored":
              failure = localized("The change failed. Original settings were restored.")
            case "recovery":
              failure = localized("Automatic recovery failed. Check the VPS console and backup.")
            default:
              failure = localized(
                "Check the server configuration and SSH privileges before retrying.")
            }
            return
          }
        }
        verifying = true
        let next = try await verify(client, after: uncertainRevision)
        guard save(next) else { throw SSHFailure.agent }
        saved = next
      } catch SSHFailure.changed {
        failure = localized("Host key changed. SSH blocked.")
      } catch VerificationError.unchanged {
        failure = localized("The profile list is unchanged. Check again before retrying.")
      } catch {
        if uncertainRevision != nil {
          failure = localized("SSH was interrupted. Check the result without repeating the change.")
        } else if report?.completed == true {
          failure = localized("Server updated. Refresh to verify and save on this Mac.")
        } else {
          failure = localized("Could not read the current profiles. No change was sent.")
        }
      }
    }
  }

  private func verify(_ client: ServerClient, after uncertainRevision: String?) async throws
    -> Library
  {
    for attempt in 0...2 {
      if attempt > 0 { try await Task.sleep(for: .seconds(2 * attempt)) }
      do {
        guard let revision = try await client.status().profileRevision else {
          throw SSHFailure.agent
        }
        guard revision != uncertainRevision else { throw VerificationError.unchanged }
        let snapshot = try await client.profiles(revision: revision)
        return try draft.reconciled(
          snapshot, server: server, library: library, target: target, alias: alias, kind: kind)
      } catch SSHFailure.changed {
        throw SSHFailure.changed
      } catch {
        if attempt == 2 { throw error }
      }
    }
    throw SSHFailure.agent
  }
}
