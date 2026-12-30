import PortwatchCore
import SwiftUI
import UniformTypeIdentifiers

enum Editor: Identifiable {
  case server(Server)
  case profile(Profile)
  case access(Profile)
  case connect(Server)
  case links(String, URL?)
  var id: String {
    switch self {
    case .server: "server"
    case .profile: "profile"
    case .access: "access"
    case .connect: "connect"
    case .links: "links"
    }
  }
}

struct Dashboard: View {
  let store: ServerStore
  let monitor: HealthMonitor
  @Binding var selected: UUID?
  @State private var editor: Editor?
  @State private var deletion: Editor?
  @State private var message: String?
  @State private var period = Period.today
  @State private var trash: URL?

  var library: Library { store.library }
  var sidebar: some View {
    List(selection: $selected) {
      Section(localized("Servers")) {
        ForEach(library.servers) { server in
          let health = monitor.health(server.id)
          HStack {
            Image(systemName: "server.rack")
            Text(server.name).lineLimit(1)
            Spacer()
            Image(systemName: health.symbol).foregroundStyle(health.color).accessibilityLabel(
              health.label)
          }.tag(server.id).contextMenu { serverMenu(server) }
        }
      }
    }.navigationSplitViewColumnWidth(min: 170, ideal: 210, max: 320)
      .safeAreaInset(edge: .bottom) {
        Button {
          add()
        } label: {
          Label(localized("Add a server"), systemImage: "plus")
        }.buttonStyle(.plain)
          .frame(maxWidth: .infinity, alignment: .leading).padding()
      }
  }
  @ViewBuilder var detail: some View {
    if let server = library.servers.first(where: { $0.id == selected }) {
      ServerDetail(
        server: server, profiles: library.profiles.filter { $0.serverID == server.id },
        reading: monitor.readings[server.id] ?? Reading(), health: monitor.health(server.id),
        period: $period,
        edit: { editor = $0 }, remove: { deletion = .profile($0) }, copy: { copy($0) },
        refresh: { monitor.refresh(server) }
      )
      .navigationTitle(server.name)
      .toolbar {
        Menu {
          serverMenu(server)
        } label: {
          Image(systemName: "ellipsis.circle")
        }.help(localized("Server settings"))
      }
    } else {
      ContentUnavailableView {
        Label(localized("Add a server"), systemImage: "server.rack")
      } description: {
        Text(localized("Import your connection links or configure SSH for an existing server."))
      } actions: {
        Button(localized("Add a server")) { add() }.buttonStyle(.borderedProminent)
        Button(localized("Import file")) { pickFile() }
      }
    }
  }
  var body: some View {
    NavigationSplitView {
      sidebar
    } detail: {
      detail
    }
    .toolbar {
      Menu {
        Button(localized("Import file")) { pickFile() }.keyboardShortcut("o")
        Button(localized("Paste from Clipboard")) {
          editor = .links(NSPasteboard.general.string(forType: .string) ?? "", nil)
        }
        Button(localized("Enter links")) { editor = .links("", nil) }
      } label: {
        Label(localized("Import"), systemImage: "square.and.arrow.down")
      }.help(localized("Import"))
    }
    .dropDestination(for: URL.self) { urls, _ in
      guard urls.count == 1, let url = urls.first, url.isFileURL else { return false }
      load(url)
      return true
    }
    .dropDestination(for: String.self) { strings, _ in
      editor = .links(strings.joined(separator: "\n"), nil)
      return true
    }
    .sheet(item: $editor) { item in
      switch item {
      case .server(let server):
        ServerEditor(server: server, library: library) { next in
          if save(next) { selected = server.id }
        }
      case .profile(let profile): ProfileEditor(profile: profile, library: library) { _ = save($0) }
      case .access(let profile):
        AccessSheet(
          profile: profile, library: library,
          reading: monitor.readings[profile.serverID] ?? Reading(), period: $period)
      case .connect(let server):
        ConnectSheet(server: server, library: library) { next in _ = save(next) }
      case .links(let input, let source):
        ImportSheet(input: input, library: library) { preview in
          let changed = preview.library.profiles.first { !library.profiles.contains($0) }
          if save(preview.library) {
            selected = changed?.serverID ?? selected ?? preview.library.servers.first?.id
            if preview.lines.allSatisfy(\.accepted) { trash = source }
          }
        }
      }
    }
    .alert(localized("Delete locally?"), isPresented: present($deletion)) {
      Button(localized("Delete"), role: .destructive) { delete() }
      Button(localized("Cancel"), role: .cancel) {}
    } message: {
      Text(localized("This removes saved access from this Mac. Server credentials remain valid."))
    }
    .alert(localized("Move source file to Trash?"), isPresented: present($trash)) {
      Button(localized("Move to Trash"), role: .destructive) {
        if let trash {
          do { try FileManager.default.trashItem(at: trash, resultingItemURL: nil) } catch {
            message = localized("Cannot move file to Trash")
          }
        }
      }
      Button(localized("Keep"), role: .cancel) {}
    } message: {
      Text(trash?.lastPathComponent ?? "")
    }
    .alert(message ?? "", isPresented: present($message)) { Button("OK") {} }
  }

  private func present<Value>(_ binding: Binding<Value?>) -> Binding<Bool> {
    Binding(get: { binding.wrappedValue != nil }, set: { if !$0 { binding.wrappedValue = nil } })
  }
  private func add() { editor = .server(Server(name: "", host: "")) }
  private func serverMenu(_ server: Server) -> some View {
    Group {
      Button(localized("Connect existing server")) { editor = .connect(server) }
      Button(localized("Edit server")) { editor = .server(server) }
      if let url = URL(string: server.panelURL), url.scheme == "https" {
        Link(localized("Hosting panel"), destination: url)
      }
      Button(localized("Delete"), role: .destructive) { deletion = .server(server) }
    }
  }
  private func copy(_ profile: Profile) {
    if let variant = profile.variants.first, let link = library.link(profile, variant) {
      ClipboardService.copy(link)
    }
  }
  private func save(_ next: Library) -> Bool {
    do {
      try store.save(next)
      QRCache.cache.removeAllObjects()
      if store.cleanupFailed { message = localized("Old Keychain entries could not be removed") }
      return true
    } catch {
      message = localized("Could not save library. Check Keychain access.")
      return false
    }
  }
  private func delete() {
    var next = library
    switch deletion {
    case .server(let server):
      next.remove(serverID: server.id)
      if save(next) {
        if selected == server.id { selected = next.servers.first?.id }
        for name in [
          "known_hosts-" + server.id.uuidString.lowercased(),
          "usage-" + server.id.uuidString + ".sqlite",
        ] {
          try? FileManager.default.removeItem(at: ServerStore.directory.appending(path: name))
        }
      }
    case .profile(let profile):
      next.profiles.removeAll { $0.id == profile.id }
      _ = save(next)
    default: break
    }
  }
  private func pickFile() {
    let panel = NSOpenPanel()
    panel.allowedContentTypes = [.plainText]
    if panel.runModal() == .OK, let url = panel.url { load(url) }
  }
  private func load(_ url: URL) {
    do {
      let info = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
      guard info.isRegularFile == true, (info.fileSize ?? 0) < 2_000_000 else {
        throw CocoaError(.fileReadTooLarge)
      }
      editor = .links(try String(contentsOf: url, encoding: .utf8), url)
    } catch { message = localized("Choose a UTF-8 text file under 2 MB") }
  }
}

struct ServerDetail: View {
  let server: Server
  let profiles: [Profile]
  let reading: Reading
  let health: Health
  @Binding var period: Period
  let edit: (Editor) -> Void
  let remove: (Profile) -> Void
  let copy: (Profile) -> Void
  let refresh: () -> Void
  @State private var selection: UUID?
  @State private var details = false
  var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      VStack(alignment: .leading, spacing: 14) {
        HStack {
          Label(health.label, systemImage: health.symbol).font(.title2.bold()).foregroundStyle(
            health.color)
          Text(server.host).foregroundStyle(.secondary).textSelection(.enabled)
          Spacer()
          if server.ssh.hostKey != nil {
            if reading.syncing { ProgressView().controlSize(.small) }
            Button(action: refresh) {
              Label(localized("Check now"), systemImage: "arrow.clockwise")
            }
            .disabled(reading.syncing)
          } else {
            Button(localized("Connect existing server")) { edit(.connect(server)) }.buttonStyle(
              .borderedProminent)
          }
        }
        if let status = reading.state.status {
          Signals(reading: reading, health: health)
          DisclosureGroup(isExpanded: $details) {
            Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 6) {
              GridRow {
                Text("Xray · " + status.xray)
                Text("Hysteria · " + status.hysteria)
                Text("Agent " + status.version)
              }
              GridRow {
                Text("TLS · " + timestamp(status.expiry))
                Text("RAM · " + (status.ramFree.map(bytes) ?? "—"))
                Text(localized("Disk free") + " · " + (status.diskFree.map(bytes) ?? "—"))
              }
              GridRow {
                Text(
                  localized("Uptime") + " · "
                    + (status.uptime.map {
                      Duration.seconds($0).formatted(
                        .units(allowed: [.days, .hours, .minutes], width: .abbreviated))
                    } ?? "—"))
                Text(localized("Last traffic") + " · " + timestamp(status.lastActive))
              }
            }.font(.callout).padding(.top, 6)
          } label: {
            Text(
              localized("Last check") + " · "
                + (reading.state.checked?.formatted(date: .abbreviated, time: .standard) ?? "—")
            ).foregroundStyle(.secondary)
          }
        } else {
          Text(
            reading.warning
              ?? (server.ssh.hostKey == nil
                ? localized("Connect SSH to start monitoring") : localized("Waiting for agent"))
          ).foregroundStyle(.secondary)
        }
        Divider()
        HStack {
          Text(localized("Profiles")).font(.headline)
          Text(String(profiles.count)).foregroundStyle(.secondary)
          Spacer()
          PeriodPicker(period: $period)
        }
      }.padding(20)
      Table(profiles, selection: $selection) {
        TableColumn(localized("Name")) { profile in
          Label(profile.name, systemImage: icon(profile.deviceKind)).lineLimit(1)
        }
        TableColumn(localized("Transports")) { profile in
          Text(profile.transports).help(
            profile.shared ? localized("Shared counter for all XHTTP modes") : profile.transports)
        }.width(min: 95, ideal: 125)
        TableColumn(localized("Traffic") + " · UTC") { profile in
          if let traffic = reading.usage(profile, period) {
            Text(pair(traffic)).monospacedDigit().help(
              profile.credentials.map { credential in
                let name = credential.transport == .vless ? "VLESS" : "Hysteria 2"
                return name + " · "
                  + (reading.usage(profile, period, kind: credential.transport).map(pair)
                    ?? localized("No data"))
              }.joined(separator: "\n"))
          } else {
            Text(profile.bindings.isEmpty ? localized("Not linked") : localized("No data"))
              .foregroundStyle(
                .secondary)
          }
        }.width(min: 145, ideal: 230)
        TableColumn(localized("Last activity")) { profile in
          Text(timestamp(reading.usage(profile, .all)?.active)).foregroundStyle(.secondary)
        }.width(min: 100, ideal: 155)
        TableColumn("") { profile in
          Button {
            edit(.access(profile))
          } label: {
            Image(systemName: "qrcode")
          }.buttonStyle(.borderless).help(localized("Show QR code"))
        }.width(28)
      }
      .contextMenu(forSelectionType: UUID.self) { ids in
        if let profile = profiles.first(where: { ids.contains($0.id) }) {
          Button(localized("Show QR code")) { edit(.access(profile)) }
          Button(localized("Copy link")) { copy(profile) }
          Button(localized("Rename")) { edit(.profile(profile)) }
          Button(localized("Delete"), role: .destructive) { remove(profile) }
        }
      } primaryAction: { ids in
        if let profile = profiles.first(where: { ids.contains($0.id) }) { edit(.access(profile)) }
      }
      .overlay {
        if profiles.isEmpty {
          ContentUnavailableView(
            localized("Import connection links"), systemImage: "square.and.arrow.down")
        }
      }
      HStack {
        if profiles.contains(where: { $0.shared }) {
          Label(localized("Shared counter for all XHTTP modes"), systemImage: "link")
        }
        Spacer()
        if profiles.contains(where: { reading.usage($0, period)?.gap == true }) {
          Label(localized("History incomplete"), systemImage: "exclamationmark.triangle")
        }
      }.font(.caption).foregroundStyle(.secondary).padding(10)
    }
  }
  private func icon(_ kind: DeviceKind) -> String {
    switch kind {
    case .phone: "iphone"
    case .desktop: "laptopcomputer"
    case .tv: "appletv"
    case .tablet: "ipad"
    case .other: "person.crop.circle"
    }
  }
}
