import PortwatchCore
import SwiftUI
import UniformTypeIdentifiers

enum Editor: Identifiable {
  case discover(Server?)
  case server(Server)
  case profile(Profile)
  case access(Profile, String?)
  case manage(Server, Profile?)
  case connect(Server)
  case links(String, URL?)
  var id: String {
    switch self {
    case .discover: "discover"
    case .server: "server"
    case .profile: "profile"
    case .access: "access"
    case .manage: "manage"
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
  @State private var serverToRemove: Server?
  @State private var message: String?
  @State private var period = Period.month
  @State private var windowVisible = false
  @AppStorage("liveTraffic") private var liveTraffic = true
  @State private var trash: URL?

  var library: Library { store.library }
  var sidebar: some View {
    VStack(alignment: .leading, spacing: 16) {
      HStack(spacing: 11) {
        Image(nsImage: Brand.mark).resizable().frame(width: 34, height: 30)
          .foregroundStyle(.blue)
        Text("Portwatch").font(.system(size: 21, weight: .bold, design: .rounded))
      }.padding(.horizontal, 8).padding(.bottom, 14)
      VStack(alignment: .leading, spacing: 13) {
        Button {
          editor = .discover(nil)
        } label: {
          Label(localized("Import server via SSH"), systemImage: "server.rack")
        }.keyboardShortcut("n")
        Button {
          add()
        } label: {
          Label(localized("Add server manually"), systemImage: "plus.circle")
        }
        Divider()
        if let server = library.servers.first(where: { $0.id == selected }) {
          Button {
            editor = .discover(server)
          } label: {
            Label(localized("Find profiles on VPS"), systemImage: "person.badge.plus")
          }.help(server.name)
        }
        Menu {
          Button(localized("Import file")) { pickFile() }.keyboardShortcut("o")
          Button(localized("Paste from Clipboard")) {
            editor = .links(NSPasteboard.general.string(forType: .string) ?? "", nil)
          }
          Button(localized("Enter links")) { editor = .links("", nil) }
        } label: {
          Label(localized("Import profile links"), systemImage: "link")
        }.menuStyle(.borderlessButton)
      }.buttonStyle(.plain).foregroundStyle(.blue).padding(.horizontal, 8)
        .lineLimit(1).minimumScaleFactor(0.82)
      Text(localized("My servers").uppercased()).captionStyle().padding(.horizontal, 9)
      ScrollView {
        VStack(spacing: 5) {
          ForEach(library.servers) { server in
            let health = monitor.health(server.id)
            Button {
              selected = server.id
            } label: {
              HStack(spacing: 9) {
                Image(systemName: "server.rack").font(.title3)
                Text(server.name).fontWeight(.medium).lineLimit(2).fixedSize(
                  horizontal: false, vertical: true)
                Spacer(minLength: 2)
                Image(systemName: health.symbol).foregroundStyle(health.color)
                  .accessibilityLabel(health.label)
              }.padding(10).background(
                selected == server.id ? Color.blue.opacity(0.13) : Color.clear,
                in: RoundedRectangle(cornerRadius: 9)
              ).contentShape(Rectangle())
            }.buttonStyle(.plain).help(server.name + " · " + server.host)
              .accessibilityAddTraits(selected == server.id ? .isSelected : [])
              .contextMenu { serverMenu(server) }
          }
        }
      }
      Divider()
      HStack {
        Label(localized("Keychain"), systemImage: "lock.shield").font(.callout.weight(.medium))
        Spacer()
        SettingsLink {
          Image(systemName: "gearshape").frame(width: 26, height: 26).contentShape(Rectangle())
        }.buttonStyle(.plain)
          .help(localized("Settings")).accessibilityLabel(localized("Settings"))
      }
      Text(localized("Profile credentials are saved in Keychain on this Mac."))
        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }.padding(.horizontal, 15).padding(.top, 42).padding(.bottom, 20)
      .background(Color.primary.opacity(0.035))
  }

  @ViewBuilder var detail: some View {
    if let server = library.servers.first(where: { $0.id == selected }) {
      ServerDetail(
        monitor: monitor, server: server,
        profiles: library.profiles.filter { $0.serverID == server.id },
        reading: monitor.readings[server.id] ?? Reading(), health: monitor.health(server.id),
        period: $period,
        edit: { editor = $0 }, copy: { copy($0, $1) },
        refresh: { monitor.refresh(server) }
      ) { serverMenu(server) }.id(server.id)
    } else {
      ContentUnavailableView {
        Label(localized("Add a server"), systemImage: "server.rack")
      } description: {
        Text(localized("Import your connection links or configure SSH for an existing server."))
      } actions: {
        Button(localized("Import server via SSH")) { editor = .discover(nil) }.buttonStyle(
          .borderedProminent)
        Button(localized("Import file")) { pickFile() }
      }
    }
  }

  var body: some View {
    HStack(spacing: 0) {
      sidebar.frame(width: 224)
      Divider()
      detail.frame(maxWidth: .infinity, maxHeight: .infinity)
    }
    .background(Color(nsColor: .windowBackgroundColor))
    .dropDestination(for: URL.self) { urls, _ in
      guard urls.count == 1, let url = urls.first, url.isFileURL else { return false }
      load(url)
      return true
    }
    .dropDestination(for: String.self) { strings, _ in
      editor = .links(strings.joined(separator: "\n"), nil)
      return true
    }
    .onChange(of: editor?.id) { monitor.editingLibrary = editor != nil }
    .background(LiveWindow(visible: $windowVisible))
    .onChange(of: liveTraffic && windowVisible ? selected : nil, initial: true) { _, id in
      monitor.setForeground(id)
    }
    .onDisappear {
      monitor.setForeground(nil)
      monitor.editingLibrary = false
    }
    .sheet(item: $editor) { item in
      switch item {
      case .discover(let server):
        DiscoverySheet(existing: server, library: library) { next, id in
          guard next == library || save(next) else { return false }
          selected = id
          return true
        }
      case .server(let server):
        ServerEditor(server: server, library: library) { next in
          if save(next) { selected = server.id }
        }
      case .profile(let profile): ProfileEditor(profile: profile, library: library) { _ = save($0) }
      case .manage(let server, let target):
        ManageSheet(server: server, target: target, library: library) { next in
          guard save(next) else { return false }
          if let target { monitor.recordRevoked(server.id, profile: target) }
          monitor.refresh(server)
          return true
        }
      case .access(let profile, let variant):
        AccessSheet(
          profile: profile, library: library,
          reading: monitor.readings[profile.serverID] ?? Reading(), period: $period,
          initial: variant)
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
    .alert(localized("Delete locally?"), isPresented: present($serverToRemove)) {
      Button(localized("Delete"), role: .destructive) { removeServer() }
      Button(localized("Cancel"), role: .cancel) {}
    } message: {
      Text(
        localized(
          "This removes local access, history and the profile sync key. Server credentials remain valid."
        ))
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
      if server.ssh.monitors { Button(localized("New profile")) { editor = .manage(server, nil) } }
      Button(localized("Find profiles on VPS")) { editor = .discover(server) }
      Button(localized("Connect existing server")) { editor = .connect(server) }
      Button(localized("Edit server")) { editor = .server(server) }
      if let url = URL(string: server.panelURL), url.scheme == "https" {
        Link(localized("Hosting panel"), destination: url)
      }
      Button(localized("Delete"), role: .destructive) { serverToRemove = server }
    }
  }
  private func copy(_ profile: Profile, _ variant: String) -> Bool {
    guard let link = library.link(profile, variant) else { return false }
    return ClipboardService.copy(link)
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
  private func removeServer() {
    guard let server = serverToRemove else { return }
    var next = library
    next.remove(serverID: server.id)
    if save(next) {
      AdminSession.shared.forget(server.id)
      if selected == server.id { selected = next.servers.first?.id }
      Task {
        do { try await monitor.removeFiles(for: server, remaining: library) } catch {
          message = localized("Some local monitoring files could not be removed.")
        }
      }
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

// A sheet takes keyboard focus away from the dashboard. Track the host
// window's visibility instead, so opening the chart keeps the same stream.
struct LiveWindow: NSViewRepresentable {
  @Binding var visible: Bool

  final class Observer: NSView {
    var changed: ((Bool) -> Void)?

    override func viewDidMoveToWindow() {
      super.viewDidMoveToWindow()
      let center = NotificationCenter.default
      center.removeObserver(self)
      if let window {
        for name in [
          NSWindow.didChangeOcclusionStateNotification, NSWindow.didMiniaturizeNotification,
          NSWindow.didDeminiaturizeNotification, NSWindow.didBecomeMainNotification,
          NSWindow.willCloseNotification,
        ] {
          center.addObserver(self, selector: #selector(refresh), name: name, object: window)
        }
        for name in [
          NSApplication.didBecomeActiveNotification, NSApplication.didResignActiveNotification,
          NSApplication.didHideNotification, NSApplication.didUnhideNotification,
        ] {
          center.addObserver(self, selector: #selector(refresh), name: name, object: NSApp)
        }
      }
      refresh()
    }

    @objc private func refresh() {
      Task { @MainActor [weak self] in
        guard let self else { return }
        guard let window else {
          changed?(false)
          return
        }
        let visible =
          window.occlusionState.contains(.visible)
          || window.attachedSheet?.occlusionState.contains(.visible) == true
        changed?(
          NSApp.isActive && !NSApp.isHidden && window.isVisible && !window.isMiniaturized && visible
        )
      }
    }

    override func hitTest(_ point: NSPoint) -> NSView? { nil }
  }

  func makeNSView(context: Context) -> Observer { Observer() }
  func updateNSView(_ view: Observer, context: Context) {
    view.changed = { visible = $0 }
  }
  static func dismantleNSView(_ view: Observer, coordinator: ()) {
    NotificationCenter.default.removeObserver(view)
    view.changed = nil
  }
}
