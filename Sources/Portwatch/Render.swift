#if DEBUG
  import PortwatchCore
  import SwiftUI

  private final class RenderVault: SecretStore {
    func read(_ reference: UUID) throws -> Data { throw CocoaError(.fileReadUnknown) }
    func insert(_ data: Data, at reference: UUID) {}
    func remove(_ reference: UUID) {}
  }

  @MainActor func renderScreens() {
    do {
      let path = URL.temporaryDirectory.appending(path: UUID().uuidString)
      let store = try ServerStore(directory: path, secrets: RenderVault())
      let monitor = HealthMonitor()
      var library = Library()
      var server = Server(name: "Atlas", host: "atlas.example.org")
      server.ssh.hostKey = "fixture"
      library.servers = [server, Server(name: "Orion", host: "orion.example.org")]
      var reading = Reading()
      let time = Int64(Date().timeIntervalSince1970)
      let status = try JSONDecoder().decode(
        Status.self,
        from: Data(
          """
          {"schema":1,"version":"0.3.0","xray":"active","hysteria":"active","tcp":true,"udp":true,"expiry":\(time+350000),"collected":\(time),"rate":2480000}
          """.utf8))
      reading.state.record(status, external: true, at: Date())
      let devices: [(String, DeviceKind)] = [
        ("iPhone", .phone), ("MacBook Air", .desktop), ("Apple TV", .tv), ("iPad mini", .tablet),
        ("Studio", .desktop),
      ]
      for (index, device) in devices.enumerated() {
        var profile = Profile(serverID: server.id, name: device.0)
        profile.deviceKind = device.1
        profile.credentials = [
          .vlessXHTTP(uuid: UUID(), modes: [.packetUp, .auto]), .hysteria2(auth: "fixture-only"),
        ]
        for kind in Transport.allCases {
          let id = UUID().uuidString
          profile.bindings[kind] = id
          var traffic = Traffic()
          traffic.up = Int64(98_156_012 / (index + 1))
          traffic.down = Int64(1_568_500_120 / (index + 1))
          traffic.active = time - Int64(120 + index * 2700)
          reading.totals[.today, default: [:]][id] = traffic
          reading.totals[.all, default: [:]][id] = traffic
        }
        library.profiles.append(profile)
      }
      try store.save(library)
      monitor.readings[server.id] = reading
      func render<V: View>(_ view: V, _ name: String, _ size: NSSize) throws {
        let frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(
          contentRect: frame,
          styleMask: name == "overview" ? [.titled, .resizable, .closable] : [.borderless],
          backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: .aqua)
        let host = NSHostingView(
          rootView: view.environment(\.colorScheme, .light).environment(
            \.locale, .init(identifier: "ru")
          ).background(Color(nsColor: .windowBackgroundColor)))
        host.frame = frame
        window.contentView = host
        window.setFrameOrigin(NSPoint(x: -3000, y: -3000))
        window.orderFront(nil)
        host.layoutSubtreeIfNeeded()
        window.displayIfNeeded()
        RunLoop.main.run(until: Date().addingTimeInterval(0.35))
        guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { exit(2) }
        if name == "overview", let context = NSGraphicsContext(bitmapImageRep: bitmap)?.cgContext {
          context.translateBy(x: 0, y: host.bounds.height)
          context.scaleBy(x: 1, y: -1)
          host.layer?.render(in: context)
        } else {
          host.cacheDisplay(in: host.bounds, to: bitmap)
        }
        window.orderOut(nil)
        try bitmap.representation(using: .png, properties: [:])?.write(
          to: URL(fileURLWithPath: "docs/images/" + name + ".png"))
      }
      let dashboard = Dashboard(store: store, monitor: monitor, selected: .constant(server.id))
      // The glass sidebar in NavigationSplitView is composited outside the window layer.
      try render(
        HSplitView {
          dashboard.sidebar.listStyle(.sidebar).frame(width: 210).background(
            Color(nsColor: .controlBackgroundColor))
          dashboard.detail
        }, "overview", NSSize(width: 1060, height: 450))
      try render(
        PopoverView(
          servers: library.servers, monitor: monitor, selected: .constant(server.id), open: {}),
        "menu", NSSize(width: 340, height: 265))
      try FileManager.default.removeItem(at: path)
      exit(0)
    } catch { exit(1) }
  }
#endif
