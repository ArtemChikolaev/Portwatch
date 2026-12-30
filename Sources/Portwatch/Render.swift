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
      server.countryCode = "NL"
      server.ssh.hostKey = "fixture"
      library.servers = [server, Server(name: "Orion", host: "orion.example.org")]
      var reading = Reading()
      let time = Int64(Date().timeIntervalSince1970)
      let status = try JSONDecoder().decode(
        Status.self,
        from: Data(
          """
          {"schema":1,"version":"0.3.1","xray":"active","hysteria":"active","tcp":true,"udp":true,"expiry":\(time+350000),"collected":\(time),"rate":2480000}
          """.utf8))
      reading.state.record(status, external: true, at: Date())
      let devices: [(String, DeviceKind)] = [
        ("iPhone", .phone), ("MacBook Air", .desktop), ("Apple TV", .tv), ("iPad mini", .tablet),
        ("Studio", .desktop),
      ]
      for (index, device) in devices.enumerated() {
        var profile = Profile(serverID: server.id, name: device.0)
        profile.deviceKind = device.1
        profile.technicalNames = [
          .vless: "pw-fixture-0\(index+1)", .hysteria2: "device0\(index+1)",
        ]
        profile.credentials = [
          .vlessXHTTP(uuid: UUID(), modes: [.packetUp, .auto]), .hysteria2(auth: "fixture-only"),
        ]
        for kind in Transport.allCases {
          let id = UUID().uuidString
          profile.bindings[kind] = id
          var traffic = Traffic()
          traffic.up = Int64(98_156_012 / (index + 1))
          traffic.down = Int64(1_568_500_120 / (index + 1))
          if index > 1 || (index == 0 && kind == .hysteria2) || (index == 1 && kind == .vless) {
            traffic.up = 0
            traffic.down = 0
          } else {
            traffic.active = time - Int64(120 + index * 2700)
          }
          for period in Period.allCases { reading.totals[period, default: [:]][id] = traffic }
        }
        library.profiles.append(profile)
      }
      let template = try Access(
        "vless://\(UUID())@atlas.example.org:443?security=tls&type=xhttp&path=%2Ffixture&mode=packet-up"
      )
      let hy = try Access(
        "hysteria2://fixture-only@atlas.example.org:443/?obfs=salamander&obfs-password=test")
      library.templates[server.id] = [
        "packet-up": template.template, "auto": template.template, "udp": hy.template,
      ]
      reading.profileNotice = localized("Profiles synced")
      reading.rates = (2_180_000, 300_000)
      try store.save(library)
      monitor.readings[server.id] = reading
      func render<V: View>(_ view: V, _ name: String, _ size: NSSize) throws {
        let frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(
          contentRect: frame,
          styleMask: [.borderless],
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
      try render(
        ManageSheet(
          server: server, target: nil, library: library, initialKind: .desktop, save: { _ in false }
        ),
        "create", NSSize(width: 515, height: 435))
      try render(
        ManageSheet(
          server: server, target: library.profiles[0], library: library, save: { _ in false }),
        "revoke", NSSize(width: 515, height: 455))
      let dashboard = Dashboard(store: store, monitor: monitor, selected: .constant(server.id))
      try render(dashboard, "overview", NSSize(width: 1060, height: 680))
      try render(
        AccessSheet(
          profile: library.profiles[0], library: library, reading: reading,
          period: .constant(.month)), "profile", NSSize(width: 490, height: 425))
      try render(
        ProfileEditor(profile: library.profiles[0], library: library, save: { _ in }),
        "alias", NSSize(width: 458, height: 315))
      try render(
        PopoverView(
          servers: library.servers, monitor: monitor, selected: .constant(server.id), open: {}),
        "menu", NSSize(width: 350, height: 300))
      try render(
        DiscoverySheet(existing: nil, library: Library(), save: { _, _ in false }),
        "server-import", NSSize(width: 590, height: 410))
      let fixture: [String: Any] = [
        "schema": 1, "path": "/test", "host": "", "sni": "", "mode": "auto",
        "vless": devices.map { ["uuid": UUID().uuidString, "label": $0.0] },
        "hy2": devices.map { ["login": $0.0, "password": "fixture"] },
      ]
      let discovered = try JSONDecoder().decode(
        DiscoveredServer.self,
        from: JSONSerialization.data(withJSONObject: fixture))
      let plan = try DiscoveryPlan(discovered, server: server, library: Library())
      try render(
        VStack(alignment: .leading, spacing: 16) {
          Label(localized("Import server via SSH"), systemImage: "server.rack").font(.title2.bold())
          DiscoveryPreview(
            plan: plan, selected: .constant(Set(plan.items.map(\.id))),
            pairs: .constant(plan.suggested))
          HStack {
            Cancel()
            Button(localized("Back")) {}
            Spacer()
            Button(localized("Import selection")) {}.buttonStyle(.borderedProminent)
          }
        }.padding(24), "server-preview", NSSize(width: 590, height: 528))
      try FileManager.default.removeItem(at: path)
      exit(0)
    } catch { exit(1) }
  }
#endif
