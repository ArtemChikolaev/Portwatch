#if DEBUG
  import PortwatchCore
  import SwiftUI

  private final class RenderVault: SecretStore {
    func read(_ reference: UUID) throws -> Data { throw CocoaError(.fileReadUnknown) }
    func insert(_ data: Data, at reference: UUID) {}
    func remove(_ reference: UUID) {}
  }

  @MainActor func renderScreens() async {
    do {
      let path = URL.temporaryDirectory.appending(path: UUID().uuidString)
      let store = try ServerStore(directory: path, secrets: RenderVault())
      let monitor = HealthMonitor(directory: path)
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
          {"schema":1,"version":"0.5.0","live":true,"xray":"active","hysteria":"active","tcp":true,"udp":true,"expiry":\(time+350000),"collected":\(time),"rate":2480000}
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
      try store.save(library)
      // Synthetic UTC intervals in a disposable store. Keep all SSH checks disabled.
      var local = library
      local.servers[0].ssh.monitoringPaused = true
      monitor.configure(local)
      guard let history = await monitor.history(for: server.id),
        let id = local.profiles.first?.bindings[.vless],
        let laptop = local.profiles[1].bindings[.hysteria2]
      else { exit(1) }
      let today = Period.today.since(Date())
      let volumes = [
        12, 4, 20, 17, 26, 13, 30, 8, 24, 6, 12, 7, 0, 10, 4, 11, 34, 20, 21, 13, 14, 8, 5, 6, 14,
        17, 5, 13, 24, 8,
      ]
      let hourly = [4, 3, 1, 0, 0, 1, 3, 5, 9, 6, 8, 3, 4, 6, 2, 4, 8, 7, 5, 6, 10, 7, 4, 2]
      var points: [[String: Any]] = []
      for (index, volume) in volumes.enumerated() where index != 5 {
        let at = today - Int64(29 - index) * 86400
        for (hour, weight) in hourly.enumerated() where at + Int64(hour * 3600) <= time {
          let start = at + Int64(hour * 3600)
          for (counter, scale) in [(id, 2), (laptop, 1)] {
            let current = counter == id && time - start < 3600
            let value = volume * (current ? max(weight, 8) : weight) * scale * 18000
            let active = current ? time - 2 : start
            points.append([
              "id": counter, "start": start, "span": 60,
              "up": value, "down": value * 5, "gap": index == 14 && hour == 9,
              "active": value == 0 ? 0 : active,
            ])
          }
        }
      }
      let page: [String: Any] = [
        "schema": 1, "history": "test", "next": 1, "more": false, "items": points,
      ]
      try await history.apply(
        JSONDecoder().decode(UsagePage.self, from: JSONSerialization.data(withJSONObject: page)),
        requested: 0)
      let failure = time - min(420, time % 3600)
      try await history.recordCheck(
        HealthState(), at: Date(timeIntervalSince1970: Double(failure)))
      var latest = try await history.totals(at: Date())
      for period in Period.allCases {
        for counter in library.profiles.flatMap({ $0.bindings.values })
        where latest[period]?[counter] == nil {
          latest[period, default: [:]][counter] = Traffic()
        }
      }
      var earlier = latest
      earlier[.all]?[id]?.down -= 10_900_000
      earlier[.all]?[id]?.up -= 1_500_000
      earlier[.all]?[id]?.active = time - 8
      reading.receiveLive(at: time - 5, totals: earlier, gaps: [])
      reading.receiveLive(at: time, totals: latest, gaps: [])
      monitor.readings[server.id] = reading
      func render<V: View>(
        _ view: V, _ name: String, _ size: NSSize, scheme: ColorScheme = .light
      ) async throws {
        let frame = NSRect(origin: .zero, size: size)
        let window = NSWindow(
          contentRect: frame,
          styleMask: [.borderless],
          backing: .buffered, defer: false)
        window.appearance = NSAppearance(named: scheme == .dark ? .darkAqua : .aqua)
        let host = NSHostingView(
          rootView: view.environment(\.controlActiveState, .key).environment(\.colorScheme, scheme)
            .environment(
              \.locale, .init(identifier: "ru")
            ).background(Color(nsColor: .windowBackgroundColor)))
        host.frame = frame
        window.contentView = host
        window.setFrameOrigin(NSPoint(x: -3000, y: -3000))
        window.orderFront(nil)
        host.layoutSubtreeIfNeeded()
        window.displayIfNeeded()
        try await Task.sleep(for: .milliseconds(350))
        guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { exit(2) }
        if name.hasPrefix("overview"),
          let context = NSGraphicsContext(bitmapImageRep: bitmap)?.cgContext
        {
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
      try await render(
        ManageSheet(
          server: server, target: nil, library: library, initialKind: .desktop, save: { _ in false }
        ),
        "create", NSSize(width: 515, height: 490))
      try await render(
        ManageSheet(
          server: server, target: library.profiles[0], library: library, save: { _ in false }),
        "revoke", NSSize(width: 515, height: 490))
      try await render(
        Preferences(showDock: .constant(true)), "settings", NSSize(width: 440, height: 510))
      for (period, name) in [(Period.month, "traffic"), (.today, "hours")] {
        try await render(
          TrafficSheet(
            server: server, profiles: library.profiles, monitor: monitor, initial: period),
          name, NSSize(width: 720, height: 480))
      }
      let dashboard = Dashboard(store: store, monitor: monitor, selected: .constant(server.id))
      try await render(dashboard, "overview", NSSize(width: 1060, height: 680))
      try await render(dashboard, "overview-dark", NSSize(width: 1060, height: 680), scheme: .dark)
      try await render(
        AccessSheet(
          profile: library.profiles[0], library: library, reading: reading,
          period: .constant(.month)), "profile", NSSize(width: 490, height: 425))
      try await render(
        ProfileEditor(profile: library.profiles[0], library: library, save: { _ in }),
        "alias", NSSize(width: 458, height: 315))
      try await render(
        PopoverView(
          servers: library.servers, monitor: monitor, selected: .constant(server.id), open: {}),
        "menu", NSSize(width: 350, height: 300))
      try await render(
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
      try await render(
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
