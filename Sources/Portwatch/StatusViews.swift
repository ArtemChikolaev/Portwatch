import PortwatchCore
import SwiftUI

extension Health {
  var label: String {
    switch self {
    case .healthy: localized("Healthy")
    case .unknown: localized("Unknown")
    case .partial: localized("Needs attention")
    case .down: localized("Unavailable")
    }
  }
  var color: Color {
    switch self {
    case .healthy: .mint
    case .unknown: .secondary
    case .partial: .orange
    case .down: .red
    }
  }
}

func bytes(_ count: Int64) -> String {
  count.formatted(.byteCount(style: .file, spellsOutZero: false))
}
func timestamp(_ seconds: Int64?) -> String {
  guard let seconds, seconds > 0 else { return "—" }
  return Date(timeIntervalSince1970: Double(seconds)).formatted(
    date: .abbreviated, time: .shortened)
}
func pair(_ traffic: Traffic) -> String {
  "↑ " + bytes(traffic.up) + "   ↓ " + bytes(traffic.down) + (traffic.gap ? "  ⚠" : "")
}

struct Signals: View {
  var reading: Reading
  var health: Health
  var status: Status? { reading.state.status }
  var body: some View {
    socket("TCP · 443", "XHTTP", status?.tcp, status?.xray)
    socket("UDP · 443", "HY2", status?.udp, status?.hysteria)
    HStack {
      Text(localized("Traffic"))
      Spacer()
      if health == .unknown {
        Text("—")
      } else if let rates = reading.rates {
        Text(
          "↓ " + bytes(rates.down) + localized("/s") + "   ↑ " + bytes(rates.up) + localized("/s"))
      } else {
        Text(status?.rate.map { bytes($0) + localized("/s") } ?? "—")
      }
    }.monospacedDigit().lineLimit(1).minimumScaleFactor(0.8)
    if let warning = reading.warning {
      Label(warning, systemImage: "exclamationmark.triangle").foregroundStyle(.orange).font(
        .callout)
    }
    if reading.missing { Text(localized("History incomplete")).foregroundStyle(.orange) }
    if let status, let checked = reading.state.checked, !reading.state.unreachable {
      if status.collected == nil
        || abs(checked.timeIntervalSince1970 - Double(status.collected ?? 0)) > 120
      {
        Text(localized("Collector data is stale")).foregroundStyle(.secondary)
      }
      if let expiry = status.expiry, Double(expiry) - checked.timeIntervalSince1970 < 172800 {
        Text(localized("Certificate expires in less than two days") + " · " + timestamp(expiry))
          .foregroundStyle(.orange)
      }
      if status.version.compare("0.3.0", options: .numeric) == .orderedAscending {
        Text(localized("Update the agent")).foregroundStyle(.orange)
      }
    }
  }
  private func socket(_ label: String, _ name: String, _ listening: Bool?, _ service: String?)
    -> some View
  {
    let ok = listening == true && service == "active"
    let unknown = health == .unknown || listening == nil
    let state = unknown ? localized("No data") : localized(ok ? "active" : "inactive")
    return HStack {
      Text(label).monospacedDigit()
      Spacer()
      Text(name + " · " + state)
      Image(
        systemName: unknown
          ? "questionmark.circle" : ok ? "checkmark.circle.fill" : "xmark.circle.fill"
      )
      .foregroundStyle(unknown ? Color.secondary : ok ? Color.mint : Color.red)
      .accessibilityHidden(true)
    }.accessibilityElement(children: .combine)
      .help(localized("Service and port status reported by the server"))
  }
}

struct PopoverView: View {
  let servers: [Server]
  var monitor: HealthMonitor
  @Binding var selected: UUID?
  let open: () -> Void
  @AppStorage("showDock") private var showDock = true
  @State private var preferences = false

  private var settingsButton: some View {
    Button {
      preferences = true
    } label: {
      Image(systemName: "gearshape").frame(width: 26, height: 26).contentShape(Rectangle())
    }.buttonStyle(.plain)
      .accessibilityLabel(localized("Settings")).help(localized("Settings"))
  }

  var body: some View {
    VStack(spacing: 0) {
      if preferences {
        VStack(spacing: 0) {
          HStack {
            Button {
              preferences = false
            } label: {
              Label(localized("Back"), systemImage: "chevron.left")
            }.buttonStyle(.plain)
            Spacer()
            Text(localized("Settings")).font(.headline)
          }.padding(.horizontal, 18).padding(.vertical, 14)
          Divider()
          Preferences(showDock: $showDock)
        }.frame(width: 350)
      } else {
        statusPanel
      }
    }.onDisappear { preferences = false }
  }

  private var statusPanel: some View {
    VStack(alignment: .leading, spacing: 13) {
      if let server = servers.first(where: { $0.id == selected }) ?? servers.first {
        let reading = monitor.readings[server.id] ?? Reading()
        let health = monitor.health(server.id)
        HStack(spacing: 9) {
          Image(systemName: health.symbol).foregroundStyle(health.color).accessibilityLabel(
            health.label)
          Text(server.name).fontWeight(.bold).lineLimit(1).help(server.name)
          Spacer(minLength: 4)
          Button {
            monitor.refresh(server)
          } label: {
            Image(systemName: "arrow.clockwise")
          }
          .disabled(!server.ssh.monitors || reading.syncing)
          .help(localized("Check now")).accessibilityLabel(localized("Check now"))
          settingsButton
        }.font(.title3).buttonStyle(.plain)
        if servers.count > 1 {
          Picker(localized("Server"), selection: $selected) {
            ForEach(servers) { Text($0.name).tag(Optional($0.id)) }
          }.labelsHidden().frame(maxWidth: .infinity)
        }
        Divider()
        Signals(reading: reading, health: health)
        if server.ssh.monitors {
          VStack(alignment: .leading, spacing: 4) {
            if let date = reading.state.checked {
              Text(
                localized("Last check") + " · " + date.formatted(date: .omitted, time: .standard))
            }
            Text(localized("Server checks every minute, even with VPN off"))
              .fixedSize(horizontal: false, vertical: true)
          }.font(.caption).foregroundStyle(.secondary)
        } else {
          Text(localized("Connect SSH to start monitoring")).foregroundStyle(.secondary)
        }
      } else {
        HStack {
          Text("Portwatch").font(.headline)
          Spacer()
          settingsButton
        }
        Text(localized("Add a server"))
      }
      Divider()
      HStack {
        Button(localized("Open Portwatch"), action: open)
        Spacer()
        Button(localized("Quit")) { NSApp.terminate(nil) }
      }
    }.padding(18).frame(width: 350)
  }
}
