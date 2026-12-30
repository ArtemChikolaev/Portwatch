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
    case .healthy: .green
    case .unknown: .secondary
    case .partial: .orange
    case .down: .red
    }
  }
}

func bytes(_ count: Int64) -> String { count.formatted(.byteCount(style: .file)) }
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
    HStack(spacing: 16) {
      socket("TCP/443", status?.tcp, status?.xray)
      socket("UDP/443", status?.udp, status?.hysteria)
      Spacer()
      Label(
        health != .unknown ? status?.rate.map { bytes($0) + localized("/s") } ?? "—" : "—",
        systemImage: "speedometer"
      )
      .monospacedDigit()
    }
    .font(.callout)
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
  private func socket(_ label: String, _ listening: Bool?, _ service: String?) -> some View {
    let ok = listening == true && service == "active"
    let unknown = health == .unknown || listening == nil
    return Label(
      label,
      systemImage: unknown
        ? "questionmark.circle" : ok ? "checkmark.circle.fill" : "xmark.circle.fill"
    )
    .foregroundStyle(unknown ? Color.secondary : ok ? Color.green : Color.red).help(
      service ?? localized("No data"))
  }
}

struct PopoverView: View {
  let servers: [Server]
  var monitor: HealthMonitor
  @Binding var selected: UUID?
  let open: () -> Void
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text("Portwatch").font(.headline)
        Spacer()
        SettingsLink { Image(systemName: "gearshape") }.buttonStyle(.plain)
        Button {
          NSApp.terminate(nil)
        } label: {
          Image(systemName: "power")
        }.buttonStyle(.plain).help(localized("Quit"))
      }
      if let server = servers.first(where: { $0.id == selected }) ?? servers.first {
        let reading = monitor.readings[server.id] ?? Reading()
        let health = monitor.health(server.id)
        Picker(localized("Server"), selection: $selected) {
          ForEach(servers) { Text($0.name).tag(Optional($0.id)) }
        }.labelsHidden()
        Label(health.label, systemImage: health.symbol).font(.title3.bold()).foregroundStyle(
          health.color)
        Signals(reading: reading, health: health)
        if let date = reading.state.checked {
          Text(
            localized("Last check") + " · " + date.formatted(date: .abbreviated, time: .standard)
          ).font(
            .caption
          ).foregroundStyle(.secondary)
        } else {
          Text(
            server.ssh.hostKey == nil
              ? localized("Connect SSH to start monitoring") : localized("No data")
          )
          .foregroundStyle(.secondary)
        }
      } else {
        Text(localized("Add a server"))
      }
      Divider()
      HStack {
        if let server = servers.first(where: { $0.id == selected }) ?? servers.first {
          Button(localized("Check now")) { monitor.refresh(server) }.disabled(
            server.ssh.hostKey == nil || monitor.readings[server.id]?.syncing == true)
        }
        Spacer()
        Button(localized("Open"), action: open).buttonStyle(.borderedProminent)
      }
    }.padding().frame(width: 340)
  }
}
