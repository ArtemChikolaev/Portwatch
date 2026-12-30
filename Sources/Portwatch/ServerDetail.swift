import PortwatchCore
import SwiftUI

struct ServerDetail<Options: View>: View {
  let monitor: HealthMonitor
  let server: Server
  let profiles: [Profile]
  let reading: Reading
  let health: Health
  @Binding var period: Period
  let edit: (Editor) -> Void
  let copy: (Profile, String) -> Bool
  let refresh: () -> Void
  @ViewBuilder let options: () -> Options
  @State private var query = ""
  @State private var details = false
  @State private var showTraffic = false
  @AppStorage("liveTraffic") private var liveTraffic = true

  private var filtered: [Profile] {
    let text = query.trimmingCharacters(in: .whitespacesAndNewlines)
    return text.isEmpty
      ? profiles : profiles.filter { $0.matches(text) }
  }
  private var linked: Bool { server.ssh.monitors }
  private var checked: String {
    guard let date = reading.state.checked else { return localized("Waiting for agent") }
    return localized("Last check") + " · " + date.formatted(date: .omitted, time: .standard)
  }
  var body: some View {
    let summary = ProfileSummary(profiles, reading: reading, period: period, now: Date())
    VStack(alignment: .leading, spacing: 16) {
      header
      metrics(summary)
      VStack(spacing: 10) {
        profileHeader
        HStack(spacing: 8) {
          Text(localized("Device").uppercased()).frame(maxWidth: .infinity, alignment: .leading)
          Text(localized("Protocols").uppercased()).frame(width: 125, alignment: .leading)
          Text(localized("Traffic").uppercased()).frame(width: 123, alignment: .trailing)
          Text(localized("Access").uppercased()).frame(width: 96, alignment: .trailing)
        }.captionStyle().padding(.horizontal, 17)
        rows(summary)
      }
      footer(summary)
    }.padding(.horizontal, 26).padding(.top, 36).padding(.bottom, 16)
      .sheet(isPresented: $showTraffic) {
        TrafficSheet(server: server, profiles: profiles, monitor: monitor, initial: period)
      }
  }

  private var header: some View {
    HStack(spacing: 10) {
      VStack(alignment: .leading, spacing: 5) {
        Text(server.name).font(.system(size: 27, weight: .bold)).lineLimit(1)
          .minimumScaleFactor(0.72).help(server.name)
        Text(server.host + "    /    TCP + UDP 443").foregroundStyle(.secondary)
          .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
      }
      Spacer(minLength: 0)
      if linked {
        Button {
          edit(.manage(server, nil))
        } label: {
          Label(localized("New profile"), systemImage: "plus")
        }.controlSize(.large).buttonStyle(.borderedProminent).fixedSize()
        Button(action: refresh) {
          Image(systemName: "arrow.clockwise")
        }.disabled(reading.syncing).controlSize(.large).fixedSize().help(localized("Check now"))
          .accessibilityLabel(localized("Check now"))
      } else {
        Button(localized("Connect existing server")) { edit(.connect(server)) }
          .buttonStyle(.borderedProminent).controlSize(.large).fixedSize()
      }
      Menu {
        options()
      } label: {
        Image(systemName: "ellipsis.circle").font(.title2)
      }
      .menuIndicator(.hidden).menuStyle(.borderlessButton).fixedSize()
      .help(localized("Server settings")).accessibilityLabel(localized("Server settings"))
    }
  }

  private func metrics(_ summary: ProfileSummary) -> some View {
    HStack(spacing: 12) {
      metric(
        localized("Status"), health.label,
        linked ? (reading.warning ?? checked) : localized("Not linked"),
        health.symbol, health.color)
      Button {
        showTraffic = true
      } label: {
        metric(
          localized("Traffic") + " · " + localized(period == .all ? "All time" : period.rawValue),
          summary.traffic.map { bytes($0.volume) } ?? "—",
          summary.traffic.map { "↓ " + bytes($0.down) + "   ↑ " + bytes($0.up) }
            ?? localized("No data"),
          "chart.bar.fill", .blue
        ).contentShape(Rectangle())
      }.buttonStyle(.plain)
        .help(localized("Traffic by day and hour"))
        .accessibilityHint(localized("Traffic by day and hour"))
      metric(
        localized("Activity") + (summary.activity == nil ? "" : " · LIVE"),
        summary.active.map(activeLabel) ?? "—",
        activityDetail(summary),
        "waveform.path.ecg", summary.activity == nil ? .secondary : .mint
      )
      .help(
        localized("Color and a dot indicate recent traffic. Only the device knows its VPN status."))
    }
  }

  private func activityDetail(_ summary: ProfileSummary) -> String {
    if let interval = summary.activity {
      guard summary.active != nil else { return localized("No data") }
      return String(format: localized("Traffic over the last %lld s"), interval.seconds)
    }
    guard linked else { return localized("Not linked") }
    guard liveTraffic else { return localized("LIVE is off") }
    if let status = reading.state.status, status.live != true {
      return localized("Update the agent")
    }
    return localized(reading.liveAt == nil ? "No live data" : "Waiting for next sample")
  }

  private func activeLabel(_ count: Int) -> String {
    let unit: String
    if (11...14).contains(count % 100) {
      unit = "profiles"
    } else if count % 10 == 1 {
      unit = "profile"
    } else if (2...4).contains(count % 10) {
      unit = "profiles (few)"
    } else {
      unit = "profiles"
    }
    let ru =
      Bundle.main.preferredLocalizations.first?.hasPrefix("ru") == true
      || CommandLine.arguments.contains("--render")
    return String(count) + " " + localized(ru ? unit : (count == 1 ? "profile" : "profiles"))
  }

  private func metric(
    _ key: String, _ value: String, _ detail: String, _ icon: String, _ color: Color
  ) -> some View {
    VStack(alignment: .leading, spacing: 9) {
      HStack {
        Text(key.uppercased()).captionStyle().lineLimit(1).minimumScaleFactor(0.76)
        Spacer(minLength: 2)
        Image(systemName: icon).foregroundStyle(color).font(.title3)
      }
      Text(value).font(.system(size: 22, weight: .semibold)).lineLimit(1).minimumScaleFactor(0.64)
      Text(detail).font(.callout).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.74)
        .help(detail)
    }.frame(maxWidth: .infinity, alignment: .leading).padding(15).panel()
  }

  private var profileHeader: some View {
    HStack(spacing: 8) {
      Text(localized("Profiles")).font(.title2.bold()).fixedSize()
      Text(String(profiles.count)).font(.callout.weight(.semibold)).foregroundStyle(.secondary)
        .padding(.horizontal, 7).padding(.vertical, 2).background(.quaternary, in: Capsule())
      Spacer(minLength: 0)
      PeriodPicker(period: $period)
      DeviceSearch(query: $query)
    }.padding(.top, 3)
  }

  private func rows(_ summary: ProfileSummary) -> some View {
    let matches = filtered
    return GeometryReader { area in
      let layout = RowLayout(count: matches.count, available: area.size.height)
      Group {
        if matches.isEmpty {
          Text(localized(profiles.isEmpty ? "Import connection links" : "No matching devices"))
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if layout.scrolls {
          ScrollView {
            LazyVStack(spacing: 0) { devices(matches, summary, height: layout.height) }
          }
        } else {
          VStack(spacing: 0) { devices(matches, summary, height: layout.height) }
        }
      }
      .frame(width: area.size.width, height: area.size.height, alignment: .top)
      .clipShape(RoundedRectangle(cornerRadius: 14))
      .panel()
    }
  }

  private func devices(_ matches: [Profile], _ summary: ProfileSummary, height: CGFloat)
    -> some View
  {
    ForEach(matches) { profile in
      DeviceRow(
        profile: profile, reading: reading, period: period,
        traffic: summary.records[profile.id], peak: summary.peak,
        activity: summary.activity,
        revoke: linked ? { edit(.manage(server, profile)) } : nil,
        editAlias: { edit(.profile(profile)) }, open: { edit(.access(profile, $0)) },
        copy: { copy(profile, $0) }, rowHeight: height
      )
      .overlay(alignment: .bottom) {
        if profile.id != matches.last?.id { Divider().padding(.leading, 62) }
      }
      .contextMenu {
        Menu(localized("Show QR code")) {
          VariantActions(profile: profile) { edit(.access(profile, $0)) }
        }
        Menu(localized("Copy link")) {
          VariantActions(profile: profile) { _ = copy(profile, $0) }
        }
        ProfileActions(
          editAlias: { edit(.profile(profile)) },
          revoke: linked ? { edit(.manage(server, profile)) } : nil)
      }
    }
  }

  private func footer(_ summary: ProfileSummary) -> some View {
    HStack {
      Button {
        details.toggle()
      } label: {
        Label(localized("Server details"), systemImage: "info.circle")
      }.buttonStyle(.link)
        .popover(isPresented: $details) {
          VStack(alignment: .leading, spacing: 12) {
            Text(server.name).font(.headline)
            Signals(reading: reading, health: health)
            if let s = reading.state.status {
              Divider()
              Text("Xray · " + s.xray + "     Hysteria · " + s.hysteria)
              Text("TLS · " + timestamp(s.expiry))
              Text("RAM · " + (s.ramFree.map(bytes) ?? "—"))
              Text(localized("Disk free") + " · " + (s.diskFree.map(bytes) ?? "—"))
              Text(
                localized("Uptime") + " · "
                  + (s.uptime.map {
                    Duration.seconds($0).formatted(
                      .units(allowed: [.days, .hours, .minutes], width: .abbreviated))
                  } ?? "—"))
              let latest = reading.totals[.all]?.values.map(\.active).max() ?? 0
              Text(localized("Last traffic") + " · " + timestamp(max(latest, s.lastActive ?? 0)))
              Text("Portwatch Agent " + s.version).foregroundStyle(.secondary)
              if let live = reading.liveAt {
                Text(
                  localized("Last sample") + " · "
                    + Date(timeIntervalSince1970: Double(live)).formatted(
                      date: .omitted, time: .standard)
                )
                .monospacedDigit()
              }
              Text(
                localized(
                  reading.liveAt != nil
                    ? "Live traffic every 5 seconds via SSH"
                    : (s.live == true
                      ? "Traffic updates every minute" : "Update the VPS agent for live traffic."))
              )
              .font(.callout).foregroundStyle(.secondary).fixedSize(
                horizontal: false, vertical: true)
            } else {
              Text(localized("No data"))
            }
          }.frame(width: 325, alignment: .leading).padding(18)
        }
      Spacer()
      if let notice = reading.profileNotice {
        Label(
          notice,
          systemImage: reading.profileWarning
            ? "exclamationmark.triangle" : "arrow.triangle.2.circlepath"
        )
        .foregroundStyle(reading.profileWarning ? Color.orange : Color.secondary)
        .lineLimit(1).help(notice)
      }
      if reading.hasUnmatchedCounters(profiles) {
        let label = localized("Unmatched counters · Find profiles")
        Button(label) { edit(.discover(server)) }
          .buttonStyle(.link).lineLimit(1).truncationMode(.tail).help(label)
      } else if summary.traffic?.gap == true || reading.missing {
        Label(localized("History incomplete"), systemImage: "exclamationmark.triangle")
          .lineLimit(1).help(localized("History incomplete"))
      } else if reading.profileNotice == nil && profiles.contains(where: { $0.shared }) {
        Text(localized("Shared counter for all XHTTP modes")).lineLimit(1)
      }
      Text("· UTC")
    }.font(.callout).foregroundStyle(.secondary)
  }
}

struct RowLayout {
  let height: CGFloat
  let scrolls: Bool
  init(count: Int, available: CGFloat) {
    // Dividers overlay each row. Avoid creating a scroller for a few pixels of overflow.
    let slot = floor(available / CGFloat(max(count, 1)))
    scrolls = count > 0 && slot < 46
    height = scrolls ? 58 : max(46, min(58, slot))
  }
}

struct DeviceSearch: View {
  @Binding var query: String
  @State private var editing = false
  @FocusState private var focused: Bool
  @Environment(\.controlActiveState) private var active

  var body: some View {
    HStack(spacing: 6) {
      // Only create an editor on request. Otherwise AppKit selects the first
      // editable field each time a server dashboard opens.
      if editing {
        Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
        TextField(localized("Search device"), text: $query)
          .textFieldStyle(.plain)
          .focused($focused)
          .onAppear { focused = true }
          .onSubmit { finish() }
          .onExitCommand {
            query = ""
            finish()
          }
          .onChange(of: focused) { if !focused { editing = false } }
      } else {
        Button {
          editing = true
        } label: {
          HStack(spacing: 6) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
            Text(query.isEmpty ? localized("Search device") : query)
              .foregroundStyle(query.isEmpty ? Color.secondary : Color.primary)
              .lineLimit(1).truncationMode(.tail)
            Spacer(minLength: 0)
          }.contentShape(Rectangle())
        }.buttonStyle(.plain).keyboardShortcut("f", modifiers: .command)
          .accessibilityLabel(localized("Search device")).accessibilityValue(query)
      }
      if !query.isEmpty {
        Button {
          query = ""
        } label: {
          Image(systemName: "xmark.circle.fill")
        }
        .buttonStyle(.plain).foregroundStyle(.secondary)
        .help(localized("Clear search")).accessibilityLabel(localized("Clear search"))
      }
    }.padding(.horizontal, 9).padding(.vertical, 6)
      .frame(minWidth: 140, idealWidth: 178, maxWidth: 195)
      .background(.quaternary.opacity(0.55), in: RoundedRectangle(cornerRadius: 8))
      .background { if editing { SearchClickBoundary(dismiss: finish) } }
      .onChange(of: active) { if active == .inactive { finish() } }
  }

  private func finish() {
    focused = false
    editing = false
  }
}

// Clicking a non-focusable SwiftUI view normally leaves AppKit's field editor
// active. Observe only this window while editing and forward every click.
struct SearchClickBoundary: NSViewRepresentable {
  let dismiss: () -> Void
  final class Boundary: NSView {
    var monitor: Any?
    var dismiss: (() -> Void)?
    override func hitTest(_ point: NSPoint) -> NSView? { nil }
    func handle(_ event: NSEvent) {
      guard let window, event.window === window,
        !bounds.contains(convert(event.locationInWindow, from: nil))
      else { return }
      dismiss?()
    }
  }

  func makeNSView(context: Context) -> Boundary {
    let view = Boundary()
    view.monitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) {
      [weak view] event in
      view?.handle(event)
      return event
    }
    return view
  }
  func updateNSView(_ view: Boundary, context: Context) { view.dismiss = dismiss }
  static func dismantleNSView(_ view: Boundary, coordinator: ()) {
    if let monitor = view.monitor { NSEvent.removeMonitor(monitor) }
    view.dismiss = nil
  }
}
