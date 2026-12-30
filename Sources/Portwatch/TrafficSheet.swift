import PortwatchCore
import SwiftUI

struct TrafficSheet: View {
  let server: Server
  let profiles: [Profile]
  let monitor: HealthMonitor
  @Environment(\.locale) private var locale
  @Environment(\.dismiss) private var dismiss
  @State private var period: Period
  @State private var day: Int64?
  @State private var offset = 0
  @State private var profileID: UUID?
  @State private var firstDay: Int64?
  @State private var buckets: [TrafficBucket] = []
  @State private var error = false
  @State private var selection: Int64?
  @State private var hover: Int64?

  init(server: Server, profiles: [Profile], monitor: HealthMonitor, initial: Period) {
    self.server = server
    self.profiles = profiles
    self.monitor = monitor
    _period = State(initialValue: initial == .today ? .month : initial)
    _day = State(initialValue: initial == .today ? Period.today.since(Date()) : nil)
  }

  private struct Query: Equatable {
    let ids: Set<String>
    let start: Int64
    let days: Int
    let hourly: Bool
    let checked: Date?
  }

  private var today: Int64 { Period.today.since(Date()) }
  private var query: Query {
    let days = day != nil ? 1 : (period == .week ? 7 : 30)
    let start = day ?? today - Int64(offset + days - 1) * 86400
    let ids = profiles.filter { profileID == nil || $0.id == profileID }
      .flatMap { $0.bindings.values }
    let reading = monitor.readings[server.id]
    let live = day == today ? reading?.liveAt.map { Date(timeIntervalSince1970: Double($0)) } : nil
    return Query(
      ids: Set(ids), start: start, days: days, hourly: day != nil,
      checked: live ?? reading?.historyUpdated)
  }

  private var focused: TrafficBucket? {
    buckets.first { $0.id == (hover ?? selection) }
      ?? buckets.last { $0.traffic != nil || $0.warning }
      ?? buckets.last { $0.id <= Int64(Date().timeIntervalSince1970) }
  }

  var body: some View {
    let request = query
    VStack(alignment: .leading, spacing: 16) {
      HStack {
        Text(localized("Traffic")).font(.title.bold())
        Text(server.name).font(.title3).foregroundStyle(.secondary).lineLimit(1)
        Spacer()
        Picker(localized("Device"), selection: $profileID) {
          Text(localized("All profiles")).tag(nil as UUID?)
          ForEach(profiles) { Text($0.displayName).tag(Optional($0.id)) }
        }.labelsHidden().frame(maxWidth: 180)
        Button(localized("Done")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
      HStack {
        if let day {
          Button {
            selection = day
            self.day = nil
            offset = period == .all ? Int((today - day) / 86400) / 30 * 30 : 0
          } label: {
            Label(localized("Days"), systemImage: "chevron.left")
          }
          Text(localized("Hours")).foregroundStyle(.secondary)
        } else {
          Picker(localized("Traffic period"), selection: $period) {
            ForEach([Period.week, .month, .all], id: \.self) { value in
              Text(localized(value == .all ? "All time" : value.rawValue)).tag(value)
            }
          }.labelsHidden().pickerStyle(.segmented).fixedSize()
            .onChange(of: period) {
              offset = 0
              selection = nil
            }
        }
        Spacer()
        if day != nil || period == .all {
          Button {
            move(-1)
          } label: {
            Image(systemName: "chevron.left")
          }
          .disabled(request.start <= (firstDay ?? today))
          .accessibilityLabel(localized("Previous period"))
        }
        Text(rangeTitle(request)).font(.callout.weight(.medium)).monospacedDigit()
        if day != nil || period == .all {
          Button {
            move(1)
          } label: {
            Image(systemName: "chevron.right")
          }
          .disabled(day.map { $0 >= today } ?? (offset == 0))
          .accessibilityLabel(localized("Next period"))
        }
      }
      VStack(alignment: .leading, spacing: 14) {
        if error {
          Text(localized("Could not read local history.")).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, minHeight: 270)
        } else if buckets.isEmpty {
          ProgressView().frame(maxWidth: .infinity, minHeight: 270)
        } else {
          if let focused { detail(focused) }
          histogram
          HStack(spacing: 16) {
            legend("arrow.down", "Download", .blue)
            legend("arrow.up", "Upload", .teal)
            legend("minus", "No data", .secondary)
            legend("exclamationmark.triangle.fill", "Gap or failed check", .orange)
            Spacer()
            Text("UTC").foregroundStyle(.secondary)
          }.font(.caption)
        }
      }.padding(16).panel()
      Text(
        localized(
          day == nil
            ? "Select a day to see hours. Warnings mark collection gaps or failed checks on this Mac."
            : "Select an hour for details. Zero traffic alone does not mean the VPN was down.")
      )
      .font(.callout).foregroundStyle(.secondary)
    }
    .padding(22).frame(width: 720)
    .task(id: request) {
      if buckets.first?.id != request.start || buckets.count != (request.hourly ? 24 : request.days)
      {
        buckets = []
        hover = nil
      }
      do {
        guard let history = await monitor.history(for: server.id) else {
          throw History.Failure.database
        }
        let first: Int64?
        if request.hourly, let firstDay {
          first = firstDay
        } else {
          first = try await history.earliestDay()
        }
        let rows = try await history.buckets(
          ids: request.ids, start: request.start, days: request.days, hourly: request.hourly)
        guard !Task.isCancelled else { return }
        firstDay = first
        error = false
        buckets = rows
      } catch {
        if !Task.isCancelled { self.error = true }
      }
    }
  }

  private func move(_ step: Int) {
    hover = nil
    selection = nil
    if let day {
      let next = day + Int64(step) * 86400
      self.day = next
      if next < period.since(Date()) { period = .all }
    } else {
      offset -= step * 30
    }
  }

  private func legend(_ symbol: String, _ key: String, _ color: Color) -> some View {
    HStack(spacing: 4) {
      Image(systemName: symbol).foregroundStyle(color).fontWeight(.bold)
      Text(localized(key))
    }
  }

  private func dateLabel(_ at: Int64) -> String {
    var style = Date.FormatStyle.dateTime.day().month(.abbreviated).year()
    style.timeZone = .gmt
    style.locale = locale
    return Date(timeIntervalSince1970: Double(at)).formatted(style)
  }

  private func clock(_ at: Int64) -> String {
    String(format: "%02lld:%02lld", (at / 3600) % 24, (at / 60) % 60)
  }

  private func rangeTitle(_ request: Query) -> String {
    if let day { return dateLabel(day) }
    return dateLabel(request.start) + " – "
      + dateLabel(request.start + Int64(request.days - 1) * 86400)
  }

  private func title(_ item: TrafficBucket) -> String {
    day == nil ? dateLabel(item.id) : clock(item.id) + " – " + clock(item.id + 3599)
  }

  private func issues(_ item: TrafficBucket) -> String {
    var notes: [String] = []
    for kind in [Incident.both, .xray, .hysteria, .ssh, .tls] {
      let checks = item.incidents.filter { $0.kind == kind }
      guard let first = checks.first else { continue }
      let name: String
      switch kind {
      case .ssh: name = localized("SSH or agent unavailable")
      case .tls: name = localized("TCP or TLS verification failed")
      case .both: name = localized("Both VPN services are down")
      case .xray: name = localized("XHTTP unavailable")
      case .hysteria: name = localized("HY2 unavailable")
      }
      notes.append(clock(first.at) + " " + name + (checks.count > 1 ? " ×\(checks.count)" : ""))
    }
    if let gap = item.firstGap {
      notes.append((item.dailyOnly ? "" : clock(gap) + " ") + localized("History incomplete"))
    }
    if item.dailyOnly { notes.append(localized("Only the daily total is available")) }
    return notes.joined(separator: "  ·  ")
  }

  private func detail(_ item: TrafficBucket) -> some View {
    let note = issues(item)
    return VStack(alignment: .leading, spacing: 5) {
      HStack {
        Text(title(item)).font(.headline)
        Spacer()
        if let traffic = item.traffic {
          Text("↓ " + bytes(traffic.down)).foregroundStyle(.blue)
          Text("↑ " + bytes(traffic.up)).foregroundStyle(.teal)
          Text(bytes(traffic.volume)).font(.title3.bold())
        } else {
          Text(localized(item.id > Int64(Date().timeIntervalSince1970) ? "Upcoming" : "No data"))
            .foregroundStyle(.secondary)
        }
      }.monospacedDigit().frame(height: 22)
      Text(note.isEmpty ? " " : note).font(.callout)
        .foregroundStyle(item.warning ? Color.orange : Color.secondary)
        .lineLimit(1).help(note)
    }
  }

  private var histogram: some View {
    let peak = buckets.compactMap { $0.traffic?.volume }.max() ?? 0
    let active = focused?.id
    let now = Int64(Date().timeIntervalSince1970)
    return HStack(alignment: .top, spacing: 10) {
      VStack(alignment: .trailing) {
        Text(peak == 0 ? "" : bytes(peak))
        Spacer()
        Text(peak < 2 ? "" : bytes(peak / 2))
        Spacer()
        Text("0")
      }.font(.caption2).foregroundStyle(.secondary).frame(
        width: 67, height: 172, alignment: .trailing)
      HStack(alignment: .top, spacing: 0) {
        ForEach(buckets) { item in
          column(item, peak: peak, active: item.id == active, future: item.id > now)
        }
      }.background(alignment: .top) {
        VStack(spacing: 0) {
          Divider()
          Spacer()
          Divider()
          Spacer()
          Divider()
        }
        .frame(height: 172)
      }
    }
  }

  private func column(_ item: TrafficBucket, peak: Int64, active: Bool, future: Bool) -> some View {
    let volume = item.traffic?.volume ?? 0
    let height = volume == 0 ? 0 : max(3, 171 * CGFloat(volume) / CGFloat(max(1, peak)))
    let down = height * CGFloat(item.traffic?.down ?? 0) / CGFloat(max(1, volume))
    let label =
      day == nil
      ? String(format: "%02lld", dayNumber(item.id)) : String(format: "%02lld", item.id / 3600 % 24)
    return Button {
      selection = item.id
      if day == nil && !item.dailyOnly {
        hover = nil
        selection = nil
        day = item.id
      }
    } label: {
      VStack(spacing: 4) {
        ZStack(alignment: .bottom) {
          if let traffic = item.traffic, traffic.volume > 0 {
            VStack(spacing: 0) {
              Rectangle().fill(.teal).frame(height: max(0, height - down))
              Rectangle().fill(.blue).frame(height: down)
            }.clipShape(RoundedRectangle(cornerRadius: 3))
          } else if !future {
            Capsule().fill(item.traffic == nil ? Color.secondary.opacity(0.55) : Color.blue)
              .frame(height: 2)
          }
        }.frame(maxWidth: 42, minHeight: 172, maxHeight: 172, alignment: .bottom)
          .padding(.horizontal, 2.5)
        Image(systemName: "exclamationmark.triangle.fill").font(.system(size: 9))
          .foregroundStyle(.orange).opacity(item.warning ? 1 : 0)
        Text(label).font(.system(size: 10, weight: active ? .bold : .regular)).monospacedDigit()
          .foregroundStyle(active ? Color.blue : Color.secondary)
      }.frame(maxWidth: .infinity)
        .background(
          active ? Color.blue.opacity(0.09) : .clear, in: RoundedRectangle(cornerRadius: 5)
        )
        .contentShape(Rectangle())
    }.buttonStyle(.plain)
      .disabled(future).opacity(future ? 0.3 : 1)
      .onHover { inside in
        if inside && !future { hover = item.id } else if hover == item.id { hover = nil }
      }
      .accessibilityLabel(title(item))
      .accessibilityValue((item.traffic.map(pair) ?? localized("No data")) + " " + issues(item))
  }

  private func dayNumber(_ at: Int64) -> Int64 {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = .gmt
    return Int64(calendar.component(.day, from: Date(timeIntervalSince1970: Double(at))))
  }
}
