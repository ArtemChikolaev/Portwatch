import Foundation
import Network
import PortwatchCore
import SwiftUI
import UserNotifications

private struct TLSResult: Sendable {
  let verified: Bool
  let expiry: Int64?
}

private actor TLSCheck {
  private var result: CheckedContinuation<TLSResult, Never>?
  private var connection: NWConnection?
  private var timeout: Task<Void, Never>?
  func check(host: String, sni: String?) async -> TLSResult {
    let options = NWProtocolTLS.Options()
    if let sni, !sni.isEmpty {
      sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, sni)
    }
    let connection = NWConnection(
      host: .init(host), port: 443, using: NWParameters(tls: options, tcp: NWProtocolTCP.Options()))
    self.connection = connection
    return await withCheckedContinuation { continuation in
      result = continuation
      connection.stateUpdateHandler = { state in
        switch state {
        case .ready: Task { await self.finish(true) }
        case .failed, .cancelled: Task { await self.finish(false) }
        default: break
        }
      }
      connection.start(queue: .global(qos: .utility))
      timeout = Task {
        try? await Task.sleep(for: .seconds(9))
        if !Task.isCancelled { finish(false) }
      }
    }
  }
  private func finish(_ success: Bool) {
    timeout?.cancel()
    timeout = nil
    var expiry: Int64?
    if success,
      let metadata = connection?.metadata(definition: NWProtocolTLS.definition)
        as? NWProtocolTLS.Metadata
    {
      // The public leaf is authoritative when systemd blocks the agent's loopback handshake.
      var leaf = true
      sec_protocol_metadata_access_peer_certificate_chain(metadata.securityProtocolMetadata) {
        item in
        guard leaf else { return }
        leaf = false
        let certificate = sec_certificate_copy_ref(item).takeRetainedValue()
        let key = kSecOIDX509V1ValidityNotAfter as String
        guard
          let values = SecCertificateCopyValues(certificate, [key] as CFArray, nil)
            as? [String: [String: Any]],
          let seconds = values[key]?[kSecPropertyKeyValue as String] as? Double
        else { return }
        expiry = Int64(Date(timeIntervalSinceReferenceDate: seconds).timeIntervalSince1970)
      }
    }
    result?.resume(returning: TLSResult(verified: success, expiry: expiry))
    result = nil
    connection?.cancel()
    connection = nil
  }
}

struct LiveActivity {
  let seconds: Int64
  // Missing is unknown. A measured zero is different from a gap.
  let counters: [String: Bool]

  func hasTraffic(_ profile: Profile, _ kind: Transport) -> Bool? {
    guard let id = profile.bindings[kind] else { return nil }
    return counters[id]
  }
}

struct Reading {
  var state = HealthState()
  var warning: String?
  var profileRevision: String?
  var profileNotice: String?
  var profileWarning = false
  var historyUpdated: Date?
  private(set) var liveAt: Int64?
  private var activity: LiveActivity?
  var syncing = false
  var missing = false
  var rates: (down: Int64, up: Int64)?
  var revoked: [String: Int64] = [:]

  // The first page may include a whole minute of traffic from before the
  // viewer subscribed. It only establishes a baseline for this stream.
  mutating func receiveLive(
    at sample: Int64, totals next: [Period: [String: Traffic]], gaps: Set<String>
  ) {
    let previous = self
    totals = next
    liveAt = sample
    activity = nil
    updateRates(from: previous)
    if !gaps.isEmpty { rates = nil }
    guard let before = previous.liveAt, before > 0, sample > before, sample - before <= 8,
      let old = previous.totals[.all], let latest = next[.all]
    else { return }
    var counters: [String: Bool] = [:]
    for (id, value) in latest {
      guard !gaps.contains(id), let last = old[id],
        value.up >= last.up, value.down >= last.down
      else { continue }
      let increased = value.up > last.up || value.down > last.down
      guard !increased || (value.active > before && value.active <= sample) else { continue }
      counters[id] = increased
    }
    activity = LiveActivity(seconds: sample - before, counters: counters)
  }

  func liveActivity(at now: Date) -> LiveActivity? {
    guard let liveAt, (-5..<10).contains(now.timeIntervalSince1970 - Double(liveAt)),
      !missing, state.status?.live == true
    else { return nil }
    switch state.value(at: now) {
    case .healthy, .partial: return activity
    case .down, .unknown: return nil
    }
  }

  mutating func endLive() {
    liveAt = nil
    activity = nil
    rates = nil
  }

  // A repeated manual refresh may see the same server sample.
  mutating func updateRates(from previous: Reading) {
    rates = nil
    guard !state.unreachable, !previous.state.unreachable, !missing, !previous.missing,
      let current = state.status, liveAt != nil || current.rate != nil,
      let at = liveAt ?? current.collected,
      let before = liveAt == nil ? previous.state.status?.collected : previous.liveAt,
      at >= before, before > 0,
      let latest = totals[.all], let old = previous.totals[.all],
      !latest.isEmpty, latest.keys == old.keys
    else { return }
    let elapsed = at - before
    if elapsed == 0 {
      rates = previous.rates
      return
    }
    guard elapsed < 90 else { return }
    var delta = Traffic()
    for (id, value) in latest {
      guard let last = old[id], value.down >= last.down, value.up >= last.up else { return }
      var change = Traffic()
      change.up = value.up - last.up
      change.down = value.down - last.down
      delta.merge(change)
    }
    if !delta.gap { rates = (delta.down / elapsed, delta.up / elapsed) }
  }

  var totals: [Period: [String: Traffic]] = [:]
  func hasUnmatchedCounters(_ profiles: [Profile]) -> Bool {
    guard !state.unreachable, let today = totals[.today] else { return false }
    let linked = Set(profiles.flatMap { $0.bindings.values })
    return today.contains { id, traffic in
      guard !linked.contains(id), traffic.volume > 0 else { return false }
      if let revokedAt = revoked[id] { return traffic.active > revokedAt }
      return true
    }
  }
  func usage(_ profile: Profile, _ period: Period, kind: Transport? = nil) -> Traffic? {
    let credentials = profile.credentials.filter { kind == nil || $0.transport == kind }
    let records = credentials.compactMap { credential in
      profile.bindings[credential.transport].flatMap { totals[period]?[$0] }
    }
    guard !records.isEmpty else { return nil }
    var value = Traffic()
    value.gap = records.count != credentials.count || missing || state.unreachable
    for record in records { value.merge(record) }
    return value
  }
}

// Use a monotonic clock so wall-clock changes cannot trigger a burst of checks.
struct CheckSchedule {
  private var lastStart: ContinuousClock.Instant?
  private var next: ContinuousClock.Instant?
  private var failures = 0

  func isDue(at now: ContinuousClock.Instant) -> Bool {
    next.map { now >= $0 } ?? true
  }

  mutating func record(start: ContinuousClock.Instant, failed: Bool) {
    lastStart = start
    failures = failed ? min(failures + 1, 4) : 0
    next = start.advanced(by: .seconds(min(600, 60 << failures)))
  }

  // After waking or regaining connectivity, allow an unreachable server to recover
  // without waiting out a multi-minute backoff, while preventing flapping bursts.
  mutating func recover(at now: ContinuousClock.Instant, cooldown: Duration = .seconds(10)) {
    guard failures > 0 else { return }
    let earliest = lastStart?.advanced(by: cooldown) ?? now
    next = min(next ?? now, max(now, earliest))
  }
}

@Observable @MainActor final class HealthMonitor {
  var readings: [UUID: Reading] = [:]
  var now = Date()
  var aggregate: Health {
    let values = servers.map { health($0.id) }
    if values.contains(.down) { return .down }
    if values.contains(.partial) { return .partial }
    return values.isEmpty || values.contains(.unknown) ? .unknown : .healthy
  }
  private final class Lifecycle: @unchecked Sendable {
    let path = NWPathMonitor()
    var wake: NSObjectProtocol?
    var sleep: NSObjectProtocol?
    var loop: Task<Void, Never>?
    var live: Task<Void, Never>?
    var checks: [UUID: Task<Void, Never>] = [:]
    deinit {
      loop?.cancel()
      live?.cancel()
      for task in checks.values { task.cancel() }
      path.cancel()
      if let wake { NSWorkspace.shared.notificationCenter.removeObserver(wake) }
      if let sleep { NSWorkspace.shared.notificationCenter.removeObserver(sleep) }
    }
  }

  private var servers: [Server] = []
  private var names: [UUID: String] = [:]
  private var schedules: [UUID: CheckSchedule] = [:]
  private var outages = Set<UUID>()
  private var notified: [UUID: Int64] = [:]
  private let directory: URL
  init(directory: URL = ServerStore.directory) { self.directory = directory }
  weak var store: ServerStore?
  var editingLibrary = false
  private var running = false
  private let lifecycle = Lifecycle()
  private var histories: [UUID: History] = [:]
  private var checkTokens: [UUID: UUID] = [:]
  private var opening: [UUID: Task<History?, Never>] = [:]
  private var foreground: UUID?
  private var sleeping = false
  private var offline = false
  private var liveID: UUID?
  private var retryLive: [UUID: ContinuousClock.Instant] = [:]
  private var liveFailures: [UUID: Int] = [:]

  func history(for id: UUID) async -> History? {
    if let history = histories[id] { return history }
    guard servers.contains(where: { $0.id == id }) else { return nil }
    if let task = opening[id] { return await task.value }
    let file = directory.appending(path: "usage-" + id.uuidString + ".sqlite")
    let task = Task { try? await History.open(at: file) }
    opening[id] = task
    let history = await task.value
    opening[id] = nil
    guard servers.contains(where: { $0.id == id }) else { return nil }
    histories[id] = history
    return history
  }

  func removeFiles(for server: Server, remaining: Library) async throws {
    let check = lifecycle.checks[server.id]
    let pending = opening[server.id]
    let stream = liveID == server.id ? lifecycle.live : nil
    configure(remaining)
    await check?.value
    await stream?.value
    _ = await pending?.value
    try await ServerClient(server, directory: directory).removeLocalFiles()
  }

  func setForeground(_ id: UUID?) {
    foreground = id
    reconcileLive()
  }

  private func stopLive(failed: Bool = false) {
    guard let id = liveID else { return }
    lifecycle.live?.cancel()
    lifecycle.live = nil
    liveID = nil
    readings[id]?.endLive()
    if failed {
      let failures = min(liveFailures[id] ?? 0, 4)
      retryLive[id] = .now.advanced(by: .seconds(min(300, 30 << failures)))
      liveFailures[id] = failures + 1
    }
  }

  private func reconcileLive() {
    guard !sleeping, !offline, let id = foreground,
      let server = servers.first(where: { $0.id == id }),
      server.ssh.monitors, let reading = readings[id], reading.state.status?.live == true,
      !reading.state.unreachable, !reading.missing, let history = histories[id]
    else {
      stopLive()
      return
    }
    if liveID == id {
      if let at = reading.liveAt, abs(Date().timeIntervalSince1970 - Double(at)) >= 10 {
        stopLive(failed: true)
      }
      return
    }
    stopLive()
    guard !reading.syncing, retryLive[id].map({ $0 <= .now }) ?? true else { return }
    liveID = id
    let client = ServerClient(server, directory: directory)
    lifecycle.live = Task { [weak self] in
      do {
        try await Task.sleep(for: .milliseconds(500))
        let cursor = try await history.cursor()
        try await client.watch(since: cursor) { [weak self] page in
          try Task.checkCancellation()
          let last = try await history.cursor()
          try await history.apply(page, requested: last)
          let totals = try await history.totals(at: Date())
          try Task.checkCancellation()
          await self?.publishLive(id, page: page, totals: totals)
        }
      } catch {
        // The minute check handles errors, resynchronization and host-key warnings.
      }
      if !Task.isCancelled { self?.stopLive(failed: true) }
    }
  }

  private func publishLive(_ id: UUID, page: UsagePage, totals: [Period: [String: Traffic]]) {
    guard !Task.isCancelled, liveID == id, let at = page.sampled, var reading = readings[id]
    else { return }
    reading.receiveLive(
      at: at, totals: totals, gaps: Set(page.items.lazy.filter(\.gap).map(\.id)))
    readings[id] = reading
    liveFailures[id] = nil
    retryLive[id] = nil
  }

  func health(_ id: UUID) -> Health { readings[id]?.state.value(at: now) ?? .unknown }

  private static func sameEndpoint(_ first: Server, _ second: Server) -> Bool {
    first.id == second.id && first.host == second.host && first.ssh.port == second.ssh.port
      && first.ssh.user == second.ssh.user && first.ssh.keyFile == second.ssh.keyFile
      && first.ssh.hostKey == second.ssh.hostKey && first.ssh.monitors == second.ssh.monitors
  }

  private func isCurrent(_ server: Server, token: UUID) -> Bool {
    checkTokens[server.id] == token && servers.contains { Self.sameEndpoint($0, server) }
  }

  func configure(_ library: Library) {
    let updatedByID = Dictionary(uniqueKeysWithValues: library.servers.map { ($0.id, $0) })
    for server in servers {
      guard let updated = updatedByID[server.id] else {
        if liveID == server.id { stopLive() }
        lifecycle.checks.removeValue(forKey: server.id)?.cancel()
        liveFailures[server.id] = nil
        retryLive[server.id] = nil
        readings[server.id] = nil
        schedules[server.id] = nil
        histories[server.id] = nil
        checkTokens[server.id] = nil
        continue
      }
      if !Self.sameEndpoint(server, updated) {
        if liveID == server.id { stopLive() }
        lifecycle.checks.removeValue(forKey: server.id)?.cancel()
        checkTokens[server.id] = nil
        readings[server.id]?.syncing = false
        schedules[server.id] = nil
        if server.host != updated.host || server.ssh.port != updated.ssh.port
          || server.ssh.hostKey != updated.ssh.hostKey
        {
          readings[server.id] = nil
          checkTokens[server.id] = nil
        }
      }
    }
    servers = library.servers
    for server in servers {
      names[server.id] =
        XHTTPMode.allCases.lazy.compactMap { mode in
          library.templates[server.id]?[mode.rawValue]?.options.first { $0.name == "sni" }?.value
        }.first
    }
    guard !running else {
      refreshDue()
      return
    }
    running = true
    lifecycle.path.pathUpdateHandler = { [weak self] update in
      let satisfied = update.status == .satisfied
      Task { @MainActor in self?.handleConnectivity(satisfied: satisfied) }
    }
    lifecycle.path.start(queue: .global(qos: .utility))
    lifecycle.sleep = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.willSleepNotification, object: nil, queue: .main
    ) { [weak self] _ in
      MainActor.assumeIsolated {
        self?.sleeping = true
        self?.stopLive()
      }
    }
    lifecycle.wake = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
    ) { [weak self] _ in
      MainActor.assumeIsolated {
        guard let self else { return }
        self.sleeping = false
        self.handleConnectivity(satisfied: !self.offline)
      }
    }
    lifecycle.loop = Task { [weak self] in
      while !Task.isCancelled {
        let alive = await MainActor.run { [weak self] () -> Bool in
          guard let self else { return false }
          self.refreshDue()
          return true
        }
        if !alive { return }
        try? await Task.sleep(for: .seconds(2))
      }
    }
  }

  private func handleConnectivity(satisfied: Bool) {
    offline = !satisfied
    if satisfied {
      let instant = ContinuousClock.now
      for server in servers where readings[server.id]?.state.unreachable == true {
        schedules[server.id]?.recover(at: instant)
      }
    }
    refreshDue()
  }

  func recordRevoked(_ serverID: UUID, profile: Profile) {
    let ids = Set(profile.bindings.values).union(profile.credentials.map(\.counter))
    guard !ids.isEmpty else { return }
    let observed = ids.compactMap { readings[serverID]?.totals[.today]?[$0]?.active }.max() ?? 0
    let collected = readings[serverID]?.state.status?.collected ?? 0
    let cutoff =
      max(Int64(Date().timeIntervalSince1970), min(collected, 253_402_300_800), observed) + 60
    for id in ids {
      readings[serverID, default: Reading()].revoked[id] = max(
        readings[serverID]?.revoked[id] ?? 0, cutoff)
    }
    Task {
      try? await history(for: serverID)?.markRevoked(Array(ids), at: cutoff)
    }
  }

  private func refreshDue() {
    // The timer only checks deadlines. Publishing each tick rebuilds the menu and rows.
    reconcileLive()
    let date = Date()
    if readings.values.contains(where: { $0.state.value(at: date) != $0.state.value(at: now) }) {
      now = date
    }
    let instant = ContinuousClock.now
    for server in servers where schedules[server.id]?.isDue(at: instant) != false {
      refresh(server)
    }
  }

  // Manual checks bypass the deadline but never overlap an in-flight check.
  func refresh(_ server: Server) {
    let id = server.id
    guard server.ssh.monitors, readings[id]?.syncing != true else { return }
    let token = UUID()
    checkTokens[id] = token
    readings[id, default: Reading()].syncing = true
    let start = ContinuousClock.now
    let client = ServerClient(server, directory: directory)
    lifecycle.checks[id] = Task {
      defer {
        if checkTokens[id] == token {
          readings[id]?.syncing = false
          lifecycle.checks[id] = nil
          reconcileLive()
        }
      }
      let previous = readings[id] ?? Reading()
      let history = await history(for: id)
      guard isCurrent(server, token: token) else { return }
      async let tls = TLSCheck().check(host: server.host, sni: names[id])
      var status: Status?
      var warning: String?
      do {
        status = try await client.status()
      } catch {
        warning =
          (error as? SSHFailure) == .changed
          ? localized("Host key changed. SSH blocked.") : localized("SSH or agent unavailable")
      }
      let probe = await tls
      guard isCurrent(server, token: token) else { return }
      if let expiry = probe.expiry { status?.expiry = expiry }
      now = Date()
      readings[id]?.state.record(status, external: probe.verified, at: now)
      readings[id]?.warning =
        warning ?? (probe.verified ? nil : localized("TCP or TLS verification failed"))
      guard let state = readings[id]?.state else { return }
      notify(server, state)
      if state.unreachable || status?.live != true, liveID == id { stopLive() }
      if let history {
        try? await history.recordCheck(state, at: now)
        guard isCurrent(server, token: token) else { return }
        // While watching, only the stream advances the usage cursor. TLS,
        // service health and profile revisions keep their minute cadence.
        if liveID != id {
          var missing = false
          if !state.unreachable {
            do { try await client.sync(history) } catch { missing = true }
          }
          let totals = try? await history.totals(at: Date())
          let revoked = try? await history.revokedCounters()
          guard isCurrent(server, token: token), var reading = readings[id] else { return }
          reading.missing = missing || totals == nil
          if let totals { reading.totals = totals }
          if let revoked { reading.revoked.merge(revoked, uniquingKeysWith: max) }
          reading.updateRates(from: previous)
          readings[id] = reading
        }
      } else {
        readings[id]?.missing = true
      }
      readings[id]?.historyUpdated = Date()
      if !state.unreachable && !editingLibrary && store != nil,
        await ProfileSync.hasKey(id, directory: directory), isCurrent(server, token: token)
      {
        do {
          guard let revision = state.status?.profileRevision else { throw SSHFailure.agent }
          if revision != readings[id]?.profileRevision || readings[id]?.profileWarning == true {
            let payload = try await client.profiles(revision: revision)
            guard isCurrent(server, token: token) else { return }
            if !editingLibrary, let store {
              let plan = try DiscoveryPlan(payload, server: server, library: store.library)
              let updated = try plan.synchronized()
              if updated != store.library {
                try store.saveSynced(updated)
                QRCache.cache.removeAllObjects()
              }
              readings[id]?.profileRevision = revision
              readings[id]?.profileWarning = false
              readings[id]?.profileNotice =
                plan.missingCount == 0
                ? localized("Profiles synced")
                : localized("Missing on VPS · kept locally") + " · \(plan.missingCount)"
            }
          }
        } catch {
          guard isCurrent(server, token: token) else { return }
          readings[id]?.profileWarning = true
          readings[id]?.profileNotice = localized("Profile sync failed")
        }
      }
      guard isCurrent(server, token: token) else { return }
      schedules[id, default: CheckSchedule()].record(start: start, failed: state.unreachable)
    }
  }
  private func notify(_ server: Server, _ state: HealthState) {
    let id = server.id
    var messages: [String] = []
    if health(id) == .down, outages.insert(id).inserted {
      messages.append(localized("Both VPN services are down"))
    }
    if health(id) == .healthy, outages.remove(id) != nil {
      messages.append(localized("VPN recovered"))
    }
    if !state.unreachable, let expiry = state.status?.expiry,
      Double(expiry) - now.timeIntervalSince1970 < 172800, notified[id] != expiry
    {
      messages.append(localized("Certificate expires in less than two days"))
      notified[id] = expiry
    }
    guard !messages.isEmpty, Bundle.main.bundleIdentifier != nil,
      UserDefaults.standard.bool(forKey: "alerts")
    else { return }
    let content = UNMutableNotificationContent()
    content.title = server.name
    content.body = messages.joined(separator: " · ")
    content.threadIdentifier = id.uuidString
    UNUserNotificationCenter.current().add(
      .init(identifier: id.uuidString, content: content, trigger: nil), withCompletionHandler: nil)
  }
}
