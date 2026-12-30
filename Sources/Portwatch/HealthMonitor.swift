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
  func check(host: String, sni: String?) async -> TLSResult {
    let options = NWProtocolTLS.Options()
    if let sni { sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, sni) }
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
      Task {
        try? await Task.sleep(for: .seconds(9))
        finish(false)
      }
    }
  }
  private func finish(_ success: Bool) {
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

struct Reading {
  var state = HealthState()
  var warning: String?
  var profileRevision: String?
  var profileNotice: String?
  var profileWarning = false
  var syncing = false
  var missing = false
  var rates: (down: Int64, up: Int64)?
  // A repeated manual refresh may see the same server sample.
  mutating func updateRates(from previous: Reading) {
    rates = nil
    guard !state.unreachable, !previous.state.unreachable, !missing, !previous.missing,
      let current = state.status, current.rate != nil,
      let at = current.collected, let before = previous.state.status?.collected,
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
    return today.contains { !linked.contains($0.key) && $0.value.volume > 0 }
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
  private var next: ContinuousClock.Instant?
  private var failures = 0

  func isDue(at now: ContinuousClock.Instant) -> Bool {
    next.map { now >= $0 } ?? true
  }

  mutating func record(start: ContinuousClock.Instant, failed: Bool) {
    failures = failed ? min(failures + 1, 4) : 0
    next = start.advanced(by: .seconds(min(600, 60 << failures)))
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
  private var servers: [Server] = []
  private var names: [UUID: String] = [:]
  private var schedules: [UUID: CheckSchedule] = [:]
  private var outages = Set<UUID>()
  private var notified: [UUID: Int64] = [:]
  private let directory = ServerStore.directory
  weak var store: ServerStore?
  var editingLibrary = false
  private var running = false
  private let path = NWPathMonitor()
  private var wake: NSObjectProtocol?
  private var histories: [UUID: History] = [:]

  func health(_ id: UUID) -> Health { readings[id]?.state.value(at: now) ?? .unknown }

  func configure(_ library: Library) {
    for server in servers where !library.servers.contains(server) {
      readings[server.id] = nil
      schedules[server.id] = nil
      histories[server.id] = nil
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
    path.pathUpdateHandler = { [weak self] _ in Task { @MainActor in self?.refreshDue() } }
    path.start(queue: .global(qos: .utility))
    wake = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
    ) { [weak self] _ in Task { @MainActor in self?.refreshDue() } }
    Task { [weak self] in
      while let self {
        self.refreshDue()
        try? await Task.sleep(for: .seconds(2))
      }
    }
  }
  private func refreshDue() {
    // The timer only checks deadlines. Publishing each tick rebuilds the menu and rows.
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
    readings[id, default: Reading()].syncing = true
    let start = ContinuousClock.now
    let client = ServerClient(server, directory: directory)
    Task {
      let previous = readings[id] ?? Reading()
      var reading = previous
      reading.rates = nil
      let file = directory.appending(path: "usage-" + id.uuidString + ".sqlite")
      let history = histories[id] ?? (try? History(at: file))
      histories[id] = history
      async let tls = TLSCheck().check(host: server.host, sni: names[id])
      do {
        var status = try await client.status()
        let probe = await tls
        let verified = probe.verified
        if let expiry = probe.expiry { status.expiry = expiry }
        reading.state.record(status, external: verified, at: Date())
        reading.warning = verified ? nil : localized("TCP or TLS verification failed")
      } catch {
        reading.state.record(nil, external: await tls.verified, at: Date())
        reading.warning =
          (error as? SSHFailure) == .changed
          ? localized("Host key changed. SSH blocked.") : localized("SSH or agent unavailable")
      }
      guard servers.contains(server) else { return }
      now = Date()
      readings[id] = reading
      notify(server, reading.state)
      if let history {
        if !reading.state.unreachable {
          do {
            try await client.sync(history)
            reading.missing = false
          } catch { reading.missing = true }
        }
        do { reading.totals = try await history.totals(at: Date()) } catch {
          reading.missing = true
        }
      } else {
        reading.missing = true
      }
      guard servers.contains(server) else { return }
      if !reading.state.unreachable && !editingLibrary && store != nil,
        FileManager.default.fileExists(atPath: ProfileSync.keyFile(id, directory: directory).path)
      {
        do {
          guard let revision = reading.state.status?.profileRevision else { throw SSHFailure.agent }
          if revision != reading.profileRevision || reading.profileWarning {
            let payload = try await client.profiles(revision: revision)
            guard servers.contains(server) else { return }
            if !editingLibrary, let store {
              let plan = try DiscoveryPlan(payload, server: server, library: store.library)
              let updated = try plan.synchronized()
              if updated != store.library {
                try store.saveSynced(updated)
                QRCache.cache.removeAllObjects()
              }
              reading.profileRevision = revision
              reading.profileWarning = false
              reading.profileNotice =
                plan.missingCount == 0
                ? localized("Profiles synced")
                : localized("Missing on VPS · kept locally") + " · \(plan.missingCount)"
            }
          }
        } catch {
          reading.profileWarning = true
          reading.profileNotice = localized("Profile sync failed")
        }
      }
      guard servers.contains(server) else { return }
      reading.updateRates(from: previous)
      reading.syncing = false
      readings[id] = reading
      schedules[id, default: CheckSchedule()].record(
        start: start, failed: reading.state.unreachable)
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
