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
  var syncing = false
  var missing = false
  var totals: [Period: [String: Traffic]] = [:]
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

@Observable @MainActor final class HealthMonitor {
  var readings: [UUID: Reading] = [:]
  var now = Date()
  var foreground = true { didSet { if foreground && !oldValue { refreshAll() } } }
  var aggregate: Health {
    let values = servers.map { health($0.id) }
    if values.contains(.down) { return .down }
    if values.contains(.partial) { return .partial }
    return values.isEmpty || values.contains(.unknown) ? .unknown : .healthy
  }
  private var servers: [Server] = []
  private var names: [UUID: String] = [:]
  private var scheduled: [UUID: Date] = [:]
  private var errors: [UUID: Int] = [:]
  private var outages = Set<UUID>()
  private var notified: [UUID: Int64] = [:]
  private let directory = ServerStore.directory
  private var running = false
  private let path = NWPathMonitor()
  private var wake: NSObjectProtocol?
  private var histories: [UUID: History] = [:]

  func health(_ id: UUID) -> Health { readings[id]?.state.value(at: now) ?? .unknown }

  func configure(_ library: Library) {
    for server in servers where !library.servers.contains(server) {
      readings[server.id] = nil
      scheduled[server.id] = nil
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
      refreshAll()
      return
    }
    running = true
    path.pathUpdateHandler = { [weak self] _ in Task { @MainActor in self?.refreshAll() } }
    path.start(queue: .global(qos: .utility))
    wake = NSWorkspace.shared.notificationCenter.addObserver(
      forName: NSWorkspace.didWakeNotification, object: nil, queue: .main
    ) { [weak self] _ in Task { @MainActor in self?.refreshAll() } }
    Task { [weak self] in
      while let self {
        self.now = Date()
        for server in self.servers where (self.scheduled[server.id] ?? .distantPast) <= self.now {
          self.refresh(server)
        }
        try? await Task.sleep(for: .seconds(2))
      }
    }
  }
  func refreshAll() { for server in servers { refresh(server) } }
  func refresh(_ server: Server) {
    let id = server.id
    guard server.ssh.hostKey != nil, readings[id]?.syncing != true else { return }
    readings[id, default: Reading()].syncing = true
    let start = Date()
    let client = ServerClient(server, directory: directory)
    Task {
      var reading = readings[id] ?? Reading()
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
        errors[id] = 0
      } catch {
        reading.state.record(nil, external: await tls.verified, at: Date())
        reading.warning =
          (error as? SSHFailure) == .changed
          ? localized("Host key changed. SSH blocked.") : localized("SSH or agent unavailable")
        errors[id, default: 0] += 1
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
      reading.syncing = false
      readings[id] = reading
      let delay = min(600, Double(foreground ? 15 : 60) * pow(2, Double(min(errors[id] ?? 0, 5))))
      scheduled[id] = start.addingTimeInterval(delay)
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
