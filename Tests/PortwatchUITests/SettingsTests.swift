import AppKit
import PortwatchCore
import SwiftUI
import Testing

@testable import Portwatch

@MainActor @Test func menuSettingsAndBack() async throws {
  _ = NSApplication.shared
  let panel = NSPanel(
    contentRect: NSRect(x: -3000, y: -3000, width: 350, height: 300),
    styleMask: [.borderless], backing: .buffered, defer: false)
  let server = Server(name: "Fixture", host: "example.org")
  let host = NSHostingView(
    rootView: PopoverView(
      servers: [server], monitor: HealthMonitor(),
      selected: .constant(server.id), open: {}))
  panel.contentView = host
  panel.orderFront(nil)
  defer { panel.orderOut(nil) }
  func tap(x: CGFloat, fromTop: CGFloat) throws {
    host.layoutSubtreeIfNeeded()
    let point = NSPoint(x: x, y: host.frame.height - fromTop)
    for kind in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
      let event = try #require(
        NSEvent.mouseEvent(
          with: kind, location: point,
          modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
          windowNumber: panel.windowNumber, context: nil, eventNumber: 1, clickCount: 1, pressure: 1
        ))
      panel.sendEvent(event)
    }
  }
  try await Task.sleep(for: .milliseconds(100))
  let original = host.fittingSize
  try tap(x: original.width - 31, fromTop: 31)
  try await Task.sleep(for: .milliseconds(250))
  #expect(host.fittingSize != original)
  try tap(x: 37, fromTop: 22)
  try await Task.sleep(for: .milliseconds(250))
  #expect(host.fittingSize == original)
}

@MainActor @Test func settingsFitBothContainers() {
  _ = NSApplication.shared
  let view = Preferences(showDock: .constant(true))
  let compact = NSHostingView(rootView: view.frame(width: 350))
  let regular = NSHostingView(rootView: view.frame(width: 440))
  #expect(compact.fittingSize.width == 350)
  #expect(regular.fittingSize.width == 440)
  #expect(compact.fittingSize.height >= regular.fittingSize.height)
  #expect(compact.fittingSize.height < 550)
  #expect(
    Preferences.systemVersion.hasPrefix(
      "\(ProcessInfo.processInfo.operatingSystemVersion.majorVersion)."))
}

@Test func previewFollowsSelectedDeviceAndCustomName() throws {
  let server = Server(name: "Amsterdam", host: "example.org")
  for (kind, example) in [
    (DeviceKind.phone, "iPhone"), (.desktop, "Mac"), (.tablet, "iPad"), (.tv, "Apple TV"),
  ] {
    #expect(kind.preview(" ", server: server, variant: "packet-up") == "NL-\(example)-TCP")
    #expect(kind.preview("", server: server, variant: "udp") == "NL-\(example)-UDP")
    #expect(kind.preview(" Studio ", server: server, variant: "udp") == "NL-Studio-UDP")
  }
  #expect(DeviceKind.other.exampleName != "iPhone")
  let base = try Access(
    "vless://00000000-0000-4000-8000-000000000001@example.org:443?security=tls&type=xhttp&mode=auto&path=%2Fa#Phone"
  ).template
  var library = Library()
  library.servers = [server]
  library.templates[server.id] = ["auto": base]
  #expect(ManageSheet.previewVariants(for: server, in: library) == ["packet-up", "udp"])
  library.templates[server.id] = ["stream-up": base]
  #expect(ManageSheet.previewVariants(for: server, in: library) == ["stream-up", "udp"])
}
