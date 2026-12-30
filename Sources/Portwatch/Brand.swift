import PortwatchCore
import SwiftUI

@MainActor enum Brand {
  // A cutout stays legible when macOS tints the menu bar template.
  static let mark = makeMark()
  static let attention = makeMark(warning: true)

  private static func makeMark(warning: Bool = false) -> NSImage {
    let image = NSImage(size: NSSize(width: warning ? 25 : 20, height: 18), flipped: false) { _ in
      guard let context = NSGraphicsContext.current?.cgContext else { return false }
      context.saveGState()
      defer { context.restoreGState() }
      context.setFillColor(NSColor.black.cgColor)
      context.addPath(
        CGPath(
          roundedRect: CGRect(x: 0, y: 1, width: 20, height: 16),
          cornerWidth: 3.8, cornerHeight: 3.8, transform: nil))
      context.fillPath()
      if warning {
        context.fill(CGRect(x: 22, y: 7, width: 2, height: 9))
        context.fillEllipse(in: CGRect(x: 21.75, y: 2, width: 2.5, height: 2.5))
      }
      context.setBlendMode(.clear)
      context.setLineCap(.round)
      context.setLineJoin(.round)
      context.setLineWidth(1.65)
      context.move(to: CGPoint(x: 0, y: 8.5))
      for (x, y) in [(4.5, 8.5), (7, 13.4), (10.2, 4.6), (13.3, 11.4), (15, 8.5), (20, 8.5)] {
        context.addLine(to: CGPoint(x: x, y: y))
      }
      context.strokePath()
      return true
    }
    image.isTemplate = true
    return image
  }
}

extension View {
  func captionStyle() -> some View {
    font(.system(size: 10, weight: .semibold)).tracking(0.65).foregroundStyle(.secondary)
  }
  func panel() -> some View {
    background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14))
      .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(.primary.opacity(0.10)))
  }
}

extension Traffic {
  var volume: Int64 { up > Int64.max - down ? Int64.max : up + down }
}

struct ProfileSummary {
  let records: [UUID: Traffic]
  let traffic: Traffic?
  let peak: Int64
  let active: Int?
  let activity: LiveActivity?

  init(_ profiles: [Profile], reading: Reading, period: Period, now: Date) {
    let interval = reading.liveActivity(at: now)
    activity = interval
    var values: [UUID: Traffic] = [:]
    var total = Traffic()
    var recent = 0
    var measured = false
    for profile in profiles {
      if let value = reading.usage(profile, period) {
        values[profile.id] = value
        total.merge(value)
      }
      if let interval {
        let states = profile.credentials.compactMap { interval.hasTraffic(profile, $0.transport) }
        if !states.isEmpty { measured = true }
        if states.contains(true) { recent += 1 }
      }
    }
    records = values
    if values.count < profiles.count { total.gap = true }
    traffic = values.isEmpty ? nil : total
    peak = values.values.map(\.volume).max() ?? 0
    active = measured ? recent : nil
  }
}
