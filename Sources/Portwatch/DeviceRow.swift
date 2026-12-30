import PortwatchCore
import SwiftUI

struct DeviceRow: View {
  let profile: Profile
  let reading: Reading
  let period: Period
  let traffic: Traffic?
  let peak: Int64
  let activity: LiveActivity?
  let revoke: (() -> Void)?
  let editAlias: () -> Void
  let open: (String?) -> Void
  let copy: (String) -> Bool
  @State private var copied: String?
  let rowHeight: CGFloat

  var body: some View {
    HStack(spacing: 8) {
      HStack(spacing: 11) {
        Image(systemName: icon(profile.deviceKind)).font(.system(size: 19, weight: .medium))
          .foregroundStyle(.blue).frame(width: 34, height: 34)
          .background(.blue.opacity(0.09), in: RoundedRectangle(cornerRadius: 10))
        VStack(alignment: .leading, spacing: 3) {
          HStack(spacing: 7) {
            Text(profile.displayName).font(.body.weight(.medium)).lineLimit(1).truncationMode(
              .middle)
            Button(action: editAlias) { Image(systemName: "pencil").font(.callout) }
              .buttonStyle(.plain).foregroundStyle(.secondary)
              .help(localized("Edit local name")).accessibilityLabel(localized("Edit local name"))
          }
          Text(
            profile.technicalSummary.isEmpty
              ? localized("Links") + " · " + String(profile.variants.count)
              : profile.technicalSummary
          )
          .lineLimit(1).truncationMode(.tail).font(.caption).foregroundStyle(.secondary)
        }
      }.frame(maxWidth: .infinity, alignment: .leading).help(
        profile.technicalSummary.isEmpty ? profile.displayName : profile.technicalSummary)
      HStack(spacing: 5) {
        if let primary = profile.mainXHTTP { badge("XHTTP", primary) }
        if profile.variants.contains("udp") { badge("HY2", "udp") }
      }.frame(width: 125, alignment: .leading)
      VStack(alignment: .trailing, spacing: 6) {
        if let traffic {
          Text(bytes(traffic.volume) + (traffic.gap ? " ⚠" : "")).monospacedDigit()
            .accessibilityLabel(
              bytes(traffic.volume)
                + (traffic.gap ? ", " + localized("History incomplete") : ""))
          ZStack(alignment: .leading) {
            Capsule().fill(.quaternary)
            Capsule().fill(.blue).frame(width: barWidth(traffic.volume))
          }.frame(width: 100, height: 4).accessibilityHidden(true)
        } else {
          Text(localized(profile.bindings.isEmpty ? "Not linked" : "No data")).foregroundStyle(
            .secondary)
        }
      }.frame(width: 123, alignment: .trailing).help(tooltip)
      HStack(spacing: 6) {
        Menu {
          VariantActions(profile: profile) { open($0) }
        } label: {
          Image(systemName: "qrcode").frame(width: 26, height: 28)
        }.help(localized("Show QR code")).accessibilityLabel(localized("Show QR code"))
        Menu {
          VariantActions(profile: profile) { variant in
            if copy(variant) { copied = variant }
          }
        } label: {
          Image(systemName: copied == nil ? "doc.on.doc" : "checkmark").frame(width: 26, height: 28)
        }.help(localized("Copy link")).accessibilityLabel(localized("Copy link"))
          .task(id: copied) {
            guard copied != nil else { return }
            do {
              try await Task.sleep(for: .seconds(2))
              copied = nil
            } catch {}
          }
        Menu {
          ProfileActions(editAlias: editAlias, revoke: revoke)
        } label: {
          Image(systemName: "ellipsis.circle").frame(width: 26, height: 28)
        }.help(localized("Profile actions")).accessibilityLabel(localized("Profile actions"))
      }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
        .foregroundStyle(.blue).font(.title3).frame(width: 96, alignment: .trailing)
    }.padding(.horizontal, 17).frame(height: rowHeight)
      .contentShape(Rectangle())
      .onTapGesture(count: 2) { open(nil) }
      .accessibilityAction(named: Text(localized("Show QR code"))) { open(nil) }
  }
  private func barWidth(_ value: Int64) -> CGFloat {
    guard peak > 0, value > 0 else { return 0 }
    return max(2, 100 * CGFloat(value) / CGFloat(peak))
  }
  private var tooltip: String {
    var lines = profile.credentials.map { credential in
      let name = credential.transport == .vless ? "VLESS" : "Hysteria 2"
      return name + " · "
        + (reading.usage(profile, period, kind: credential.transport).map(pair)
          ?? localized("No data"))
    }
    lines.append(
      localized("Last activity") + " · " + timestamp(reading.usage(profile, .all)?.active))
    return lines.joined(separator: "\n")
  }
  private func badge(_ title: String, _ variant: String) -> some View {
    let kind: Transport = variant == "udp" ? .hysteria2 : .vless
    let traffic = reading.usage(profile, period, kind: kind)
    let last = reading.usage(profile, .all, kind: kind)?.active
    let measured = activity?.hasTraffic(profile, kind)
    let active = measured == true
    let action = localized("Show QR code") + " · " + variantTitle(variant)
    let status =
      active
      ? localized("Traffic in the latest LIVE interval")
      : (measured == nil
        ? localized("No live data") : localized("No traffic in the latest LIVE interval"))
    return Button {
      open(variant)
    } label: {
      HStack(spacing: 4) {
        if active { Circle().frame(width: 5, height: 5) }
        Text(title).font(.system(size: 11, weight: .semibold))
      }
      .foregroundStyle(active ? Color.white : Color.secondary)
      .padding(.horizontal, 7).padding(.vertical, 4)
      .background(
        active
          ? (kind == .vless
            ? Color(red: 0.02, green: 0.38, blue: 0.85) : Color(red: 0, green: 0.46, blue: 0.4))
          : Color.secondary.opacity(0.09),
        in: RoundedRectangle(cornerRadius: 6))
    }.buttonStyle(.plain)
      .help(
        [
          action, status, traffic.map(pair) ?? localized("No data"),
          localized("Last activity") + " · " + timestamp(last),
        ].joined(
          separator: "\n")
      )
      .accessibilityLabel(action).accessibilityValue(status)
  }
  private func icon(_ kind: DeviceKind) -> String {
    switch kind {
    case .phone: "iphone"
    case .desktop: "laptopcomputer"
    case .tv: "appletv"
    case .tablet: "ipad"
    case .other: "person.crop.circle"
    }
  }
}

struct ProfileActions: View {
  let editAlias: () -> Void
  let revoke: (() -> Void)?

  var body: some View {
    Button(localized("Edit local name"), action: editAlias)
    if let revoke {
      Divider()
      Button(localized("Delete profile"), role: .destructive, action: revoke)
    }
  }
}
