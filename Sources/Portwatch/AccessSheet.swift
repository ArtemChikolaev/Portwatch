import CoreImage.CIFilterBuiltins
import PortwatchCore
import SwiftUI

@MainActor enum ClipboardService {
  static func copy(
    _ text: String, on board: NSPasteboard = .general, lifetime: Duration = .seconds(60)
  ) {
    board.prepareForNewContents(with: .currentHostOnly)
    let item = NSPasteboardItem()
    item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
    item.setString(text, forType: .string)
    guard board.writeObjects([item]) else { return }
    let change = board.changeCount
    Task {
      try? await Task.sleep(for: lifetime)
      if board.changeCount == change { board.clearContents() }
    }
  }
}

@MainActor enum QRCache {
  static let context = CIContext()
  static let cache = NSCache<NSString, CGImage>()
  static func image(_ text: String) -> CGImage? {
    if let cached = cache.object(forKey: text as NSString) { return cached }
    let generator = CIFilter.qrCodeGenerator()
    generator.message = Data(text.utf8)
    generator.correctionLevel = "M"
    guard let output = generator.outputImage else { return nil }
    let pixels = output.transformed(by: .init(scaleX: 8, y: 8))
    guard let image = context.createCGImage(pixels, from: pixels.extent) else { return nil }
    cache.countLimit = 12
    cache.setObject(image, forKey: text as NSString)
    return image
  }
}

extension Profile {
  var transports: String {
    [
      variants.contains(where: { $0 != "udp" }) ? "VLESS" : nil,
      variants.contains("udp") ? "HY2" : nil,
    ].compactMap { $0 }.joined(separator: " · ")
  }
  var shared: Bool { variants.filter { $0 != "udp" }.count > 1 }
}

struct AccessSheet: View {
  let profile: Profile
  let library: Library
  let reading: Reading
  @Binding var period: Period
  @State private var choice: String?
  @State private var reveal = false
  @State private var copied = false
  @Environment(\.dismiss) private var dismiss
  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      HStack {
        Text(profile.name).font(.title2.bold())
        Spacer()
        Button(localized("Done")) { dismiss() }.keyboardShortcut(.cancelAction)
      }
      PeriodPicker(period: $period)
      ForEach(profile.credentials, id: \.transport) { credential in
        HStack {
          Text(credential.transport == .vless ? "VLESS · XHTTP" : "Hysteria 2")
          Spacer()
          Text(
            reading.usage(profile, period, kind: credential.transport).map(pair)
              ?? localized("No data"))
        }.monospacedDigit()
      }
      if profile.shared {
        Text(localized("Shared counter for all XHTTP modes")).font(.caption).foregroundStyle(
          .secondary)
      }
      Divider()
      let primary =
        profile.variants.filter { $0 != "udp" }.prefix(1) + profile.variants.filter { $0 == "udp" }
      HStack {
        ForEach(Array(primary), id: \.self) { variant in
          Button(variant == "udp" ? "Hysteria 2" : "VLESS · " + variant) { choice = variant }
        }
        if profile.shared {
          Menu(localized("More")) {
            ForEach(profile.variants.filter { $0 != "udp" }.dropFirst(), id: \.self) { variant in
              Button(variant) { choice = variant }
            }
          }
        }
      }.onChange(of: choice) {
        reveal = false
        copied = false
      }
      if let variant = choice ?? profile.variants.first, let link = library.link(profile, variant) {
        VStack(spacing: 12) {
          Text(variant == "udp" ? "Hysteria 2 · UDP" : "VLESS · " + variant).font(.headline)
          if reveal, let image = QRCache.image(link) {
            Image(decorative: image, scale: 1).interpolation(.none).resizable().scaledToFit().frame(
              width: 220, height: 220
            ).padding().background(.white, in: RoundedRectangle(cornerRadius: 12))
          } else {
            Button(localized("Show QR code")) { reveal = true }.controlSize(.large)
          }
          Button(copied ? localized("Copied") : localized("Copy link")) {
            ClipboardService.copy(link)
            copied = true
          }.buttonStyle(.borderedProminent)
          Text(localized("Anyone with the code can connect. Clipboard clears after one minute."))
            .font(
              .caption
            ).foregroundStyle(.secondary)
        }.frame(maxWidth: .infinity)
      }
    }.padding(22).frame(width: 490)
      .onReceive(
        NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)
      ) { _ in reveal = false }
  }
}

struct PeriodPicker: View {
  @Binding var period: Period
  var body: some View {
    Picker(localized("Traffic period"), selection: $period) {
      ForEach(Period.allCases, id: \.self) { Text(localized($0.rawValue)).tag($0) }
    }
    .labelsHidden().pickerStyle(.segmented).fixedSize()
  }
}
