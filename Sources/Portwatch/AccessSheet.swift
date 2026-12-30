import CoreImage.CIFilterBuiltins
import PortwatchCore
import SwiftUI

@MainActor enum ClipboardService {
  static func options(_ defaults: UserDefaults = .standard) -> NSPasteboard.ContentsOptions {
    defaults.bool(forKey: "localClipboardOnly") ? .currentHostOnly : []
  }

  @discardableResult static func copy(_ text: String, on board: NSPasteboard = .general) -> Bool {
    copyAndScheduleCleanup(text, on: board, lifetime: .seconds(60)) != nil
  }

  static func copyAndScheduleCleanup(
    _ text: String, on board: NSPasteboard, lifetime: Duration
  ) -> Task<Void, Never>? {
    board.prepareForNewContents(with: options())
    let item = NSPasteboardItem()
    item.setString(text, forType: .string)
    item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
    guard board.writeObjects([item]) else { return nil }
    let change = board.changeCount
    return Task {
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
  var mainXHTTP: String? { variants.first { $0 != "udp" } }
  var primaryVariants: [String] {
    [mainXHTTP, variants.contains("udp") ? "udp" : nil].compactMap { $0 }
  }
  func selectedVariant(_ requested: String?) -> String? {
    guard let requested else { return primaryVariants.first }
    return variants.contains(requested) ? requested : nil
  }
  var shared: Bool { variants.filter { $0 != "udp" }.count > 1 }
}

func variantTitle(_ variant: String) -> String {
  variant == "udp" ? "HY2 · Hysteria 2" : "XHTTP · VLESS · " + variant
}

struct VariantActions: View {
  let profile: Profile
  let action: (String) -> Void
  var body: some View {
    ForEach(profile.primaryVariants, id: \.self) { variant in
      Button(variantTitle(variant)) { action(variant) }
    }
    if profile.shared {
      Menu(localized("More") + " · XHTTP") {
        ForEach(profile.variants.filter { $0 != "udp" }.dropFirst(), id: \.self) { variant in
          Button(variantTitle(variant)) { action(variant) }
        }
      }
    }
  }
}

struct AccessSheet: View {
  let profile: Profile
  let library: Library
  let reading: Reading
  @Binding var period: Period
  @State private var choice: String?
  private var hy2Title: String {
    let salamander =
      library.templates[profile.serverID]?["udp"]?.options.contains {
        $0.name == "obfs" && $0.value == "salamander"
      } == true
    return salamander ? "Hysteria 2 · UDP · Salamander" : "Hysteria 2 · UDP"
  }
  @State private var showText = false
  init(
    profile: Profile, library: Library, reading: Reading, period: Binding<Period>,
    initial: String? = nil
  ) {
    self.profile = profile
    self.library = library
    self.reading = reading
    _period = period
    _choice = State(initialValue: profile.selectedVariant(initial))
    _reveal = State(initialValue: initial != nil)
  }
  @State private var reveal = false
  @State private var copied = false
  @Environment(\.dismiss) private var dismiss
  var body: some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack {
        Text(profile.displayName).font(.title2.bold()).lineLimit(1).help(profile.displayName)
        Spacer()
        Button(localized("Done")) { dismiss() }.keyboardShortcut(.cancelAction).fixedSize()
      }
      if !profile.technicalSummary.isEmpty {
        Text(profile.technicalSummary).font(.caption.monospaced()).foregroundStyle(.secondary)
          .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
      }
      PeriodPicker(period: $period)
        .frame(maxWidth: .infinity, alignment: .leading)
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
      if let variant = choice, let link = library.link(profile, variant) {
        HStack {
          Picker(
            localized("Connections"),
            selection: Binding(
              get: { variant == "udp" ? "udp" : "tcp" },
              set: { choice = $0 == "udp" ? "udp" : profile.mainXHTTP }
            )
          ) {
            if profile.mainXHTTP != nil { Text("VLESS · XHTTP").tag("tcp") }
            if profile.variants.contains("udp") { Text("Hysteria 2 · HY2").tag("udp") }
          }.labelsHidden().pickerStyle(.segmented)
          if profile.shared && variant != "udp" {
            Picker("XHTTP", selection: Binding(get: { variant }, set: { choice = $0 })) {
              ForEach(profile.variants.filter { $0 != "udp" }, id: \.self) { Text($0).tag($0) }
            }.labelsHidden().frame(width: 125)
          }
        }
        VStack(spacing: 10) {
          Text(variant == "udp" ? hy2Title : "VLESS · XHTTP · TLS · " + variant).font(.headline)
          if let caption = URLComponents(string: link)?.fragment {
            Text(verbatim: caption).font(.callout).foregroundStyle(.secondary)
              .lineLimit(1).truncationMode(.middle).help(caption)
          }
          if reveal {
            if let image = QRCache.image(link) {
              Image(image, scale: 1, label: Text(localized("QR code")))
                .interpolation(.none).resizable().scaledToFit().frame(width: 198, height: 198)
                .padding(14).background(.white, in: RoundedRectangle(cornerRadius: 12))
            } else {
              Text(localized("Could not generate QR code")).font(.callout).foregroundStyle(.red)
            }
          }
          HStack {
            Button(localized(reveal ? "Hide QR code" : "Show QR code")) { reveal.toggle() }
            Button {
              showText.toggle()
            } label: {
              Image(systemName: showText ? "eye.slash" : "eye")
            }
            .help(localized("Show or hide link"))
            .accessibilityLabel(localized("Show or hide link"))
            Button(
              copied
                ? localized("Copied")
                : localized("Copy link") + (variant == "udp" ? " · HY2" : " · VLESS")
            ) {
              copied = ClipboardService.copy(link)
            }.buttonStyle(.borderedProminent)
          }
          if showText {
            ScrollView {
              Text(verbatim: link).font(.caption.monospaced()).textSelection(.enabled).fixedSize(
                horizontal: false, vertical: true)
            }
            .frame(height: 62).padding(6).background(
              .quaternary, in: RoundedRectangle(cornerRadius: 7))
          }
          Text(localized("Anyone with the code can connect. Clipboard clears after one minute."))
            .font(.caption).foregroundStyle(.secondary)
            .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
        }.frame(maxWidth: .infinity)
      }
    }.onChange(of: choice) {
      copied = false
      showText = false
    }
    .task(id: copied) {
      guard copied else { return }
      do {
        try await Task.sleep(for: .seconds(2))
        copied = false
      } catch {}
    }.padding(22).frame(width: 490)
    .onReceive(
      NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)
    ) { _ in
      reveal = false
      showText = false
    }
  }
}

struct PeriodPicker: View {
  @Binding var period: Period
  var body: some View {
    Picker(localized("Traffic period"), selection: $period) {
      ForEach(Period.allCases, id: \.self) { value in
        Text(localized(value == .all ? "All time" : value.rawValue)).tag(value)
      }
    }
    .labelsHidden().pickerStyle(.segmented).fixedSize()
    .help(localized(period.rawValue))
  }
}
