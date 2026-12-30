import AppKit
import CoreImage
import PortwatchCore
import Testing

@testable import Portwatch

@MainActor @Test func clipboardOnlyClearsItsOwnEntry() async throws {
  let board = NSPasteboard.withUniqueName()
  defer { board.releaseGlobally() }
  let first = try #require(
    ClipboardService.copyAndScheduleCleanup("fixture", on: board, lifetime: .milliseconds(50)))
  #expect(board.string(forType: .string) == "fixture")
  #expect(board.types?.contains(.init("org.nspasteboard.ConcealedType")) == true)
  board.clearContents()
  board.setString("replacement", forType: .string)
  await first.value
  #expect(board.string(forType: .string) == "replacement")
  let second = try #require(
    ClipboardService.copyAndScheduleCleanup("fixture", on: board, lifetime: .milliseconds(50)))
  #expect(board.string(forType: .string) == "fixture")
  await second.value
  #expect(board.string(forType: .string) == nil)
}

@MainActor @Test func cachedCodeDecodes() throws {
  let text = "hysteria2://fixture-only@example.org:443/#Test"
  let image = try #require(QRCache.image(text))
  #expect(QRCache.image(text) === image)
  let code = CIImage(cgImage: image)
  let background = CIImage(color: .white).cropped(to: code.extent.insetBy(dx: -48, dy: -48))
  let detector = try #require(
    CIDetector(
      ofType: CIDetectorTypeQRCode, context: QRCache.context,
      options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
  let feature = try #require(
    detector.features(in: code.composited(over: background)).first as? CIQRCodeFeature)
  #expect(feature.messageString == text)
}

@MainActor @Test func distinctCodesAndClipboardForEachTransport() throws {
  let inputs = [
    "hysteria2://phone:test@example.org:443/?obfs=salamander&obfs-password=fixture#Phone",
    "vless://00000000-0000-4000-8000-000000000001@example.org:443?security=tls&type=xhttp&mode=packet-up&path=%2Fa#Phone",
    "vless://00000000-0000-4000-8000-000000000001@example.org:443?security=tls&type=xhttp&mode=stream-up&path=%2Fa#Phone",
  ]
  var library = ImportPreview(inputs.joined(separator: "\n"), into: Library()).library
  library.servers[0].name = "Амстердам · Test"
  library.profiles[0].alias = "iphone test"
  let profile = try #require(library.profiles.first)
  #expect(profile.primaryVariants == ["packet-up", "udp"])
  #expect(profile.selectedVariant("missing") == nil)
  let detector = try #require(
    CIDetector(
      ofType: CIDetectorTypeQRCode, context: QRCache.context,
      options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
  let board = NSPasteboard.withUniqueName()
  defer { board.releaseGlobally() }
  var decoded = Set<String>()
  for variant in ["udp", "packet-up", "stream-up"] {
    let choice = try #require(profile.selectedVariant(variant))
    let url = try #require(library.link(profile, choice))
    #expect(url.hasPrefix(variant == "udp" ? "hysteria2://" : "vless://"))
    #expect(try Access(url).credential.variants.first == variant)
    let suffix = ["udp": "UDP", "packet-up": "TCP", "stream-up": "stream-up"][variant]!
    #expect(URLComponents(string: url)?.fragment == "NL-iphone test-" + suffix)
    #expect(ClipboardService.copy(url, on: board))
    let image = try #require(QRCache.image(url))
    let code = CIImage(cgImage: image)
    let background = CIImage(color: .white).cropped(to: code.extent.insetBy(dx: -48, dy: -48))
    let feature = try #require(
      detector.features(in: code.composited(over: background)).first as? CIQRCodeFeature)
    let actual = try #require(feature.messageString)
    #expect(actual == board.string(forType: .string))
    #expect(actual == url)
    decoded.insert(actual)
  }
  #expect(decoded.count == 3)
  let hyOnly = try #require(ImportPreview(inputs[0], into: Library()).library.profiles.first)
  #expect(hyOnly.selectedVariant(nil) == "udp")
  #expect(hyOnly.selectedVariant("packet-up") == nil)
}

@MainActor @Test func universalClipboardIsAllowedUnlessRestricted() throws {
  let suite = UUID().uuidString
  let defaults = try #require(UserDefaults(suiteName: suite))
  defer { defaults.removePersistentDomain(forName: suite) }
  #expect(!ClipboardService.options(defaults).contains(.currentHostOnly))
  defaults.set(true, forKey: "localClipboardOnly")
  #expect(ClipboardService.options(defaults).contains(.currentHostOnly))
}

@MainActor @Test func longEmojiAndCyrillicNamesProduceDecodableQRCodes() throws {
  let inputs = [
    "hysteria2://phone:test@example.org:443/?obfs=salamander&obfs-password=fixture#Phone",
    "vless://00000000-0000-4000-8000-000000000001@example.org:443?security=tls&type=xhttp&mode=packet-up&path=%2Fa#Phone",
  ]
  var library = ImportPreview(inputs.joined(separator: "\n"), into: Library()).library
  library.servers[0].name = "Амстердам"
  library.profiles[0].alias = "Телефон 🚀 " + String(repeating: "👨‍👩‍👧‍👦", count: 80)
  let detector = try #require(
    CIDetector(
      ofType: CIDetectorTypeQRCode, context: QRCache.context,
      options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
  let board = NSPasteboard.withUniqueName()
  defer { board.releaseGlobally() }
  for variant in ["packet-up", "udp"] {
    let url = try #require(library.link(library.profiles[0], variant))
    #expect(url.utf8.count <= 2048)
    #expect(ClipboardService.copy(url, on: board))
    let image = try #require(QRCache.image(url))
    let code = CIImage(cgImage: image)
    let background = CIImage(color: .white).cropped(to: code.extent.insetBy(dx: -48, dy: -48))
    let feature = try #require(
      detector.features(in: code.composited(over: background)).first as? CIQRCodeFeature)
    #expect(feature.messageString == url)
    #expect(feature.messageString == board.string(forType: .string))
  }
}
