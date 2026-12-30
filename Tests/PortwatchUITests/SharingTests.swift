import AppKit
import CoreImage
import Testing

@testable import Portwatch

@MainActor @Test func clipboardOnlyClearsItsOwnEntry() async throws {
  let board = NSPasteboard.withUniqueName()
  defer { board.releaseGlobally() }
  ClipboardService.copy("fixture", on: board, lifetime: .milliseconds(50))
  #expect(board.string(forType: .string) == "fixture")
  #expect(board.types?.contains(.init("org.nspasteboard.ConcealedType")) == true)
  board.clearContents()
  board.setString("replacement", forType: .string)
  try await Task.sleep(for: .milliseconds(150))
  #expect(board.string(forType: .string) == "replacement")
  ClipboardService.copy("fixture", on: board, lifetime: .milliseconds(50))
  try await Task.sleep(for: .milliseconds(150))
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
