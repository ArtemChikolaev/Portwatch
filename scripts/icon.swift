import AppKit

let out = URL(fileURLWithPath: CommandLine.arguments[1])
try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
for base in [16, 32, 128, 256, 512] {
  for scale in [1, 2] {
    let n = base * scale
    let image = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: n, pixelsHigh: n, bitsPerSample: 8,
      samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
      bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    let ctx = NSGraphicsContext(bitmapImageRep: image)!
    NSGraphicsContext.current = ctx
    ctx.cgContext.scaleBy(x: CGFloat(n) / 1024, y: CGFloat(n) / 1024)
    let bg = NSBezierPath(
      roundedRect: NSRect(x: 82, y: 82, width: 860, height: 860), xRadius: 192, yRadius: 192)
    NSGradient(
      starting: NSColor(srgbRed: 0.14, green: 0.60, blue: 1, alpha: 1),
      ending: NSColor(srgbRed: 0.02, green: 0.11, blue: 0.38, alpha: 1))!.draw(in: bg, angle: -75)
    NSColor.white.setStroke()
    let line = NSBezierPath()
    line.lineWidth = 60
    line.lineCapStyle = .round
    line.lineJoinStyle = .round
    line.move(to: .init(x: 211, y: 505))
    for (x, y) in [(336, 505), (420, 708), (545, 306), (644, 571), (703, 505), (812, 505)] {
      line.line(to: .init(x: x, y: y))
    }
    line.stroke()
    NSColor(srgbRed: 0.22, green: 1, blue: 0.78, alpha: 1).setFill()
    NSBezierPath(ovalIn: NSRect(x: 706, y: 698, width: 105, height: 105)).fill()
    NSGraphicsContext.restoreGraphicsState()
    let suffix = scale == 2 ? "@2x" : ""
    try image.representation(using: .png, properties: [:])!.write(
      to: out.appendingPathComponent("icon_\(base)x\(base)\(suffix).png"))
  }
}
