// Draws the demo frames (JSON on stdin) as an animated terminal GIF. macOS only, no dependencies.
import AppKit
import ImageIO

struct Line: Decodable { let style: String; let text: String; let hold: Double }
let lines = try! JSONDecoder().decode([Line].self, from: FileHandle.standardInput.readDataToEndOfFile())
let width = 760, height = 300, rowHeight = 22.0
let colors: [String: NSColor] = [
  "": .white, "dim": NSColor(white: 0.55, alpha: 1), "cmd": NSColor(white: 0.95, alpha: 1),
  "user": NSColor(red: 0.55, green: 0.75, blue: 1, alpha: 1), "agent": NSColor(white: 0.82, alpha: 1),
  "flag": NSColor(red: 1, green: 0.78, blue: 0.3, alpha: 1),
]

func frame(_ count: Int) -> CGImage {
  let ctx = CGContext(data: nil, width: width, height: height, bitsPerComponent: 8, bytesPerRow: 0,
                      space: CGColorSpaceCreateDeviceRGB(), bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
  NSGraphicsContext.current = NSGraphicsContext(cgContext: ctx, flipped: false)
  NSColor(red: 0.07, green: 0.09, blue: 0.13, alpha: 1).setFill()
  NSRect(x: 0, y: 0, width: width, height: height).fill()
  for (i, line) in lines.prefix(count).enumerated() {
    let font = NSFont.monospacedSystemFont(ofSize: 13.5, weight: line.style == "flag" ? .bold : .regular)
    (line.text as NSString).draw(at: NSPoint(x: 20, y: Double(height) - 36 - Double(i) * rowHeight),
                                 withAttributes: [.font: font, .foregroundColor: colors[line.style] ?? .white])
  }
  return ctx.makeImage()!
}

let url = URL(fileURLWithPath: CommandLine.arguments[1])
let gif = CGImageDestinationCreateWithURL(url as CFURL, "com.compuserve.gif" as CFString, lines.count, nil)!
CGImageDestinationSetProperties(gif, [kCGImagePropertyGIFDictionary: [kCGImagePropertyGIFLoopCount: 0]] as CFDictionary)
for (i, line) in lines.enumerated() {
  CGImageDestinationAddImage(gif, frame(i + 1), [kCGImagePropertyGIFDictionary: [kCGImagePropertyGIFDelayTime: line.hold]] as CFDictionary)
}
exit(CGImageDestinationFinalize(gif) ? 0 : 1)
