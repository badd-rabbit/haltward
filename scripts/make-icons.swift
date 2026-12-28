// Draws the app icons and the menu bar icon. Run from the project folder: swift scripts/make-icons.swift
// The mark is an H drawn as a gate: two posts, and a cobalt bar that holds it shut.
import AppKit
import SwiftUI

func color(_ hex: UInt32, _ alpha: CGFloat = 1) -> CGColor {
    CGColor(
        srgbRed: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255,
        blue: CGFloat(hex & 255) / 255, alpha: alpha)
}

/// Draws on Apple's 1024 grid, where the tile is 824 wide.
func draw(_ c: CGContext, open: Bool, tiny: Bool) {
    let tile = CGRect(x: 100, y: 100, width: 824, height: 824)
    let shape = RoundedRectangle(cornerRadius: 185.4, style: .continuous).path(in: tile).cgPath
    c.saveGState()
    c.setShadow(offset: CGSize(width: 0, height: -10), blur: 24, color: color(0x0F1520, 0.3))
    c.addPath(shape)
    c.setFillColor(color(0xEFF3F6))
    c.fillPath()
    c.restoreGState()
    c.saveGState()
    c.addPath(shape)
    c.clip()
    let light = CGGradient(colorsSpace: nil, colors: [color(0xFFFFFF), color(0xDCE4EB)] as CFArray, locations: nil)!
    c.drawLinearGradient(light, start: CGPoint(x: 512, y: 924), end: CGPoint(x: 512, y: 100), options: [])
    c.restoreGState()

    func pill(_ rect: CGRect, _ fill: CGColor) {
        c.addPath(CGPath(roundedRect: rect, cornerWidth: min(rect.width, rect.height) / 2,
            cornerHeight: min(rect.width, rect.height) / 2, transform: nil))
        c.setFillColor(fill)
        c.fillPath()
    }
    let post: CGFloat = tiny ? 132 : 112
    for x in [CGFloat(356), 668] {
        pill(CGRect(x: x - post / 2, y: 282, width: post, height: 460), color(0x1B2A41))
    }
    // The bar passes in front of both posts. A mist outline keeps it separate from them.
    let bar: CGFloat = tiny ? 132 : 112
    c.saveGState()
    if open {
        c.translateBy(x: 356, y: 512)
        c.rotate(by: .pi / 5)
        c.translateBy(x: -356, y: -512)
    }
    let rect = CGRect(x: 356 - 100, y: 512 - bar / 2, width: 512, height: bar)
    pill(rect.insetBy(dx: -24, dy: -24), color(0xEDF2F6))
    pill(rect, color(0x2F5BEA))
    c.restoreGState()
}

func png(_ pixels: Int, open: Bool) -> Data {
    let c = CGContext(
        data: nil, width: pixels, height: pixels, bitsPerComponent: 8, bytesPerRow: 0,
        space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    c.scaleBy(x: CGFloat(pixels) / 1024, y: CGFloat(pixels) / 1024)
    draw(c, open: open, tiny: pixels <= 32)
    return NSBitmapImageRep(cgImage: c.makeImage()!).representation(using: .png, properties: [:])!
}

let assets = URL(fileURLWithPath: "crates/haltward-cli/assets")
let files = FileManager.default
try files.createDirectory(at: assets, withIntermediateDirectories: true)
for (name, open) in [("haltward", false), ("uninstall", true)] {
    let set = files.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).iconset")
    try files.createDirectory(at: set, withIntermediateDirectories: true)
    for size in [16, 32, 128, 256, 512] {
        try png(size, open: open).write(to: set.appendingPathComponent("icon_\(size)x\(size).png"))
        try png(size * 2, open: open).write(to: set.appendingPathComponent("icon_\(size)x\(size)@2x.png"))
    }
    let tool = Process()
    tool.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
    tool.arguments = ["-c", "icns", set.path, "-o", assets.appendingPathComponent("\(name).icns").path]
    try tool.run()
    tool.waitUntilExit()
    try files.removeItem(at: set)
    guard tool.terminationStatus == 0 else { fatalError("iconutil failed") }
}

/// The menu bar icon: black on nothing, so macOS can colour it. The gap around the bar is see-through.
func gate(open: Bool) -> Data {
    let c = CGContext(
        data: nil, width: 44, height: 44, bitsPerComponent: 8, bytesPerRow: 0,
        space: CGColorSpace(name: CGColorSpace.sRGB)!, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    func pill(_ rect: CGRect) {
        let half = min(rect.width, rect.height) / 2
        c.addPath(CGPath(roundedRect: rect, cornerWidth: half, cornerHeight: half, transform: nil))
        c.fillPath()
    }
    c.setFillColor(color(0))
    for x in [CGFloat(10), 27] { pill(CGRect(x: x, y: 5, width: 7, height: 34)) }
    if open {
        c.translateBy(x: 13, y: 20)
        c.rotate(by: .pi / 5)
        c.translateBy(x: -13, y: -20)
    }
    let bar = CGRect(x: 3, y: 18.5, width: 38, height: 7)
    c.setBlendMode(.clear)
    pill(bar.insetBy(dx: -3, dy: -3))
    c.setBlendMode(.normal)
    pill(bar)
    return NSBitmapImageRep(cgImage: c.makeImage()!).representation(using: .png, properties: [:])!
}

let window = URL(fileURLWithPath: "app/src-tauri/icons")
try files.createDirectory(at: window, withIntermediateDirectories: true)
try png(512, open: false).write(to: window.appendingPathComponent("icon.png"))
try gate(open: false).write(to: window.appendingPathComponent("tray-shut.png"))
try gate(open: true).write(to: window.appendingPathComponent("tray-open.png"))
