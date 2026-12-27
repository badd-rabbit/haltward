import WebKit
let a = NSApplication.shared; a.setActivationPolicy(.prohibited)
final class D: NSObject, WKNavigationDelegate {
  func webView(_ w: WKWebView, didFinish n: WKNavigation!) {
    DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
      w.evaluateJavaScript("document.getElementById('s').textContent") { r, _ in print(r ?? "nil") }
      w.takeSnapshot(with: nil) { i, e in
        if let t = i?.tiffRepresentation, let b = NSBitmapImageRep(data: t)?.representation(using: .png, properties: [:]) { try! b.write(to: URL(fileURLWithPath: CommandLine.arguments[2])) } else { print("snapshot failed", e as Any) }
        exit(0) } } } }
let d = D(); let w = WKWebView(frame: NSRect(x: 0, y: 0, width: 720, height: 240)); w.navigationDelegate = d
let u = URL(fileURLWithPath: CommandLine.arguments[1]); w.loadFileURL(u, allowingReadAccessTo: u.deletingLastPathComponent()); a.run()
