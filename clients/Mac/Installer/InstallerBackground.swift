// Окно Finder 596×306 пунктов. На фоне нет ни копии иконки, ни имитации
// папки. Обе пиктограммы и подписи добавляет сама macOS из содержимого диска.
import AppKit

let output = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
for scale in [1, 2] {
    // Две версии одинакового физического размера dmgbuild объединяет в TIFF.
    let size = NSSize(width: 596, height: 306)
    let canvas = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 596 * scale,
        pixelsHigh: 306 * scale, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
        isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    canvas.size = size
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: canvas)!
    let rect = NSRect(origin: .zero, size: size)
    let ink = NSColor(srgbRed: 0.13, green: 0.12, blue: 0.19, alpha: 1)
    let amber = NSColor(srgbRed: 1, green: 0.72, blue: 0.05, alpha: 1)
    NSGradient(starting: NSColor(srgbRed: 1, green: 0.989, blue: 0.961, alpha: 1),
        ending: NSColor(srgbRed: 1, green: 0.928, blue: 0.735, alpha: 1))!.draw(in: rect, angle: -78)

    func center(_ title: String, top: CGFloat, font: NSFont, color: NSColor) {
        let text = NSAttributedString(string: title, attributes: [.font:font, .foregroundColor:color])
        let sz = text.size()
        text.draw(at: NSPoint(x: ((size.width - sz.width) / 2).rounded(),
                              y: size.height - top - sz.height))
    }
    center("Установка ЭЦП Токен", top: 25, font: .systemFont(ofSize: 25, weight: .bold), color: ink)
    center("Перетащите значок приложения в папку «Программы»", top: 60,
           font: .systemFont(ofSize: 15, weight: .medium), color: ink.withAlphaComponent(0.76))

    // Finder хранит координаты иконок от верхнего края. Для AppKit пересчитываем
    // вертикаль от нижнего. Оставляем место для локализованного имени Applications.
    for x in [151, 445] {
        let plate = NSBezierPath(roundedRect: NSRect(x: x-89, y: 42, width: 178, height: 162),
            xRadius: 25, yRadius: 25)
        NSColor.white.withAlphaComponent(0.82).setFill()
        plate.fill()
        NSColor.white.setStroke()
        plate.lineWidth = 1.5
        plate.stroke()
    }
    let arrow = NSBezierPath()
    let cy: CGFloat = 306 - 168
    arrow.move(to: NSPoint(x: 270, y: cy))
    arrow.line(to: NSPoint(x: 326, y: cy))
    arrow.move(to: NSPoint(x: 306, y: cy+20))
    arrow.line(to: NSPoint(x: 326, y: cy))
    arrow.line(to: NSPoint(x: 306, y: cy-20))
    arrow.lineWidth = 8
    arrow.lineCapStyle = .round
    arrow.lineJoinStyle = .round
    amber.setStroke()
    arrow.stroke()
    NSGraphicsContext.restoreGraphicsState()
    let name = scale == 1 ? "background.png" : "background@2x.png"
    try canvas.representation(using: .png, properties: [:])!.write(to: output.appendingPathComponent(name))
}
