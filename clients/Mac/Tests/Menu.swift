import SwiftUI

// Измеряем видимые линии значка на прозрачном фоне. Проверка только размеров
// frame пропускала бы смещение листа с плюсом и неверную оптическую базу.
// Допуск в один физический пиксель учитывает нечётную толщину линий.
@MainActor
func checkSidebar() {
    // В самом узком варианте все пункты должны поместиться одновременно.
    // NSHostingView позволяет проверить и геометрию, и отсутствие области,
    // которая принимала жест трекпада при полностью видимых строках.
    func hasScrollView(_ view: NSView) -> Bool {
        view is NSScrollView || view.subviews.contains(where: hasScrollView)
    }
    for width: CGFloat in [186, 210, 250] {
        let menu = SidebarMenu(selection: .constant(.device)).frame(width: width)
        let host = NSHostingView(rootView: menu)
        host.layoutSubtreeIfNeeded()
        precondition(host.fittingSize.height == CGFloat(WorkspaceTab.allCases.count) * 36)
        precondition(!hasScrollView(host), "У бокового меню снова появилась прокрутка")
    }
    for scale: CGFloat in [1, 2] {
        for selected in [true, false] {
            for tab in WorkspaceTab.allCases {
                let row = SidebarRow(tab: tab, selected: selected).frame(width: 185)
                let renderer = ImageRenderer(content: row)
                renderer.scale = scale
                let pixels = NSBitmapImageRep(cgImage: renderer.cgImage!)
                precondition(pixels.pixelsHigh == Int(36 * scale))
                var box = CGRect.null
                var coverage: CGFloat = 0
                var moment = CGPoint.zero
                // Сканируем только колонку значков с запасом до начала текста.
                for x in 0..<Int(25 * scale) {
                    for y in 0..<pixels.pixelsHigh {
                        let alpha = pixels.colorAt(x: x, y: y)!.alphaComponent
                        coverage += alpha
                        moment.x += (CGFloat(x) + 0.5) * alpha
                        moment.y += (CGFloat(y) + 0.5) * alpha
                        if alpha > 0.4 {
                            box = box.union(CGRect(x: x, y: y, width: 1, height: 1))
                        }
                    }
                }
                precondition(!box.isNull && abs(box.midX - 11 * scale) <= 1 &&
                             abs(box.midY - 18 * scale) <= 1, tab.rawValue)
                if tab == .device {
                    // У кабеля границы были по центру, но ширина составляла лишь
                    // 5,5 pt, а тяжёлая часть находилась выше середины строки.
                    // Сравниваем ширину с соседними знаками и центр покрытия
                    // с осью колонки. Доли закрашенных пикселей учитываем тоже.
                    precondition(box.width >= 16 * scale && box.height >= 16 * scale,
                                 "Слишком узкий или низкий значок токена")
                    precondition(abs(moment.x / coverage - 11 * scale) <= 1 &&
                                 abs(moment.y / coverage - 18 * scale) <= 1,
                                 "Видимый рисунок токена смещён")
                }
            }
        }
    }
    print("Боковое меню. Без прокрутки, все значки на одной оси при 1× и 2×, высота каждой строки 36 pt.")
}
