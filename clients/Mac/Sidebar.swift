import SwiftUI

let gold = Color(red: 1, green: 0.73, blue: 0.08)

// Один и тот же контур для боковой панели, карточки устройства и подписи USB.
// Сетка 24 × 24 совпадает с TokenNav в MainWindow.xaml. По диагонали помещаются
// и два контакта, и корпус с отверстием для шнурка. У пиктограммы кабеля верх
// был заметно тяжелее низа, хотя крайние точки находились на равном расстоянии.
struct TokenGlyph: View {
    let size: CGFloat

    var body: some View {
        let scale = size / 24
        Path { path in
            // Штекер примыкает к корпусу. Их общая грань обведена один раз.
            path.move(to: CGPoint(x: 9.5, y: 6.7))
            path.addLine(to: CGPoint(x: 14.5, y: 1.7))
            path.addLine(to: CGPoint(x: 22.3, y: 9.5))
            path.addLine(to: CGPoint(x: 17.3, y: 14.5))
            path.move(to: CGPoint(x: 14.4, y: 6.1))
            path.addLine(to: CGPoint(x: 13.6, y: 6.9))
            path.move(to: CGPoint(x: 17.9, y: 9.6))
            path.addLine(to: CGPoint(x: 17.1, y: 10.4))

            path.move(to: CGPoint(x: 9.5, y: 6.7))
            path.addQuadCurve(to: CGPoint(x: 7.7, y: 6.7), control: CGPoint(x: 8.6, y: 5.8))
            path.addLine(to: CGPoint(x: 3.4, y: 11))
            path.addCurve(to: CGPoint(x: 3.4, y: 20.6), control1: CGPoint(x: 0.8, y: 13.6),
                          control2: CGPoint(x: 0.8, y: 17.9))
            path.addCurve(to: CGPoint(x: 13, y: 20.6), control1: CGPoint(x: 6.1, y: 23.2),
                          control2: CGPoint(x: 10.4, y: 23.2))
            path.addLine(to: CGPoint(x: 17.3, y: 16.3))
            path.addQuadCurve(to: CGPoint(x: 17.3, y: 14.5), control: CGPoint(x: 18.2, y: 15.4))
            path.closeSubpath()
            path.addEllipse(in: CGRect(x: 6.05, y: 14.25, width: 3.7, height: 3.7))
        }
        .applying(CGAffineTransform(scaleX: scale, y: scale))
        .stroke(style: StrokeStyle(lineWidth: 1.7 * scale, lineCap: .round, lineJoin: .round))
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

struct SidebarRow: View {
    let tab: WorkspaceTab
    let selected: Bool

    private func symbol(_ name: String) -> some View {
        Image(systemName: name)
            .resizable()
            .symbolRenderingMode(.monochrome)
            .scaledToFit()
            .frame(width: 18, height: 18)
    }

    @ViewBuilder private var icon: some View {
        switch tab {
        case .sign:
            // На размере 18 pt видимый центр листа с плюсом на пиксель
            // Retina правее и выше центра системного символа.
            symbol("doc.badge.plus").offset(x: -0.5, y: 0.5)
        case .verify: symbol("checkmark.seal")
        case .history: symbol("clock.arrow.circlepath")
        case .device: TokenGlyph(size: 18)
        case .settings: symbol("gearshape")
        case .help: symbol("questionmark.circle")
        }
    }

    var body: some View {
        HStack(spacing: 8) {
            icon
                .frame(width: 22, height: 22)
                .foregroundStyle(selected ? Color(nsColor: .alternateSelectedControlTextColor) : gold)
                .accessibilityHidden(true)
            Text(tab.rawValue)
                .font(.system(size: 14, weight: .medium))
                .foregroundStyle(selected ? Color(nsColor: .alternateSelectedControlTextColor) : Color.primary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, minHeight: 36, alignment: .leading)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

// Шесть строк занимают 216 pt. При высоте окна от 600 pt остаток отдан
// пустому месту под меню. Здесь нет List с собственной областью прокрутки,
// поэтому жест над любой частью панели не сдвигает пункты даже на мгновение.
struct SidebarMenu: View {
    @Binding var selection: WorkspaceTab
    @FocusState private var focused: WorkspaceTab?

    var body: some View {
        VStack(spacing: 0) {
            ForEach(WorkspaceTab.allCases, id: \.self) { tab in
                let selected = selection == tab
                Button {
                    selection = tab
                    focused = tab
                } label: {
                    SidebarRow(tab: tab, selected: selected)
                        .padding(.leading, 14)
                        .padding(.trailing, 8)
                        .background(selected ? Color(nsColor: .selectedContentBackgroundColor) : .clear,
                                    in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .focused($focused, equals: tab)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(.horizontal, 10)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Боковое меню")
        // Стрелки действуют лишь при фокусе внутри меню. В соседней области
        // их по-прежнему получают редакторы и прокручиваемое содержимое.
        .onMoveCommand { direction in
            let tabs = WorkspaceTab.allCases
            guard direction == .up || direction == .down,
                  let index = tabs.firstIndex(of: focused ?? selection) else { return }
            let next = index + (direction == .up ? -1 : 1)
            if tabs.indices.contains(next) {
                selection = tabs[next]
                focused = selection
            }
        }
    }
}
