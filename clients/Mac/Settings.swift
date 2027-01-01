import AppKit
import SwiftUI
import Sparkle

// В настройках храним стабильный идентификатор варианта. Системная тема
// следует за macOS даже при смене оформления во время работы приложения.
enum DesktopAppearance: String, CaseIterable {
    case system, light, dark

    var title: String {
        switch self {
        case .system: return "Системная"
        case .light: return "Светлая"
        case .dark: return "Тёмная"
        }
    }

    var appearance: NSAppearance? {
        switch self {
        case .system: return nil
        case .light: return NSAppearance(named: .aqua)
        case .dark: return NSAppearance(named: .darkAqua)
        }
    }
}

struct SettingsPane: View {
    @ObservedObject var desk: Desk
    let updater: SPUUpdater
    @Binding var theme: DesktopAppearance

    // Значения хранит Sparkle. Читаем и изменения из его собственного окна,
    // поэтому открытие настроек никогда не меняет согласие пользователя.
    @State private var autoCheck = false
    @State private var autoInstall = false
    @State private var canCheck = false
    @State private var lastCheck: Date?

    var body: some View {
        Text("Настройки").font(.system(size: 28, weight: .bold))
        Surface {
            HStack(spacing: 16) {
                heading("Оформление", icon: "circle.lefthalf.filled")
                Spacer()
                Picker("Тема", selection: $theme) {
                    ForEach(DesktopAppearance.allCases, id: \.self) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .labelsHidden()
                .pickerStyle(.segmented)
                .frame(maxWidth: 315, alignment: .trailing)
            }
        }
        Surface {
            HStack {
                heading("Локальный MCP-сервер", icon: "desktopcomputer")
                Spacer()
                Toggle("Локальный MCP-сервер", isOn: Binding(
                    get: { desk.mcp != nil },
                    set: { enabled in
                        if enabled { desk.startMCP() } else { desk.stopMCP() }
                    }
                )).labelsHidden().toggleStyle(.switch)
            }
            if let mcp = desk.mcp {
                MCPConnectionView(server: mcp)
            } else {
                Text("Включите один раз для подключения агентов. Сервер будет запускаться вместе с приложением. Каждый пакет вы подтверждаете здесь с помощью PIN или Touch ID.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        Surface {
            HStack {
                VStack(alignment: .leading, spacing: 6) {
                    heading("Обновление приложения", icon: "arrow.triangle.2.circlepath")
                    let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
                    Text("ЭЦП Токен " + version).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Проверить обновления") { updater.checkForUpdates() }
                    .buttonStyle(MainButton()).disabled(!canCheck)
            }
            Divider()
            updateOption("Автоматически проверять обновления", isOn: Binding(
                get: { autoCheck }, set: { updater.automaticallyChecksForUpdates = $0 }
            ))
            updateOption("Загружать и устанавливать автоматически", isOn: Binding(
                get: { autoCheck && autoInstall }, set: { updater.automaticallyDownloadsUpdates = $0 }
            )).disabled(!autoCheck || !updater.allowsAutomaticUpdates)
            if let date = lastCheck {
                Text("Последняя проверка – " + date.formatted(date: .numeric, time: .shortened))
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .toggleStyle(.switch)
        .onReceive(updater.publisher(for: \.automaticallyChecksForUpdates)) { autoCheck = $0 }
        .onReceive(updater.publisher(for: \.automaticallyDownloadsUpdates)) { autoInstall = $0 }
        .onReceive(updater.publisher(for: \.canCheckForUpdates)) { canCheck = $0 }
        .onReceive(updater.publisher(for: \.sessionInProgress)) { _ in lastCheck = updater.lastUpdateCheckDate }

        // Для списков отзыва нет фоновой загрузки. Кнопка вызывает тот же
        // проверенный код, что и в отчёте. Само открытие читает только кэш.
        Surface {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 6) {
                    heading("Списки отзыва", icon: "checkmark.shield")
                    Text("ФНС и Минцифры России").foregroundStyle(.secondary)
                }
                Spacer()
                Button("Обновить списки отзыва", action: desk.updateLists)
                    .controlSize(.large)
            }
            TimelineView(.periodic(from: .now, by: 60)) { tick in
                if desk.readingLists {
                    Text("Проверяем списки на Mac…")
                } else if let date = desk.listExpiry, date > tick.date {
                    Text("Действуют до " + date.formatted(date: .numeric, time: .shortened) + ". Обновление вручную.")
                } else {
                    Text("Для проверки отзыва обновите списки.")
                }
            }.font(.callout).foregroundStyle(.secondary)
        }.onAppear { desk.readListDates() }
        Surface {
            HStack(spacing: 12) {
                VStack(alignment: .leading, spacing: 6) {
                    heading("Напоминания", icon: "bell")
                    Text("О продлении сертификатов в 10:00 по местному времени.")
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("Мой Рутокен") { desk.tab = .device }.controlSize(.large)
            }
        }
    }

    // Отдельная колонка справа удерживает переключатели на одной оси даже
    // при переносе длинной подписи. Для VoiceOver оставляем название у Toggle.
    private func updateOption(_ title: String, isOn: Binding<Bool>) -> some View {
        HStack {
            Text(title).accessibilityHidden(true)
            Spacer()
            Toggle(title, isOn: isOn).labelsHidden()
        }
    }

    private func heading(_ title: String, icon: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: icon).frame(width: 20).accessibilityHidden(true)
            Text(title)
        }.font(.headline)
    }
}
