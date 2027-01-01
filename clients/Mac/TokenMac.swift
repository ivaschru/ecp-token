import SwiftUI
import QuickLook
import LocalAuthentication
import Sparkle
import UserNotifications

let ink = Color(red: 0.13, green: 0.12, blue: 0.17)

struct MainButton: ButtonStyle {
    @Environment(\.isEnabled) var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.system(size: 14, weight: .semibold)).foregroundStyle(ink)
            .padding(.horizontal, 20).frame(minHeight: 40)
            .background(gold, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .opacity(enabled ? (configuration.isPressed ? 0.7 : 1) : 0.42)
    }
}

// В консольном режиме не создаём второй экземпляр окна, Sparkle
// или USB-сеанс. Обычный запуск сохраняет штатный жизненный цикл SwiftUI.
@main
enum TokenEntry {
    @MainActor static func main() {
        if CommandLine.arguments.dropFirst().first == "--agent" {
            DispatchQueue.global().async {
                exit(AgentCommand.run(Array(CommandLine.arguments.dropFirst(2))))
            }
            dispatchMain()
        }
        TokenMac.main()
    }
}

struct TokenMac: App {
    // Один контроллер на процесс. Sparkle сам проверяет подпись канала
    // и подписанного пакета. В update URL нет сведений о ключе и документах.
    private let updates = UpdateDriver.startUpdater()
    @StateObject private var desk = Desk()
    @Environment(\.openWindow) private var openWindow
    @AppStorage("desktopAppearance") private var theme: DesktopAppearance = .system

    var body: some Scene {
        Window("ЭЦП Токен", id: "token") {
            Desktop(desk: desk, updates: updates, theme: $theme)
                .frame(minWidth: 850, minHeight: 600)
                // Применяем тему также к системным панелям и диалогам ввода PIN.
                // Системный вариант возвращает автоматический выбор macOS.
                .onChange(of: theme, initial: true) { _, value in NSApp.appearance = value.appearance }
                .onAppear {
                    NSApp.activate(ignoringOtherApps: true)
                    UNUserNotificationCenter.current().delegate = ReminderDelegate.shared
                    SharedFiles.current.resume()
                    let showWindow = openWindow
                    desk.revealRequest = {
                        showWindow(id: "token")
                        NSApp.requestUserAttention(.informationalRequest)
                    }
                    desk.restoreMCP()
                    desk.reminders.refresh()
                }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
                    desk.reminders.refresh()
                }
                .onReceive(NotificationCenter.default.publisher(for: .NSSystemTimeZoneDidChange)) { _ in
                    desk.reminders.refresh()
                }
                .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in
                    desk.removePreview()
                    desk.stopMCP(preserveSetting: true)
                    Sharing.cleanUp()
                }
                .onOpenURL { url in desk.enqueue(url) }
                .onDisappear { desk.removePreview() }
        }
        .defaultSize(width: 975, height: 680)
        .commands {
            // Меню и сочетание клавиш открывают тот же раздел. При закрытом
            // главном окне восстанавливаем его, не создавая вторых настроек.
            CommandGroup(replacing: .appSettings) {
                Button("Настройки…") {
                    desk.tab = .settings
                    openWindow(id: "token")
                }.keyboardShortcut(",", modifiers: .command).disabled(desk.locked)
            }
            CommandGroup(after: .appInfo) {
                Button("Проверить обновления…") { updates.checkForUpdates() }
                    .disabled(desk.locked)
            }
            CommandGroup(replacing: .help) {
                Button("Справка ЭЦП Токен") { desk.tab = .help }.disabled(desk.locked)
            }
            CommandGroup(replacing: .newItem) {
                Button("Выбрать файлы…") { desk.choose(sign: true) }
                    .keyboardShortcut("o").disabled(desk.locked || !desk.results.isEmpty || desk.agentID != nil)
                Button("Проверить подпись…") { desk.choose(sign: false) }
                    .keyboardShortcut("o", modifiers: [.command, .shift])
                    .disabled(desk.locked)
            }
        }
    }
}

private struct PINEntry: View {
    @ObservedObject var desk: Desk
    let certificate: Certificate
    @State private var pin = ""
    @State private var remember = false
    @State private var useTouch = false
    @State private var canUseTouch = false
    @State private var loading = true
    @State private var message: String?
    @State private var action: Task<Void, Never>?
    @State private var authentication: LAContext?
    @FocusState private var editing: Bool

    private var description: String {
        SigningFiles.label(desk.files.count) + " · " +
            (desk.attached ? "Присоединённая подпись" : "Отсоединённая подпись")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(useTouch ? "Подтверждение подписи" : "Ввод PIN",
                  systemImage: useTouch ? "touchid" : "lock").font(.title2.bold())
            Text(certificate.owner).font(.headline)
            Text(description)
            if let id = desk.agentID {
                Label("Запрос агента · " + String(id.uuidString.prefix(8)), systemImage: "desktopcomputer")
                    .font(.headline)
                Text("После подтверждения агент сможет получить " +
                     (desk.attached ? "подписи с оригиналами внутри." : "отдельные подписи .sig."))
                    .fixedSize(horizontal: false, vertical: true)
            }
            if loading {
                ProgressView().controlSize(.small)
            } else if useTouch {
                Text("Подтвердите подпись через Touch ID. Оставьте Рутокен подключённым.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Button("Ввести PIN вручную") {
                    useTouch = false
                    editing = true
                }.disabled(action != nil)
            } else {
                SecureField("PIN пользователя", text: $pin)
                    .disabled(action != nil)
                    .focused($editing).controlSize(.large)
                    .onAppear { editing = true }
                if canUseTouch {
                    Toggle("Сохранить PIN и использовать Touch ID", isOn: $remember)
                        .toggleStyle(.checkbox)
                        .disabled(action != nil)
                    Text(remember
                         ? "PIN сохранится на этом Mac для этого Рутокена. Подтвердить подпись сможет любой человек, чей отпечаток добавлен в эту учётную запись."
                         : "PIN из этого поля не сохраняется. Оставьте Рутокен подключённым.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                } else {
                    Text("Оставьте Рутокен подключённым. PIN из этого поля не сохраняется.")
                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            if let message {
                Text(message).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Button("Отмена") { cancel() }.keyboardShortcut(.cancelAction)
                Spacer()
                Button(action != nil ? "Подождите…" : useTouch ? "Подписать с Touch ID" : "Подписать") {
                    confirm()
                }
                .buttonStyle(MainButton())
                .disabled(loading || action != nil || (!useTouch && pin.isEmpty))
            }
        }
        .frame(width: 405).padding(25)
        .task {
            // В списке записей ищем только точный номер текущего носителя.
            // Открытие формы само по себе не запрашивает биометрию.
            if let serial = certificate.tokenSerial {
                let (available, saved) = await Task.detached {
                    (TouchPIN.available, TouchPIN.contains(serial))
                }.value
                canUseTouch = available
                useTouch = saved && available
                if saved && !available { message = "Touch ID сейчас недоступен. Введите PIN вручную." }
            }
            loading = false
        }
        .onDisappear { action?.cancel(); authentication?.invalidate(); pin = "" }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in pin = "" }
    }

    private func cancel() {
        action?.cancel()
        authentication?.invalidate()
        pin = ""
        desk.takingPIN = false
    }

    private func confirm() {
        message = nil
        let typed = useTouch ? nil : pinBuffer(pin)
        pin = ""
        guard let serial = certificate.tokenSerial, useTouch || remember else {
            if let typed { desk.sign(typed, source: .manual) }
            return
        }
        // Окно остаётся модальным на время Touch ID. Finder не может заменить
        // подтверждённые файлы, а отмена формы исключает поздний вызов sign.
        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.localizedReason = "Подписать файлы Рутокеном. " + description
        authentication = context
        action = Task { @MainActor in
            defer { context.invalidate(); authentication = nil; action = nil }
            do {
                let input: NSMutableData
                let source: PINSource
                if let typed {
                    let data = try await Task.detached { try TouchPIN.seal(typed, serial: serial) }.value
                    input = typed
                    source = .remember(serial, data)
                } else {
                    // Между очередями передаём значение Data. Изменяемый буфер
                    // создаём уже здесь для единственного входа PKCS#11.
                    var bytes = try await Task.detached {
                        try TouchPIN.read(serial, authentication: context)
                    }.value
                    input = NSMutableData(data: bytes)
                    bytes.resetBytes(in: bytes.startIndex..<bytes.endIndex)
                    source = .touch(serial)
                }
                if Task.isCancelled || !desk.takingPIN {
                    input.resetBytes(in: NSRange(location: 0, length: input.length))
                    input.length = 0
                    return
                }
                desk.sign(input, source: source)
            } catch {
                if let typed {
                    typed.resetBytes(in: NSRange(location: 0, length: typed.length))
                    typed.length = 0
                }
                if Task.isCancelled { return }
                useTouch = false
                remember = false
                editing = true
                message = typed == nil
                    ? "Touch ID не подтвердил доступ. PIN на Рутокен не отправлялся. Введите его вручную."
                    : "Не удалось включить Touch ID. Можно подписать без сохранения PIN."
            }
        }
    }
}

private struct Desktop: View {
    @ObservedObject var desk: Desk
    let updates: SPUUpdater
    @Binding var theme: DesktopAppearance
    @State private var targeted = false
    @State private var clear = false

    var body: some View {
        NavigationSplitView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 10) {
                    Image(nsImage: NSImage(contentsOf: Bundle.main.url(forResource: "Badge", withExtension: "png")!)
                          ?? NSApp.applicationIconImage).resizable().frame(width: 41, height: 41).clipShape(RoundedRectangle(cornerRadius: 10))
                    Text("ЭЦП Токен").font(.title3.bold())
                }.padding(.horizontal, 16).padding(.top, 14)
                SidebarMenu(selection: $desk.tab)
                    .frame(maxHeight: .infinity, alignment: .top)
                VStack(alignment: .leading, spacing: 7) {
                    Label { Text("Рутокен · USB") } icon: { TokenGlyph(size: 14) }
                    Link("ravelin-ai.ru", destination: URL(string: "https://ravelin-ai.ru/digital-signature/")!)
                }.font(.callout).foregroundStyle(.secondary).padding(18)
            }.navigationSplitViewColumnWidth(min: 186, ideal: 210, max: 250)
        } detail: {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    if let waiting = desk.waitingAgent {
                        AgentBanner(desk: desk, id: waiting.id)
                    } else if let id = desk.agentID, desk.tab != .sign {
                        AgentBanner(desk: desk, id: id)
                    }
                    if !desk.pending.isEmpty {
                        Surface {
                            Text("Из Finder – " + SigningFiles.label(desk.pending.count))
                            HStack {
                                Button("Открыть") {
                                    let urls = desk.pending
                                    desk.pending = []
                                    desk.openFromFinder(urls)
                                }.disabled((desk.agentID != nil || !desk.results.isEmpty) && !desk.pending.contains { $0.pathExtension.lowercased() == "sig" })
                                Button("Отмена") { desk.pending = [] }
                            }
                            if !desk.results.isEmpty { Text("Сохраните подписи и завершите предыдущее подписание.").foregroundStyle(.secondary) }
                        }
                    }
                    switch desk.tab {
                    case .sign: signing
                    case .verify: checking
                    case .history: history
                    case .device: DevicePane(desk: desk, reminders: desk.reminders)
                    case .settings: SettingsPane(desk: desk, updater: updates, theme: $theme)
                    case .help: HelpPane()
                    }
                    if let note = desk.notice { Label(note, systemImage: "info.circle").foregroundStyle(.secondary) }
                }.frame(maxWidth: 750, alignment: .leading).padding(32).frame(maxWidth: .infinity)
            }.id(desk.tab).background(Color(nsColor: .windowBackgroundColor))
        }
        .onChange(of: desk.tab) { _, tab in
            desk.notice = nil
            if tab == .history { desk.refreshHistory() }
        }
        .disabled(desk.busy != nil)
        .overlay {
            if let title = desk.busy {
                ZStack {
                    Color.black.opacity(0.16).ignoresSafeArea()
                    VStack(spacing: 16) {
                        if let op = desk.operation {
                            progress(op)
                        } else { ProgressView(); Text(title).font(.headline) }
                    }.frame(width: 335).padding(30).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 18))
                }
            }
        }
        .sheet(isPresented: $desk.takingPIN) {
            if desk.certificates.indices.contains(desk.selected) {
                PINEntry(desk: desk, certificate: desk.certificates[desk.selected])
            }
        }
        .sheet(isPresented: $desk.editingPIN) {
            if let info = desk.token { ChangePINSheet(desk: desk, token: info) }
        }
        .quickLookPreview($desk.preview)
        .onChange(of: desk.preview) { _, url in if url == nil { desk.removePreview() } }
        .alert("ЭЦП Токен", isPresented: Binding(get: { desk.issue != nil }, set: { if !$0 { desk.issue = nil } })) {
            Button("Закрыть") { desk.issue = nil }
        } message: { Text(desk.issue ?? "") }
    }

    private func drop(_ sign: Bool) -> some View {
        VStack(spacing: 15) {
            Image(systemName: sign ? "doc.badge.plus" : "checkmark.seal")
                .font(.system(size: 54, weight: .medium)).foregroundStyle(.primary, gold)
            Text(sign ? "Перетащите файлы сюда" : "Перетащите подпись .sig сюда").font(.title3.bold())
            Text(sign ? "PDF, Word, таблицы, архивы и другие файлы" : "Для отдельной подписи понадобится оригинал")
                .foregroundStyle(.secondary).multilineTextAlignment(.center)
            Button(sign ? "Выбрать файлы…" : "Выбрать подпись…") { desk.choose(sign: sign) }.buttonStyle(MainButton())
        }.padding(40).frame(maxWidth: .infinity, minHeight: 275)
        .background(targeted ? gold.opacity(0.14) : Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 20))
        .overlay(RoundedRectangle(cornerRadius: 20).stroke(targeted ? gold : Color.secondary.opacity(0.5), style: StrokeStyle(lineWidth: 1.5, dash: [6, 6])))
        .dropDestination(for: URL.self) { urls, _ in
            guard !urls.isEmpty, urls.allSatisfy(\.isFileURL) else { return false }
            desk.load(urls, signing: sign)
            return true
        } isTargeted: { targeted = $0 }
    }

    @ViewBuilder private var signing: some View {
        if desk.files.isEmpty && desk.waitingAgent != nil {
            // Входящий пакет уже виден в верхней карточке. Второй основной
            // кнопки выбора документов рядом с ним быть не должно.
            Button("Выбрать свои файлы…") { desk.choose(sign: true) }
        } else if desk.files.isEmpty {
            PageHeading("Подписать файлы", "Подключите Рутокен ЭЦП по USB. Для нескольких документов достаточно одного ввода PIN.")
            drop(true)
            Surface {
                Label("Закрытый ключ остаётся на Рутокене", systemImage: "lock.shield").font(.headline)
                Text("По умолчанию для каждого документа создаётся отдельный файл .sig. Можно сохранить комплект или только подписи.").foregroundStyle(.secondary)
            }
        } else if !desk.results.isEmpty {
            PageHeading("Результат подписания", "Готово \(desk.results.count) из \(desk.files.count). Сохраните результат, прежде чем выбрать новые файлы.")
            if desk.agentResult {
                Label("Подписано по запросу агента. Срок выдачи .sig – 15 минут с момента подписи.", systemImage: "desktopcomputer")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Surface {
                ForEach(desk.results) { pair in
                    HStack {
                        Image(systemName: pair.report.revoked ? "xmark.octagon.fill" : "checkmark.seal.fill")
                            .foregroundStyle(pair.report.revoked ? Color.red : Color.green)
                        Text(pair.source.name).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button { desk.show(pair.source) } label: { Image(systemName: "eye") }.help("Быстрый просмотр")
                        if desk.results.count > 1 {
                            Menu("Действия") {
                                if !desk.attached {
                                    Button("Сохранить комплект…") { desk.save([pair], includeFiles: true) }
                                }
                                Button("Сохранить .sig…") { desk.save([pair], includeFiles: false) }
                                Divider()
                                if !desk.attached {
                                    Button("Поделиться комплектом…") { desk.share([pair], includeFiles: true) }
                                }
                                Button("Поделиться .sig…") { desk.share([pair], includeFiles: false) }
                            }.fixedSize().disabled(pair.report.revoked)
                        }
                    }
                }
                HStack {
                    Button(desk.attached ? "Сохранить .sig…" : "Сохранить комплект…") {
                        desk.save(desk.results, includeFiles: !desk.attached)
                    }.buttonStyle(MainButton())
                    if !desk.attached {
                        Button(desk.results.count == 1 ? "Только подпись…" : "Только подписи…") {
                            desk.save(desk.results, includeFiles: false)
                        }.controlSize(.large)
                    }
                    Menu {
                        if !desk.attached {
                            Button("Комплект…") { desk.share(desk.results, includeFiles: true) }
                        }
                        Button(desk.attached ? "Контейнеры .sig…" : "Только .sig…") {
                            desk.share(desk.results, includeFiles: false)
                        }
                    } label: { Label("Поделиться", systemImage: "square.and.arrow.up") }.fixedSize().controlSize(.large)
                }.disabled(desk.results.contains { $0.report.revoked })
            }
            if let first = desk.results.first {
                SignatureReport(report: first.report, refresh: desk.updateLists)
            }
            Button("Подписать другие файлы") { desk.resetSign() }
        } else {
            if let id = desk.agentID {
                AgentBanner(desk: desk, id: id)
            } else {
                HStack {
                    Text(SigningFiles.label(desk.files.count)).font(.title.bold())
                    Spacer()
                    Button("Отмена") { desk.resetSign() }
                }
            }
            Surface {
                ForEach(desk.files) { file in
                    HStack(spacing: 10) {
                        Image(systemName: "doc").foregroundStyle(.secondary)
                        Text(file.name).lineLimit(desk.agentID == nil ? 1 : nil).truncationMode(.middle)
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer()
                        Text(file.size).foregroundStyle(.secondary)
                        if desk.agentID == nil {
                            Button { desk.removeFile(file) } label: { Image(systemName: "minus.circle") }.help("Убрать из списка")
                        }
                        Button { desk.show(file) } label: { Image(systemName: "eye") }.help("Быстрый просмотр")
                    }
                }
            }
            Surface {
                Picker("Подпись", selection: $desk.attached) {
                    Text("Отдельная .sig").tag(false)
                    Text("Оригинал внутри .sig").tag(true)
                }.pickerStyle(.segmented).disabled(desk.agentID != nil)
                Text(desk.attached ? SignatureFormat.attached.explanation : SignatureFormat.detached.explanation)
                    .foregroundStyle(.secondary)
                Divider()
                Picker("Обработка", selection: $desk.fast) {
                    Text("На Mac").tag(true)
                    Text("На Рутокене").tag(false)
                }.pickerStyle(.segmented)
                Text(desk.fast ? "Mac вычислит хеш. Подпись создаст Рутокен." : "Рутокен обработает файл целиком по USB.").foregroundStyle(.secondary)
                let total = desk.files.reduce(0) { $0 + $1.bytes.count }
                Label("Ориентир для обработки – " + FileTiming.forecast(bytes: total, usb: true, onPhone: desk.fast, count: desk.files.count),
                      systemImage: "clock")
                    .help("Оценка по разовым измерениям с Рутокеном по USB на iPhone. Реальная скорость на Mac может отличаться.")
            }
            let hasSelection = desk.certificates.indices.contains(desk.selected)
            if hasSelection {
                let cert = desk.certificates[desk.selected]
                Surface {
                    Picker("Сертификат", selection: $desk.selected) {
                        ForEach(desk.certificates.indices, id: \.self) { i in
                            let item = desk.certificates[i]
                            Text(item.owner + " · " + String(item.serial.suffix(6))).tag(i)
                        }
                    }
                    if !cert.person.isEmpty && cert.person != cert.owner { Text(cert.person) }
                    Text(cert.issuer).font(.callout).foregroundStyle(.secondary)
                    Text(cert.current ? "Действует до " + cert.expires : "Вне срока действия").font(.headline)
                }
            }
            // На каждом шаге одна жёлтая «Далее». До выбора сертификата
            // читаем только открытые данные. После выбора открываем ввод PIN.
            HStack {
                if hasSelection {
                    Button("Обновить список") { desk.read() }
                } else {
                    Text("Подключите Рутокен по USB.").foregroundStyle(.secondary)
                }
                Spacer()
                Button("Далее") {
                    if hasSelection { desk.takingPIN = true } else { desk.read() }
                }
                .buttonStyle(MainButton())
                .disabled(hasSelection && !desk.certificates[desk.selected].current)
            }
        }
    }

    @ViewBuilder private var checking: some View {
        PageHeading("Проверить подпись", "Рутокен не нужен. Проверка выполняется на Mac.")
        if let sig = desk.signature {
            Surface {
                Text(sig.name).font(.headline)
                if let original = desk.originalName { Text(original).foregroundStyle(.secondary) }
                if desk.needsFile { Button("Выбрать оригинал…") { desk.chooseOriginal() }.buttonStyle(MainButton()) }
            }
            if let v = desk.verification {
                if let data = v.embeddedContent {
                    let doc = sig.embeddedFile(data)
                    Surface {
                        Label(doc.name + "  ·  " + doc.size, systemImage: "doc")
                        HStack {
                            Button("Посмотреть") { desk.show(doc) }
                            Button("Сохранить оригинал…") { desk.saveAs(doc.bytes, name: doc.name) }
                        }
                    }
                } else if let bytes = desk.originalBytes, let name = desk.originalName {
                    HStack {
                        Button("Посмотреть оригинал") { desk.show(Document(name: name, bytes: bytes)) }
                        Button("Заменить оригинал…") { desk.chooseOriginal() }
                    }
                }
                SignatureReport(report: v, refresh: desk.updateLists)
            }
            Button("Выбрать другую подпись…") { desk.choose(sign: false) }
        } else { drop(false) }
        Button("Выбрать подпись с другим расширением…") { desk.chooseRenamed() }
    }

    @ViewBuilder private var history: some View {
        PageHeading("История", "Сохраняются имя, адрес, время и контрольная сумма. При открытии Mac сравнит текущий файл с подписанным.")
        if desk.history.isEmpty {
            ContentUnavailableView("Здесь появятся подписанные файлы", systemImage: "clock")
        } else {
            Surface {
                ForEach(desk.history) { row in
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(row.name).lineLimit(1).truncationMode(.middle)
                            if let label = desk.historyMatch[row.id] { Text(label).foregroundStyle(.secondary).font(.callout) }
                        }
                        Spacer()
                        Text(row.signedAt.formatted(date: .numeric, time: .shortened)).foregroundStyle(.secondary)
                        Button("Посмотреть") { desk.openRecord(row) }
                        Button { desk.removeRecord(row) } label: { Image(systemName: "trash") }.help("Убрать из истории")
                    }
                }
            }
            Button("Очистить историю…", role: .destructive) { clear = true }
                .confirmationDialog("Удалить записи истории? Сами файлы останутся на месте.", isPresented: $clear) {
                    Button("Очистить", role: .destructive) { desk.refreshHistory(clear: true) }
                }
        }
    }

    private func progress(_ op: SigningOperation) -> some View {
        TimelineView(.periodic(from: .now, by: 0.3)) { _ in
            if !desk.files.isEmpty {
                let i = min(Int(op.fileIndex), desk.files.count - 1)
                let count = desk.files[i].bytes.count
                let stage = op.stage
                let processed = min(Int(op.processed), count)
                VStack(spacing: 12) {
                    Text(stageTitle(stage)).font(.headline)
                    if desk.files.count > 1 { Text("Файл \(i+1) из \(desk.files.count)").foregroundStyle(.secondary) }
                    Text(desk.files[i].name).lineLimit(1).truncationMode(.middle)
                    if (stage == .hashing || stage == .finalizing) && count > 0 {
                        ProgressView(value: Double(processed), total: Double(count))
                        Text("\(Int(Double(processed) * 100 / Double(count))) %").monospacedDigit()
                        if !op.fastMode, ProcessInfo.processInfo.systemUptime - op.changedAt < 10,
                           let left = FileTiming.remaining(total: count, done: processed, elapsed: op.changedAt - op.hashStartedAt) {
                            Text("Осталось примерно " + FileTiming.approximate(left))
                        }
                    } else { ProgressView().controlSize(.small) }
                    if stage == .hashing || stage == .connecting || stage == .finalizing {
                        Button("Отмена") { _ = op.cancel() }
                    }
                }
            }
        }
    }

    private func stageTitle(_ stage: SigningStage) -> String {
        switch stage {
        case .connecting: return "Проверяем Рутокен"
        case .hashing: return desk.fast ? "Обрабатываем на Mac" : "Обрабатываем на Рутокене"
        case .finalizing: return "Завершаем обработку"
        case .login: return "Проверяем PIN"
        case .signing: return "Создаём подпись"
        case .closing: return "Завершаем сеанс"
        case .checking: return "Проверяем результат"
        case .cancelled: return "Отменяем операцию…"
        @unknown default: return "Подписываем"
        }
    }
}
