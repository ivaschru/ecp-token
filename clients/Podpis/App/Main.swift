import LocalAuthentication
import Security
import SwiftUI
import UserNotifications
import PDFKit
import QuickLook
import UniformTypeIdentifiers

@main
struct PodpisApp: App {
    @StateObject private var reminders = CertificateReminders()
    @Environment(\.scenePhase) private var phase

    init() {
        UNUserNotificationCenter.current().delegate = ReminderDelegate.shared
    }

    var body: some Scene {
        WindowGroup {
            SigningView()
                .environmentObject(reminders)
                .onAppear { reminders.refresh() }
                .onChange(of: phase) { value in
                    if value == .active { reminders.refresh() }
                }
                .onReceive(NotificationCenter.default.publisher(for: UIApplication.significantTimeChangeNotification)) { _ in
                    reminders.refresh()
                }
        }
    }
}

let card = Color(uiColor: .secondarySystemGroupedBackground)

// Вспомогательный PDF доступен только при запуске отладочного симулятора.
#if DEBUG && targetEnvironment(simulator)
private extension Document {
    static func example() -> Document {
        let page = UIGraphicsPDFRenderer(bounds: CGRect(x: 0, y: 0, width: 420, height: 570))
        let bytes = page.pdfData { context in
            context.beginPage()
            let green = UIColor(red: 0.02, green: 0.44, blue: 0.36, alpha: 1)
            func line(_ text: String, _ y: CGFloat, _ size: CGFloat, _ color: UIColor = .black) {
                (text as NSString).draw(at: CGPoint(x: 36, y: y), withAttributes: [
                    .font: UIFont.systemFont(ofSize: size, weight: size > 18 ? .bold : .regular),
                    .foregroundColor: color
                ])
            }
            green.setFill()
            context.fill(CGRect(x: 36, y: 40, width: 42, height: 4))
            line("ПОДПИСЬ     /     ОБРАЗЕЦ", 62, 11, green)
            line("Тестовый документ", 125, 27)
            line("Этот PDF нужен для проверки работы", 184, 16)
            line("с Рутокеном по NFC или USB.", 208, 16)
            line("Документ не содержит условий сделки", 264, 16)
            line("или поручений.", 288, 16)
            line("При подтверждении токен создаст", 367, 15, green)
            line("настоящую электронную подпись.", 389, 15, green)
            line("01   /   01", 510, 12, .darkGray)
        }
        return Document(name: "Образец.pdf", bytes: bytes)
    }
}

#endif

struct Share: UIViewControllerRepresentable {
    let files: [URL]
    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: files, applicationActivities: nil)
    }
    func updateUIViewController(_ view: UIActivityViewController, context: Context) {}
}

struct Preview: UIViewRepresentable {
    let document: PDFDocument
    func makeUIView(context: Context) -> PDFView {
        let view = PDFView()
        view.document = document
        view.autoScales = true
        view.displayDirection = .vertical
        view.backgroundColor = .clear
        view.displaysPageBreaks = true
        return view
    }
    func updateUIView(_ view: PDFView, context: Context) {}
}

// Quick Look работает с URL. Ему отдаём защищённую копию снимка,
// а не исходный URL провайдера, который может измениться после выбора.
// Копия живёт, пока её использует экран или контроллер предпросмотра.
private final class PreviewCopy: Sendable {
    static var root: URL { FileManager.default.temporaryDirectory.appendingPathComponent("PodpisPreviews") }
    let folder: URL
    let file: URL

    init(_ document: Document) throws {
        folder = Self.root.appendingPathComponent(UUID().uuidString)
        file = folder.appendingPathComponent(document.name)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try document.bytes.write(to: file, options: [.atomic, .completeFileProtection])
    }

    deinit { try? FileManager.default.removeItem(at: folder) }
}

private struct SystemPreview: UIViewControllerRepresentable {
    let copy: PreviewCopy
    // Запись файла выполняется в фоновой задаче. К Quick Look обращаемся
    // только на главном потоке, пока контроллер удерживает свою копию.
    final class Source: NSObject, QLPreviewControllerDataSource {
        let copy: PreviewCopy
        init(_ copy: PreviewCopy) { self.copy = copy }
        func numberOfPreviewItems(in controller: QLPreviewController) -> Int { 1 }
        func previewController(_ controller: QLPreviewController, previewItemAt index: Int) -> QLPreviewItem {
            copy.file as NSURL
        }
    }
    func makeCoordinator() -> Source { Source(copy) }
    func makeUIViewController(context: Context) -> QLPreviewController {
        let controller = QLPreviewController()
        controller.dataSource = context.coordinator
        return controller
    }
    func updateUIViewController(_ controller: QLPreviewController, context: Context) {}
}

// Общий просмотр для исходника при подписании и при проверке. PDFKit
// сохраняет прокрутку страниц. Для остальных форматов используем Quick Look.
// Неизвестный тип, пароль, пустой файл или отказ просмотра не блокируют PIN.
struct FilePreview: View {
    let file: Document
    private enum Content {
        case loading, pdf(PDFDocument), system(PreviewCopy), unavailable
    }
    @State private var content = Content.loading

    var body: some View {
        VStack(spacing: 10) {
            Text(file.name).font(.headline).lineLimit(2).truncationMode(.middle)
                .multilineTextAlignment(.center).padding(.horizontal)
            if case let .pdf(doc) = content {
                Text(tokenText("Страниц: %@  ·  %@", doc.pageCount, file.size)).font(.caption).foregroundStyle(.secondary)
                Preview(document: doc)
            } else {
                Text(file.size).font(.caption).foregroundStyle(.secondary)
                switch content {
                case .system(let copy):
                    SystemPreview(copy: copy)
                case .unavailable:
                    VStack(spacing: 12) {
                        Image(systemName: "doc").font(.system(size: 44, weight: .light)).foregroundStyle(tokenAccent)
                        Text(file.bytes.isEmpty ? tokenText("Файл пуст") : tokenText("Предпросмотр недоступен"))
                            .font(.headline).multilineTextAlignment(.center)
                    }.frame(maxWidth: .infinity, maxHeight: .infinity)
                default:
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
        .task(id: file.id) {
            if file.bytes.isEmpty {
                content = .unavailable
            } else if file.bytes.prefix(1024).range(of: Data("%PDF-".utf8)) != nil,
                      let pdf = PDFDocument(data: file.bytes), !pdf.isLocked, pdf.pageCount > 0 {
                // Сигнатура позволяет показать PDF без расширения.
                content = .pdf(pdf)
            } else if file.name.lowercased().hasSuffix(".pdf") {
                // Если PDFKit не может открыть PDF, сохраняем карточку
                // с именем и размером вместо пустого окна просмотра.
                content = .unavailable
            } else {
                let snapshot = file
                let copy = await Task.detached(priority: .userInitiated) {
                    try? PreviewCopy(snapshot)
                }.value
                if Task.isCancelled { return }
                if let copy, QLPreviewController.canPreview(copy.file as NSURL) {
                    content = .system(copy)
                } else {
                    content = .unavailable
                }
            }
        }
    }
}

struct Action: View {
    let text: String
    let icon: String
    let tap: () -> Void
    init(_ text: String, _ icon: String, tap: @escaping () -> Void) {
        self.text = text
        self.icon = icon
        self.tap = tap
    }
    var body: some View {
        Button(action: tap) {
            Label(text, systemImage: icon).font(.headline)
                .frame(maxWidth: .infinity)
        }.buttonStyle(TokenButtonStyle())
    }
}

// Показания обновляются с частотой экрана прогресса, а не каждым
// пакетом USB. Главная очередь не ждёт PKCS#11. Задержка ответа не
// является признаком ошибки и не инициирует повторное подписание.
private struct SigningDisplay: View {
    let operation: SigningOperation
    let files: [Document]
    let started: TimeInterval
    @State private var tooLate = false

    private func title(_ stage: SigningStage) -> String {
        switch stage {
        case .connecting: return tokenText("Проверяем токен и сертификат")
        case .hashing: return operation.fastMode ? tokenText("Вычисляем хеш на iPhone") : tokenText("Вычисляем хеш файла на токене")
        case .finalizing: return tokenText("Завершаем вычисление хеша")
        case .login: return tokenText("Проверяем PIN")
        case .signing: return tokenText("Создаём подпись")
        case .closing: return tokenText("Завершаем сеанс с токеном")
        case .checking: return files.count == 1 ? tokenText("Проверяем созданную подпись") : tokenText("Проверяем подписи")
        case .cancelled: return tokenText("Отмена принята")
        @unknown default: return tokenText("Подготовка подписи")
        }
    }

    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.5)) { _ in
            let stage = operation.stage
            // Объём и прогресс относятся к одному файлу. Между двумя
            // обновлениями экрана очередь могла перейти к следующему.
            let index = Int(operation.fileIndex)
            let total = files[index].bytes.count
            let done = min(total, Int(operation.processed))
            let now = ProcessInfo.processInfo.systemUptime
            let elapsed = max(0, Int(now - started))
            let idle = max(0, Int(now - operation.changedAt))
            let canCancel = stage == .connecting || stage == .hashing || stage == .finalizing
            VStack(spacing: 9) {
                if files.count > 1 && (stage == .hashing || stage == .signing || stage == .finalizing) {
                    Text(tokenText("Файл %@ из %@ · %@", index + 1, files.count, files[index].name))
                        .font(.subheadline).lineLimit(2).truncationMode(.middle)
                }
                HStack {
                    Text(title(stage)).font(.subheadline.bold())
                    Spacer()
                    Text(String(format: "%d:%02d", elapsed / 60, elapsed % 60))
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
                if total > 0 && (operation.usb || operation.fastMode) && (stage == .hashing || stage == .finalizing) {
                    ProgressView(value: Double(done), total: Double(total))
                    HStack {
                        Text(tokenText("%@ из %@ байт", done.formatted(), total.formatted()))
                        Spacer()
                        Text("\(Int(100 * Double(done) / Double(total))) %")
                    }.font(.caption.monospacedDigit())
                    // Для NFC библиотека отдаёт аппаратный результат одним вызовом.
                    // Не рисуем фиктивный прогресс. Для USB используем завершённые блоки.
                    if operation.usb && !operation.fastMode && stage == .hashing && idle < 10,
                       let left = FileTiming.remaining(total: total, done: done,
                                                       elapsed: operation.changedAt - operation.hashStartedAt) {
                        Text(tokenText("До конца обработки ") + (left < 1 ? "" : tokenText("примерно ")) + FileTiming.approximate(left))
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                } else {
                    ProgressView().controlSize(.small)
                }
                if stage == .cancelled {
                    Text(tokenText("PIN не отправлен. Подписи нет. Ждём завершения текущего обмена."))
                    if idle >= 10 && operation.usb {
                        Text(tokenText("Если ожидание продолжается, теперь можно отсоединить токен."))
                    }
                } else if stage == .checking {
                    Text(tokenText("Токен больше не нужен."))
                } else if operation.fastMode && (stage == .hashing || stage == .finalizing) {
                    Text(operation.usb ? tokenText("Не отключайте Рутокен. PIN ещё не отправлен.")
                                       : tokenText("Держите Рутокен у iPhone. PIN ещё не отправлен."))
                    Button(tokenText("Отменить подписание"), role: .cancel) {
                        tooLate = !operation.cancel()
                    }.font(.body.weight(.medium)).padding(.vertical, 4)
                } else if operation.usb {
                    if idle >= 10 {
                        Text(tokenText("Ждём ответ токена %@ с.", idle)).fontWeight(.medium)
                    }
                    if canCancel {
                        Text(tokenText("Не отключайте Рутокен. PIN ещё не отправлен."))
                        Button(tokenText("Отменить подписание"), role: .cancel) {
                            // Вызов мог успеть начаться между кадрами.
                            // Источник истины – ответ операции, а не кнопка.
                            tooLate = !operation.cancel()
                        }.font(.body.weight(.medium)).padding(.vertical, 4)
                    } else {
                        Text(tooLate ? tokenText("Отменить уже нельзя. Дождитесь результата.")
                                     : tokenText("Не отключайте Рутокен. Дождитесь результата."))
                    }
                } else {
                    Text(tokenText("Не убирайте Рутокен до конца операции."))
                }
            }.font(.footnote).frame(maxWidth: .infinity)
        }
    }
}

// Оба варианта доступны до чтения сертификата и в подтверждении.
// Форма контейнера не меняет выбор токена или способ вычисления хеша.
private struct FormatOptions: View {
    @Binding var format: SignatureFormat

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                ForEach(SignatureFormat.allCases, id: \.self) { choice in
                    let selected = choice == format
                    Button { format = choice } label: {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                                .font(.title2).foregroundStyle(selected ? tokenAccent : Color.secondary)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 6) {
                                Text(choice.title).font(.headline)
                                Text(choice.explanation).foregroundStyle(.secondary).font(.subheadline)
                            }.fixedSize(horizontal: false, vertical: true)
                        }
                        .multilineTextAlignment(.leading).frame(maxWidth: .infinity, alignment: .leading)
                        .padding(16)
                        .background(selected ? tokenAccent.opacity(0.07) : card, in: RoundedRectangle(cornerRadius: 18))
                        .overlay(RoundedRectangle(cornerRadius: 18)
                            .strokeBorder(selected ? tokenAccent : Color.secondary.opacity(0.2), lineWidth: selected ? 2 : 1))
                        .contentShape(Rectangle())
                    }.buttonStyle(.plain).accessibilityAddTraits(selected ? .isSelected : [])
                }
                Text(tokenText("Если выбрано несколько файлов, формат применяется к каждому отдельно."))
                    .font(.footnote).foregroundStyle(.secondary)
                Text(tokenText("Чтобы открыть документ внутри .sig, выберите «Проверить подпись» и сохраните оригинал."))
                    .font(.footnote).foregroundStyle(.secondary).padding(.horizontal, 4).padding(.top, 4)
            }.padding(20)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationTitle(tokenText("Формат подписи")).navigationBarTitleDisplayMode(.inline)
    }
}

// Состояние кода принадлежит только последнему шагу. Экран выбора
// сертификата не получает PIN, даже если пользователь возвращается назад.
private struct SigningPIN: View {
    let files: [Document]
    let certificate: Certificate
    let usb: Bool
    let submit: (NSMutableData, SavedPIN.Source) -> Void
    @Environment(\.scenePhase) private var phase
    @State private var pin = ""
    @State private var remember = false
    @State private var stored = false
    @State private var manual = true
    @State private var method: String?
    @State private var request: LAContext?
    @State private var notice: String?
    @FocusState private var editing: Bool

    private func cancelUnlock() {
        // Если пользователь уже закрыл форму, поздний ответ системы не должен
        // подписать новый документ или снова открыть сеанс с токеном.
        let previous = request
        request = nil
        previous?.invalidate()
        pin = ""
    }

    private func authorize() {
        guard request == nil else { return }
        if manual {
            guard !pin.isEmpty else { return }
            let buffer = pinBuffer(pin)
            pin = ""
            editing = false
            submit(buffer, remember ? .remember : .manual)
            return
        }
        guard let serial = certificate.tokenSerial else { return }
        let context = LAContext()
        context.localizedReason = tokenText("Подтвердите подписание с сохранённым PIN Рутокена.")
        context.localizedFallbackTitle = ""
        context.touchIDAuthenticationAllowableReuseDuration = 0
        request = context
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = SavedPIN.vault.unlock(serial: serial, context: context)
            DispatchQueue.main.async {
                guard request === context else {
                    if case .opened(let bytes) = outcome { bytes.resetBytes(in: NSRange(location: 0, length: bytes.length)) }
                    return
                }
                request = nil
                context.invalidate()
                switch outcome {
                case .opened(let bytes):
                    submit(bytes, .biometric)
                case .missing:
                    // Восстановить запись можно после ручного ввода. Никакого
                    // автоматического входа, даже если предыдущая попытка пропала.
                    stored = false
                    manual = true
                    remember = false
                    editing = true
                    notice = tokenText("Сохранённый PIN недоступен. Введите PIN вручную и при желании сохраните его заново.")
                case .denied(let status):
                    if status == errSecUserCanceled || status == errSecAuthFailed {
                        notice = tokenText("Подписание не подтверждено. Повторите проверку или введите PIN вручную.")
                    } else {
                        notice = tokenText("Не удалось открыть PIN в Связке ключей (код %@). Можно ввести PIN вручную.", status)
                    }
                }
            }
        }
    }

    var body: some View {
        Form {
            Section {
                if manual {
                    SecureField(tokenText("PIN пользователя"), text: $pin)
                        .focused($editing)
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                    if let method, certificate.tokenSerial != nil {
                        Toggle(stored ? tokenText("Обновить PIN для %@", method)
                                      : tokenText("Сохранить PIN и использовать %@", method), isOn: $remember)
                    }
                } else if let method {
                    Label(tokenText("Подтверждение через %@", method),
                          systemImage: method == "Face ID" ? "faceid" : "touchid")
                    Button(tokenText("Ввести PIN вручную")) {
                        manual = true
                        notice = nil
                        editing = true
                    }.disabled(request != nil)
                }
                if certificate.remainingPINAttempts == 1 {
                    Text(tokenText("Последняя попытка. Ошибка заблокирует PIN.")).foregroundStyle(.red)
                }
                if let notice { Text(notice).foregroundStyle(.secondary) }
            } footer: {
                Text(usb ? tokenText("Оставьте тот же Рутокен подключённым по USB.")
                         : tokenText("После подтверждения снова приложите тот же Рутокен к iPhone."))
            }
            Section(tokenText("Вы подписываете")) {
                Text(files.count == 1 ? files[0].name : SigningFiles.label(files.count)).font(.headline)
                if files.count > 1 {
                    ForEach(files) { file in Text(file.name).font(.subheadline) }
                }
                Text(certificate.owner).font(.subheadline)
            }
        }
        .navigationTitle(tokenText("Ввод PIN"))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button(action: authorize) {
                    Text(files.count == 1 ? tokenText("Подписать") : tokenText("Подписать (%@)", files.count))
                        .fontWeight(.semibold).foregroundStyle(graphite)
                }
                // «Далее» и окончательное подтверждение получают один и тот
                // же акцент. Пока PIN пуст, iOS приглушает недоступную кнопку.
                .buttonStyle(.borderedProminent)
                .tint(amber)
                .accessibilityLabel(files.count == 1 ? tokenText("Подписать") : tokenText("Подписать ") + SigningFiles.label(files.count))
                .disabled(request != nil || (manual && pin.isEmpty))
            }
        }
        .onAppear {
            method = SavedPIN.method
            stored = certificate.tokenSerial.map(SavedPIN.vault.contains) ?? false
            manual = !stored || method == nil || certificate.remainingPINAttempts <= 1
            editing = manual
        }
        .onDisappear { cancelUnlock() }
        .onChange(of: phase) { if $0 == .background { cancelUnlock() } }
    }
}

// В результате одна строка на каждый явно подтверждённый файл, включая
// ошибку и ещё не начатые операции. Неполученную подпись не считаем ни
// успешной, ни основанием для повторного обращения к ключу.
private struct FileResult: Identifiable {
    let file: Document
    let checked: CheckedPair?
    let issue: String?
    var id: UUID { file.id }

    var ready: (Document, Data)? {
        guard let checked, !checked.report.revoked else { return nil }
        return (file, checked.signature)
    }
}

private enum SigningJob {
    // Выполняется на последовательной очереди токена. Внутри NFC-сеанса
    // создаём только отсоединённые подписи. Контейнеры и проверку можно
    // отложить до закрытия сеанса, чтобы не расходовать время контакта.
    static func run(_ files: [Document], certificate: Certificate,
                    operation: SigningOperation, attached: Bool) throws -> [FileResult] {
        var interruption: String?
        do {
            try Token.sign(files.map(\.bytes), certificate: certificate, operation: operation)
        } catch {
            if operation.detachedSignatures.isEmpty {
                // На этапе хеширования подписи ещё нет. По ошибке первого
                // вызова ключа не обещаем, что токен не выполнил команду.
                if files.count > 1, operation.stage == .hashing || operation.stage == .finalizing {
                    throw NSError(domain: "Podpis", code: 3, userInfo: [NSLocalizedDescriptionKey:
                        "«\(files[Int(operation.fileIndex)].name)». " + error.localizedDescription])
                }
                throw error
            }
            interruption = error.localizedDescription
        }
        let signatures = operation.detachedSignatures
        return try files.enumerated().map { index, doc in
            guard index < signatures.count else {
                let why = index == signatures.count ? (interruption ?? tokenText("Подпись не получена.")) : tokenText("Подписание не начиналось.")
                return FileResult(file: doc, checked: nil, issue: why)
            }
            return try autoreleasepool {
                do {
                    let detached = signatures[index]
                    var sig = attached ? try Token.attach(detached, original: doc.bytes) : detached
                    if attached && files.count > 1 { sig = try SigningFiles.snapshot(sig) }
                    // Подмена местами, в том числе при одинаковых именах,
                    // должна привести к ошибке проверки соответствующей пары.
                    let pair = try LocalCheck.run(pdf: doc.bytes, signature: sig, expected: certificate)
                    return FileResult(file: doc, checked: pair, issue: nil)
                } catch {
                    let message = tokenText("Подпись получена, но экспорт остановлен. ") + error.localizedDescription
                    if files.count == 1 {
                        throw NSError(domain: "Podpis", code: 3, userInfo: [NSLocalizedDescriptionKey: message])
                    }
                    return FileResult(file: doc, checked: nil, issue: message)
                }
            }
        }
    }
}

// Отображаем именно снимки, передаваемые в PKCS#11. На подтверждении
// состав уже зафиксирован. Чтобы его изменить, надо вернуться в просмотр.
private struct FileRows: View {
    let files: [Document]
    var remove: ((IndexSet) -> Void)? = nil

    var body: some View {
        ForEach(files) { file in
            NavigationLink {
                FilePreview(file: file).navigationTitle(tokenText("Просмотр")).navigationBarTitleDisplayMode(.inline)
            } label: {
                Label {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(file.name).lineLimit(2).truncationMode(.middle)
                        Text(file.size).font(.caption).foregroundStyle(.secondary)
                    }
                } icon: { Image(systemName: "doc").foregroundStyle(tokenAccent) }
            }
        }.onDelete(perform: remove)
    }
}

private struct SigningView: View {
    @State private var documents: [Document] = []
    private var document: Document? { documents.first }
    private var multiple: Bool { documents.count > 1 }
    private var totalBytes: Int { documents.reduce(0) { $0 + $1.bytes.count } }
    private var duration: String {
        FileTiming.forecast(bytes: totalBytes, usb: usb, onPhone: fastMode, count: documents.count)
    }
    private var warning: String? {
        FileTiming.nfcWarning(bytes: totalBytes, usb: usb, onPhone: fastMode, count: documents.count)
    }
    private var formatName: String {
        multiple ? (format == .attached ? tokenText("По одному .sig") : tokenText("Оригиналы и .sig")) : format.countLabel
    }
    @State private var loading = false
    @State private var certificates: [Certificate] = []
    @State private var chosen: Certificate?
    @State private var results: [FileResult] = []
    @State private var checking = false
    @State private var managing = false
    @EnvironmentObject private var reminders: CertificateReminders
    @State private var showingHistory = false
    @State private var usb = false
    // Для нового файла начинаем с обработки на iPhone. Способ подключения
    // не меняет место расчёта. При ошибке автоматического переключения нет.
    @State private var fastMode = true
    @State private var format = SignatureFormat.detached
    @State private var choosingFormat = false
    @State private var importing = false
    @State private var busy = false
    @State private var operation: SigningOperation?
    @State private var started: TimeInterval = 0
    @State private var issue: String?
    @State private var pair: Export?
    @State private var showConfirmation = false
    @State private var alreadyStarted = false

    // Нельзя менять документ между касанием NFC и выдачей результата.
    // Прочие операции с интерфейсом всегда выполняются на главной очереди.
    private static let reader = LocalCheck.reader
    var body: some View {
        NavigationStack {
            Group {
                if managing {
                    TokenSettings(usb: $usb, busy: $busy, issue: $issue)
                } else if checking {
                    VerificationView(busy: $busy, issue: $issue)
                } else if let document {
                    if multiple && !results.isEmpty { batchDone(results) }
                    else if let checked = results.first?.checked { done(document, checked) }
                    else { review(document) }
                } else if loading {
                    ProgressView(tokenText("Открываем файлы…"))
                } else { welcome }
            }
            .background(Color(uiColor: .systemGroupedBackground).ignoresSafeArea())
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if document != nil || checking || managing {
                    ToolbarItem(placement: .navigationBarLeading) {
                        Button(tokenText("Закрыть")) { reset() }.disabled(busy)
                    }
                    ToolbarItem(placement: .principal) {
                        Text(managing ? tokenText("Мой Рутокен") : checking ? tokenText("Проверка") : results.isEmpty ? tokenText("Просмотр") : tokenText("Результат")).font(.headline)
                    }
                }
            }
        }
        .tint(tokenAccent)
        .fileImporter(isPresented: $importing, allowedContentTypes: [.data], allowsMultipleSelection: true) { result in
            do { openFiles(try result.get()) } catch { issue = error.localizedDescription }
        }
        .onOpenURL(perform: open)
        .onAppear {
            if !alreadyStarted {
                alreadyStarted = true
                // Убираем только временные пары этого приложения после аварийного завершения.
                try? FileManager.default.removeItem(at: Export.root)
                try? FileManager.default.removeItem(at: PreviewCopy.root)
                #if DEBUG && targetEnvironment(simulator)
                if CommandLine.arguments.contains("-examplePDF") { documents = [.example()] }
                if let i = CommandLine.arguments.firstIndex(of: "-previewFixture"), i+1 < CommandLine.arguments.count {
                    open(FileManager.default.temporaryDirectory.appendingPathComponent(CommandLine.arguments[i+1]))
                }
                if CommandLine.arguments.contains("-checkFixture") || CommandLine.arguments.contains("-verification") { checking = true }
                if CommandLine.arguments.contains("-attached") { format = .attached }
                if CommandLine.arguments.contains("-format") { choosingFormat = true }
                if CommandLine.arguments.contains("-settings") { managing = true }
                if CommandLine.arguments.contains("-usb") { usb = true }
                if CommandLine.arguments.contains("-hardware") { fastMode = false }
                #endif
            }
        }
        .sheet(isPresented: $showingHistory) { SigningHistory() }
        .sheet(isPresented: $choosingFormat) {
            NavigationStack {
                FormatOptions(format: $format)
                    .toolbar { Button(tokenText("Готово")) { choosingFormat = false } }
            }.presentationDetents([.medium, .large])
        }
        .sheet(isPresented: $showConfirmation) {
            if let document { approval(document) }
        }
        .sheet(item: $pair, onDismiss: { try? FileManager.default.removeItem(at: Export.root) }) {
            Share(files: $0.files)
        }
        .alert("ЭЦП Токен", isPresented: Binding(get: { issue != nil }, set: { if !$0 { issue = nil } })) {
            Button(tokenText("Понятно")) { issue = nil }
        } message: { Text(issue ?? "") }
    }

    var welcome: some View {
        TokenHome(busy: busy, chooseFile: { importing = true },
                  verify: { checking = true }, manage: { managing = true }, history: { showingHistory = true })
    }

    func info(_ icon: String, _ text: String) -> some View {
        HStack(spacing: 16) {
            Image(systemName: icon).font(.title3).foregroundStyle(tokenAccent).frame(width: 25)
            Text(text).font(.subheadline).fixedSize(horizontal: false, vertical: true)
        }
    }

    func review(_ doc: Document) -> some View {
        VStack(spacing: 10) {
            if multiple {
                List {
                    Section(SigningFiles.label(documents.count)) {
                        FileRows(files: documents, remove: busy ? nil : removeFiles)
                    }
                }.disabled(busy)
            } else {
                FilePreview(file: doc).id(doc.id)
            }
            VStack(spacing: 12) {
                if let operation {
                    SigningDisplay(operation: operation, files: documents, started: started)
                } else if busy {
                    ProgressView(usb ? tokenText("Читаем сертификат по USB") : tokenText("Читаем сертификат по NFC")).padding()
                } else {
                    Picker(tokenText("Подключение"), selection: $usb) {
                        Label("NFC", systemImage: "wave.3.right").tag(false)
                        Label("USB", systemImage: "cable.connector").tag(true)
                    }.pickerStyle(.segmented)
                    .onChange(of: usb) { _ in
                        // Выбор и PIN принадлежат сеансу конкретного подключения.
                        certificates = []
                        chosen = nil
                    }
                    Button { choosingFormat = true } label: {
                        HStack {
                            Text(tokenText("Формат подписи")).fontWeight(.semibold).foregroundStyle(.primary)
                            Spacer()
                            Text(formatName).foregroundStyle(tokenAccent)
                            Image(systemName: "chevron.right").font(.caption.bold()).foregroundStyle(tokenAccent)
                        }.font(.subheadline).frame(minHeight: 44).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                    VStack(alignment: .leading, spacing: 6) {
                        // Пересчитываем по размеру уже открытого файла при каждом
                        // выборе режима или подключения. Даже до чтения сертификата
                        // видно, сколько займёт именно обработка данных.
                        HStack(alignment: .firstTextBaseline) {
                            Text(multiple ? tokenText("Обработка файлов") : tokenText("Обработка файла")).bold()
                            Spacer()
                            Text(duration)
                                .monospacedDigit().foregroundStyle(.secondary)
                        }.font(.subheadline)
                        Picker(tokenText("Обработка файла"), selection: $fastMode) {
                            Text(tokenText("На iPhone")).tag(true)
                            Text(tokenText("На Рутокене")).tag(false)
                        }.pickerStyle(.segmented)
                        Text(warning
                             ?? (fastMode
                                 ? tokenText("Файл обрабатывается на iPhone. Подпись создаёт Рутокен.")
                                 : tokenText("Файл передаётся на Рутокен целиком. Обработка больших файлов может занять много времени.")))
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Text(usb ? tokenText("Подключите Рутокен по USB.")
                             : tokenText("Первое касание – для чтения сертификата."))
                        .font(.footnote).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true).multilineTextAlignment(.center)
                    Action(certificates.isEmpty ? tokenText("Прочитать сертификат") : tokenText("Выбрать сертификат"),
                           usb ? "cable.connector" : "wave.3.right") {
                        if certificates.isEmpty { scan() } else { showConfirmation = true }
                    }
                }
            }.padding(.horizontal, 22).padding(.bottom, 16)
        }
    }

    func approval(_ doc: Document) -> some View {
        NavigationStack {
            Form {
                Section {
                    if multiple {
                        FileRows(files: documents)
                    } else {
                        Text(doc.name).bold()
                        LabeledContent(tokenText("Размер"), value: doc.size)
                    }
                    NavigationLink {
                        FormatOptions(format: $format)
                    } label: {
                        LabeledContent(tokenText("Формат подписи"), value: formatName)
                    }
                    LabeledContent(multiple ? tokenText("Обработка файлов") : tokenText("Обработка файла"), value: fastMode ? tokenText("На iPhone") : tokenText("На Рутокене"))
                    LabeledContent(tokenText("Время обработки"), value: duration)
                    LabeledContent(tokenText("Подпись"), value: usb ? tokenText("Рутокен · USB") : tokenText("Рутокен · NFC"))
                } header: {
                    Text(multiple ? SigningFiles.label(documents.count) : tokenText("Файл"))
                } footer: {
                    if let warning {
                        Text(warning)
                    }
                }
                // До PIN показываем данные выбора и фактический срок.
                // Сведения о проверке конкретной подписи появляются вместе
                // с результатом LocalCheck, когда он действительно получен.
                Section(tokenText("Сертификат")) {
                    ForEach(certificates, id: \.der) { cert in
                        Button {
                            chosen = cert
                        } label: {
                            HStack {
                                Image(systemName: chosen === cert ? "checkmark.circle.fill" : "circle")
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(cert.owner).font(.headline).foregroundStyle(.primary)
                                    Text(cert.issuer)
                                    Text("№ \(cert.serial)")
                                    Text(cert.current ? tokenText("До %@", cert.expiresAt.formatted(date: .numeric, time: .shortened)) : tokenText("Вне срока действия"))
                                }.font(.footnote).foregroundStyle(.secondary)
                            }
                        }.disabled(!cert.current)
                    }
                    Button(tokenText("Прочитать другой токен")) {
                        showConfirmation = false
                        chosen = nil
                        certificates = []
                    }
                }
            }
            .navigationTitle(tokenText("Подтверждение")).navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button(tokenText("Отмена")) { showConfirmation = false }.tint(.primary)
                }
                ToolbarItem(placement: .navigationBarTrailing) {
                    // Навигация сама по себе не обращается к токену. В последний
                    // шаг передаём именно выбранного владельца сертификата.
                    NavigationLink {
                        if let chosen {
                            SigningPIN(files: documents, certificate: chosen, usb: usb) { buffer, source in
                                sign(chosen, buffer: buffer, source: source)
                            }
                        }
                    } label: {
                        Text(tokenText("Далее")).fontWeight(.semibold).foregroundStyle(graphite)
                    }
                    // Акцент только на переходе к PIN. Системное оформление
                    // сохраняет отклик на нажатие и состояние без выбора.
                    .buttonStyle(.borderedProminent)
                    .tint(amber)
                    .disabled(chosen == nil)
                }
            }
        }
    }

    func done(_ doc: Document, _ checked: CheckedPair) -> some View {
        // Отправляем именно тот формат, который обнаружен при разборе DER.
        let output: SignatureFormat = checked.report.embeddedContent == nil ? .detached : .attached
        return ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                Image(systemName: checked.report.revoked ? "exclamationmark.triangle" : "checkmark.seal.fill")
                    .font(.system(size: 46)).foregroundStyle(checked.report.revoked ? .red : tokenAccent)
                Text(tokenText("Подпись создана")).font(.largeTitle.bold())
                if checked.report.revoked {
                    Text(tokenText("В цепочке есть отозванный сертификат. Экспорт остановлен."))
                } else {
                    Text(output == .attached ? tokenText("Передайте один файл .sig. Оригинал уже внутри.")
                                             : tokenText("Если у получателя уже есть этот оригинал, достаточно отправить только подпись .sig."))
                }
                VStack(alignment: .leading, spacing: 18) {
                    if output == .detached {
                        info("doc.text", doc.name)
                        Divider()
                    }
                    info("checkmark.seal", doc.name + ".sig")
                    Divider()
                    info("cpu", fastMode ? tokenText("Хеш на iPhone · подпись на Рутокене") : tokenText("Хеш и подпись на Рутокене"))
                }.padding().background(card, in: RoundedRectangle(cornerRadius: 20))
                if !checked.report.revoked {
                    shareActions([(doc, checked.signature)], output: output)
                }
                CheckDetails(report: checked.report, refresh: nil)
            }.padding(24)
        }
    }

    func batchDone(_ rows: [FileResult]) -> some View {
        let ready = rows.compactMap(\.ready)
        return List {
            Section {
                Label(tokenText("Готово к отправке %@ из %@", ready.count, rows.count),
                      systemImage: ready.count == rows.count ? "checkmark.seal.fill" : "exclamationmark.triangle")
                    .font(.headline)
                if !ready.isEmpty {
                    shareActions(ready, output: format)
                }
            } footer: {
                Text(format == .attached
                     ? tokenText("Для каждого готового файла – свой .sig с оригиналом внутри.")
                     : tokenText("Если оригиналы уже есть у получателя, можно отправить только подписи .sig."))
            }
            Section(tokenText("Результаты")) {
                ForEach(rows) { row in
                    if let checked = row.checked {
                        NavigationLink {
                            ScrollView {
                                VStack(alignment: .leading, spacing: 16) {
                                    Text(row.file.name).font(.headline)
                                    if let pair = row.ready {
                                        shareActions([pair], output: format)
                                    }
                                    CheckDetails(report: checked.report, refresh: nil)
                                }.padding()
                            }.navigationTitle(tokenText("Проверка")).navigationBarTitleDisplayMode(.inline)
                        } label: {
                            Label {
                                Text(row.file.name)
                                if checked.report.revoked {
                                    Text(tokenText("Сертификат отозван. Экспорт остановлен.")).foregroundStyle(.red)
                                }
                            } icon: {
                                Image(systemName: checked.report.revoked ? "xmark.circle" : "checkmark.circle.fill")
                                    .foregroundStyle(checked.report.revoked ? Color.red : tokenAccent)
                            }
                        }
                    } else {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(row.file.name).font(.headline)
                            Text(row.issue ?? tokenText("Подпись не получена.")).font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    // Сохранение не открывает сеанс и не повторяет подпись даже при
    // отмене меню отправки или нехватке места на первом экспорте.
    private func shareActions(_ pairs: [(Document, Data)], output: SignatureFormat) -> some View {
        let single = pairs.count == 1
        let main = output == .attached ? tokenText("Сохранить или отправить") :
            (single ? tokenText("Файл и подпись") : tokenText("Файлы и подписи"))
        return VStack(spacing: 8) {
            Action(busy ? tokenText("Готовим файлы…") : main, "square.and.arrow.up") {
                export(pairs, output: output)
            }
            // В присоединённом контейнере оригинал уже внутри. Предлагать
            // «только подпись» там означало бы скрыть от человека передачу файла.
            if output == .detached {
                Button(single ? tokenText("Только подпись .sig") : tokenText("Только подписи .sig")) {
                    export(pairs, output: output, signaturesOnly: true)
                }
                .buttonStyle(.borderless)
                .font(.body.weight(.medium)).frame(minHeight: 44)
            }
        }.disabled(busy)
    }

    private func export(_ pairs: [(Document, Data)], output: SignatureFormat, signaturesOnly: Bool = false) {
        busy = true
        Self.reader.async {
            let result = Result { try Export(verified: pairs, format: output, signaturesOnly: signaturesOnly) }
            DispatchQueue.main.async {
                busy = false
                do { pair = try result.get() } catch { issue = error.localizedDescription }
            }
        }
    }

    private func removeFiles(_ offsets: IndexSet) {
        documents.remove(atOffsets: offsets)
        if documents.isEmpty { reset() }
    }

    func reset() {
        checking = false
        managing = false
        fastMode = true
        format = .detached
        documents = []
        certificates = []
        chosen = nil
        results = []
    }

    func open(_ url: URL) { openFiles([url]) }

    func openFiles(_ urls: [URL]) {
        guard !urls.isEmpty else { return }
        guard !busy, !checking, !managing, !showingHistory, !choosingFormat, !showConfirmation, pair == nil, results.isEmpty else {
            issue = tokenText("Сначала завершите текущую операцию и закройте результат.")
            return
        }
        busy = true
        loading = true
        Self.reader.async {
            let result = Result { try SigningFiles.prepare(urls, read: LocalCheck.bytes) }
            DispatchQueue.main.async {
                busy = false
                loading = false
                do {
                    let files = try result.get()
                    reset()
                    documents = files
                } catch { issue = error.localizedDescription }
            }
        }
    }

    func scan() {
        busy = true
        let wired = usb
        Self.reader.async {
            let result = Result { try Token.read(usb: wired) }
            DispatchQueue.main.async {
                busy = false
                do {
                    certificates = try result.get()
                    chosen = certificates.first(where: { $0.current })
                    showConfirmation = true
                } catch { issue = error.localizedDescription }
            }
        }
    }

    func sign(_ cert: Certificate, buffer: NSMutableData, source: SavedPIN.Source) {
        busy = true
        showConfirmation = false
        // Список, порядок и настройки фиксируем до выхода из окна ввода PIN.
        let files = documents
        let attached = format == .attached
        let work = SigningOperation(buffer: buffer, usb: usb, fastMode: fastMode)
        work.expectedTokenSerial = cert.tokenSerial
        work.usingSavedPIN = source == .biometric
        work.rememberPIN = source == .remember && cert.tokenSerial != nil
        started = ProcessInfo.processInfo.systemUptime
        operation = work
        Self.reader.async {
            let result = Result {
                try SigningJob.run(files, certificate: cert, operation: work, attached: attached)
            }
            let pinStatus = SavedPIN.finish(work)
            // История пополняется только здесь. Просмотр чужой подписи,
            // повторная отправка и открытие оригинала из истории не пишут
            // новых строк. При обрыве учитываем только проверенные ответы.
            let recorded = Result {
                if case .success(let rows) = result {
                    let finished = Date()
                    let entries = rows.compactMap { row -> SignedRecord? in
                        guard let check = row.checked else { return nil }
                        return SignedRecord(signed: row.file, at: check.report.declaredTime ?? finished)
                    }
                    try HistoryStore.local.add(entries)
                }
            }
            DispatchQueue.main.async {
                busy = false
                operation = nil
                if pinStatus != errSecSuccess {
                    issue = tokenText("Не удалось обновить PIN в Связке ключей (код %@). Повторно подписывать документ не нужно.", pinStatus)
                }
                // Сбой записи на телефон не отменяет созданную подпись.
                if case .failure = recorded {
                    issue = tokenText("Результат готов, но сохранить историю не удалось. Повторно подписывать не нужно.")
                }
                do {
                    results = try result.get()
                    // Включаем напоминания только по факту проверенной
                    // подписи этим ключом. В частичном пакете хватит одной.
                    // Это не зависит от доступности закладки или истории.
                    if results.contains(where: { $0.ready != nil }) {
                        reminders.remember(cert)
                    }
                } catch { issue = error.localizedDescription }
            }
        }
    }
}

// Сравниваем и показываем один снимок. Если провайдер заменит оригинал
// во время просмотра, статус всё равно относится к видимым байтам.
// Временный файл Quick Look удаляется вместе с PreviewCopy.
private struct HistoryDocument: View {
    let record: SignedRecord
    @State private var content: (copy: PreviewCopy, match: SignedRecord.Match)?
    @State private var unavailable = false

    @ViewBuilder private func status(_ match: SignedRecord.Match) -> some View {
        switch match {
        case .same:
            Label(tokenText("Файл совпадает с подписанным"), systemImage: "checkmark.circle.fill")
                .foregroundStyle(.green)
        case .changed:
            Label(tokenText("Файл изменён после подписания"), systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            Text(tokenText("Открыта текущая версия файла.")).foregroundStyle(.secondary)
        case .unknown:
            Text(tokenText("Для этой записи сравнение недоступно. Открыта текущая версия."))
                .foregroundStyle(.secondary)
        }
    }

    var body: some View {
        VStack(spacing: 12) {
            Text(record.name).font(.headline).multilineTextAlignment(.center)
            if let content {
                status(content.match).font(.subheadline).multilineTextAlignment(.center)
                if QLPreviewController.canPreview(content.copy.file as NSURL) {
                    SystemPreview(copy: content.copy)
                } else {
                    Spacer()
                    Text(tokenText("Для этого формата нет предпросмотра."))
                    ShareLink(item: content.copy.file) { Label(tokenText("Открыть в другом приложении"), systemImage: "square.and.arrow.up") }
                    Spacer()
                }
            } else if unavailable {
                Spacer()
                Image(systemName: "doc.badge.ellipsis").font(.largeTitle).foregroundStyle(.secondary)
                Text(tokenText("Не удалось открыть файл")).font(.headline)
                Text(tokenText("Проверьте доступ к оригиналу и свободное место на iPhone. В истории нет копии."))
                    .multilineTextAlignment(.center).foregroundStyle(.secondary)
                Spacer()
            } else {
                Spacer()
                ProgressView(tokenText("Открываем файл…"))
                Spacer()
            }
        }
        .padding(.horizontal)
        .navigationTitle(tokenText("Исходный файл")).navigationBarTitleDisplayMode(.inline)
        .task {
            let item = record
            let snapshot = await Task.detached(priority: .userInitiated) { () -> (PreviewCopy, SignedRecord.Match)? in
                do {
                    let bytes = try LocalCheck.bytes(item.location.resolve())
                    let copy = try PreviewCopy(Document(name: item.name, bytes: bytes))
                    return (copy, item.compare(bytes))
                } catch { return nil }
            }.value
            if Task.isCancelled { return }
            content = snapshot
            unavailable = snapshot == nil
        }
    }
}

private struct SigningHistory: View {
    @Environment(\.dismiss) private var dismiss
    @State private var records: [SignedRecord] = []
    @State private var loading = true
    @State private var issue: String?
    @State private var clearing = false

    var body: some View {
        NavigationStack {
            List {
                if let issue {
                    Text(issue).foregroundStyle(.secondary)
                }
                if loading {
                    ProgressView()
                } else if records.isEmpty && issue == nil {
                    VStack(spacing: 12) {
                        Image(systemName: "clock.arrow.circlepath").font(.largeTitle).foregroundStyle(tokenAccent)
                        Text(tokenText("Пока нет записей")).font(.headline)
                        Text(tokenText("Здесь появятся имена файлов и время подписания в этом приложении."))
                            .foregroundStyle(.secondary).multilineTextAlignment(.center)
                    }.padding(.vertical, 30).frame(maxWidth: .infinity).listRowBackground(Color.clear)
                } else if !records.isEmpty {
                    Section {
                        ForEach(records) { record in
                            NavigationLink {
                                HistoryDocument(record: record)
                            } label: {
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(record.name).font(.headline).lineLimit(3).truncationMode(.middle)
                                    Text(record.signedAt.formatted(date: .abbreviated, time: .standard))
                                        .font(.subheadline).foregroundStyle(.secondary)
                                }.padding(.vertical, 4)
                            }
                        }.onDelete { offsets in
                            var remaining = records
                            remaining.remove(atOffsets: offsets)
                            save(remaining)
                        }
                    } footer: {
                        Text(tokenText("Нажмите на запись, чтобы открыть файл и сравнить его с подписанным. В истории нет копий файлов. Смахните влево, чтобы удалить запись."))
                    }
                }
            }
            .navigationTitle(tokenText("История"))
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) { Button(tokenText("Готово")) { dismiss() } }
                if !records.isEmpty && !loading {
                    ToolbarItem(placement: .navigationBarTrailing) {
                        Button(tokenText("Очистить"), role: .destructive) { clearing = true }
                            .confirmationDialog(tokenText("Удалить все записи? Исходные файлы останутся на месте."),
                                                isPresented: $clearing, titleVisibility: .visible) {
                                Button(tokenText("Очистить историю"), role: .destructive) { save([]) }
                            }
                    }
                }
            }
        }
        .onAppear {
            LocalCheck.reader.async {
                let result = Result { try HistoryStore.local.read() }
                DispatchQueue.main.async {
                    loading = false
                    do { records = try result.get() }
                    catch { issue = tokenText("Не удалось прочитать историю. Попробуйте открыть её снова.") }
                }
            }
        }
    }

    private func save(_ remaining: [SignedRecord]) {
        loading = true
        LocalCheck.reader.async {
            let result = Result { try HistoryStore.local.replace(remaining) }
            DispatchQueue.main.async {
                loading = false
                do { try result.get(); records = remaining; issue = nil }
                catch { issue = tokenText("Не удалось удалить записи. История не изменилась.") }
            }
        }
    }
}
