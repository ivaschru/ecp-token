import SwiftUI

// Для входа и смены PIN используем одну кодировку и длину в байтах.
// Не добавляем C-терминатор. Мост очистит переданный ему изменяемый
// буфер. Строки полей не передаём в фоновые замыкания и не сохраняем.
func pinBuffer(_ pin: String) -> NSMutableData {
    let buffer = NSMutableData()
    pin.utf8CString.withUnsafeBytes { bytes in
        if let start = bytes.baseAddress { buffer.append(start, length: bytes.count - 1) }
    }
    return buffer
}

#if TOKEN_BENCHMARK
// Единственное место, откуда запускаются служебные замеры. В обычной
// сборке этот код отсутствует. Прогнозы не зависят от файлов диагностики.
private struct TimingReport: Decodable {
    let usb: Bool
    let samples: [Sample]

    struct Sample: Decodable {
        let iphone: Bool
        let bytes: Int
        let seconds: Double
        let ok: Bool
        let error: String

        var label: String {
            let mode = iphone ? "iPhone" : "Рутокен"
            let volume = bytes >= 1024 * 1024 ? "\(bytes / 1024 / 1024) МиБ" : "\(bytes / 1024) КиБ"
            return "\(mode) · \(volume)"
        }

        var detail: String {
            guard ok && seconds > 0 else { return error.isEmpty ? "Время не определено" : error }
            let rate = Double(bytes) / 1024 / seconds
            let speed = rate >= 1024 ? String(format: "%.2f МиБ/с", rate / 1024) : String(format: "%.2f КиБ/с", rate)
            return String(format: "%.3f с", seconds) + " · " + speed
        }
    }

    static func url(usb: Bool) -> URL {
        // Отчёты USB и NFC не перезаписывают друг друга. В каждом есть только
        // замеры одного запуска, без имени владельца, номера устройства и файлов.
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(usb ? "ecp-speed-13-usb.json" : "ecp-speed-13-nfc.json")
    }

    static func previous(usb: Bool) -> TimingReport? {
        guard let data = try? Data(contentsOf: url(usb: usb)) else { return nil }
        return try? JSONDecoder().decode(Self.self, from: data)
    }
}
#endif

struct TokenSettings: View {
    #if TOKEN_BENCHMARK
    @State private var timing = false
    @State private var report: TimingReport?

    private var speedSection: some View {
        Section {
            Button(action: measure) {
                Label("Измерить скорость", systemImage: "speedometer")
                    .font(.headline).frame(maxWidth: .infinity)
            }
            if let report, report.usb == usb {
                ForEach(report.samples.indices, id: \.self) { i in
                    let sample = report.samples[i]
                    VStack(alignment: .leading, spacing: 5) {
                        Text(sample.label).font(.subheadline.bold())
                        Text(sample.detail).font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
                    }
                }
            }
        } header: {
            Text(usb ? "Замер по USB" : "Замер по NFC")
        } footer: {
            Text("За одно подключение сравним обработку на iPhone и Рутокене. Используются служебные данные. Документы и PIN не нужны. На телефоне сохранится только последний отчёт для каждого подключения.")
        }
    }

    private func measure() {
        let wired = usb
        timing = true
        busy = true
        changed = false
        info = nil
        // Тот же последовательный исполнитель, что у подписи. Никаких
        // автоматических замеров при входе на экран и повторов при ошибке.
        LocalCheck.reader.async {
            let result = Result { () throws -> TimingReport in
                let payload = try Token.measureHash(usb: wired)
                let decoded = try JSONDecoder().decode(TimingReport.self, from: payload)
                try payload.write(to: TimingReport.url(usb: wired), options: [.atomic, .completeFileProtection])
                return decoded
            }
            DispatchQueue.main.async {
                timing = false
                busy = false
                do { report = try result.get() } catch { issue = error.localizedDescription }
            }
        }
    }
    #endif

    private var busyTitle: String {
        #if TOKEN_BENCHMARK
        if timing { return "Измеряем скорость обработки" }
        #endif
        return editing ? tokenText("Меняем PIN пользователя") : tokenText("Читаем сведения")
    }


    @Binding var usb: Bool
    @Binding var busy: Bool
    @Binding var issue: String?
    @Environment(\.scenePhase) private var phase
    @State private var info: RutokenInfo?
    @State private var editing = false
    @State private var current = ""
    @State private var replacement = ""
    @State private var repeated = ""
    @State private var changed = false
    @State private var savedSerials: [String] = []

    #if DEBUG
    // Файлы создаёт только мост Token.m. Здесь открываем два известных
    // пути, не просматривая документы, сертификаты и другие файлы кэша.
    @State private var reports: [String] = []
    @State private var showReports = false
    private var reportFiles: [URL] {
        let cache = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        return ["pin-change.txt", "pin-read.txt"].map { cache.appendingPathComponent($0) }
    }

    private func refreshReports() {
        reports = reportFiles.compactMap { try? String(contentsOf: $0, encoding: .utf8) }
    }

    private var diagnostics: some View {
        Section {
            DisclosureGroup(isExpanded: $showReports) {
                if reports.isEmpty {
                    Text("Отчётов пока нет. Нажмите «Прочитать сведения». Вводить PIN не нужно.")
                        .font(.subheadline)
                } else {
                    ForEach(reports, id: \.self) { report in
                        Text(report).font(.footnote.monospaced()).textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Button("Удалить отчёты", role: .destructive) {
                        for url in reportFiles { try? FileManager.default.removeItem(at: url) }
                        refreshReports()
                        if !reports.isEmpty { issue = "Не удалось удалить все отчёты." }
                    }
                }
            } label: {
                Label("Диагностика PIN", systemImage: "stethoscope")
            }
        } footer: {
            Text("На этом iPhone сохраняются только последние отчёты о чтении и смене PIN. В них нет самих кодов PIN и серийного номера. Отчёты никуда не отправляются автоматически.")
        }
    }
    #endif

    var body: some View {
        Form {
            Section {
                Picker(tokenText("Подключение"), selection: $usb) {
                    Label("NFC", systemImage: "wave.3.right").tag(false)
                    Label("USB", systemImage: "cable.connector").tag(true)
                }.pickerStyle(.segmented)
                .onChange(of: usb) { _ in reset() }
            } footer: {
                if !busy && info == nil {
                    Text(usb ? tokenText("Подключите Рутокен к iPhone. Для чтения сведений PIN не нужен.")
                             : tokenText("Нажмите кнопку и приложите Рутокен к верхнему краю iPhone. PIN для чтения не нужен."))
                }
            }
            if busy {
                Section {
                    HStack(spacing: 12) {
                        ProgressView()
                        Text(busyTitle)
                    }
                    Text(usb ? tokenText("Не отключайте Рутокен до завершения операции.")
                             : tokenText("Держите Рутокен у верхнего края iPhone до завершения операции."))
                        .font(.footnote).foregroundStyle(.secondary)
                }
            } else {
                if !editing && !savedSerials.isEmpty {
                    Section(tokenText("Сохранённые PIN")) {
                        ForEach(savedSerials, id: \.self) { serial in
                            LabeledContent(serial) {
                                Button(tokenText("Удалить PIN"), role: .destructive) {
                                    if SavedPIN.forget(serial) { savedSerials.removeAll { $0 == serial } }
                                    else { issue = tokenText("Не удалось удалить сохранённый PIN.") }
                                }
                            }
                        }
                    }
                }
                if changed {
                    Section {
                        Label(tokenText("PIN пользователя изменён"), systemImage: "checkmark.circle.fill")
                            .font(.headline).foregroundStyle(tokenAccent)
                        Text(tokenText("Для следующей подписи используйте новый PIN.")).font(.subheadline)
                    }
                }
                if let info { details(info) }
                if !editing {
                    Section {
                        Button(action: read) {
                            Label(info == nil ? tokenText("Прочитать сведения") : tokenText("Обновить сведения"),
                                  systemImage: info == nil ? (usb ? "cable.connector" : "wave.3.right") : "arrow.clockwise")
                                .font(.headline).frame(maxWidth: .infinity)
                        }
                    }
                    // Список общий для USB и NFC, доступен без подключения и PIN.
                    UsedCertificatesSection()
                    #if TOKEN_BENCHMARK
                    speedSection
                    #endif
                    #if DEBUG
                    diagnostics
                    #endif
                }
            }
        }
        .disabled(busy)
        #if TOKEN_BENCHMARK
        .onAppear { report = TimingReport.previous(usb: usb) }
        .onChange(of: usb) { report = TimingReport.previous(usb: $0) }
        #endif
        #if DEBUG
        .onAppear { refreshReports() }
        #endif
        .scrollDismissesKeyboard(.interactively)
        .onAppear { savedSerials = SavedPIN.vault.serials() }
        .onDisappear { clearFields() }
        .onChange(of: phase) { value in
            if value == .background && !busy { clearFields() }
        }
        #if DEBUG && targetEnvironment(simulator)
        .onAppear {
            if CommandLine.arguments.contains("-diagnostics") { showReports = true }
            if CommandLine.arguments.contains("-testForm") {
                info = RutokenInfo.fixture()
                editing = true
            }
        }
        #endif
    }

    @ViewBuilder private func details(_ token: RutokenInfo) -> some View {
        Section(tokenText("Устройство")) {
            LabeledContent(tokenText("Модель"), value: token.model)
            LabeledContent(tokenText("Серийный номер")) { Text(token.serial).font(.footnote.monospaced()) }
            LabeledContent(tokenText("Прошивка"), value: token.firmware)
        }
        Section {
            LabeledContent(tokenText("Осталось попыток")) {
                Text(tokenText("%@ из %@", token.remaining, token.maximum)).bold().monospacedDigit()
                    .foregroundStyle(token.remaining > 1 ? tokenAccent : Color.red)
            }
            if token.remaining == 0 {
                Label(tokenText("PIN заблокирован. Обратитесь к администратору."), systemImage: "lock.fill")
                    .foregroundStyle(.red)
            } else if !token.userMayChange {
                Text(tokenText("Настройки Рутокена запрещают пользователю менять PIN."))
            } else {
                if token.remaining == 1 {
                    Text(tokenText("Последняя попытка. Ошибка заблокирует PIN.")).foregroundStyle(.red)
                }
                if !editing {
                    Button(tokenText("Изменить PIN пользователя")) { editing = true }
                }
            }
        } header: { Text(tokenText("PIN пользователя")) }
        if editing { fields(token) }
    }

    private func fieldsPolicy(_ token: RutokenInfo) -> PINFields {
        PINFields(minimumBytes: token.minimumBytes, maximumBytes: token.maximumBytes,
                  current: current, replacement: replacement, repeated: repeated)
    }

    @ViewBuilder private func fields(_ token: RutokenInfo) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 5) {
                Text(fieldsPolicy(token).lengthTitle()).font(.subheadline.bold())
                Text(token.pinGuidance).font(.subheadline).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            SecureField(tokenText("Текущий PIN"), text: $current)
            SecureField(tokenText("Новый PIN"), text: $replacement)
            SecureField(tokenText("Повторите новый PIN"), text: $repeated)
        } header: { Text(tokenText("Смена PIN")) } footer: {
            if let warning = fieldsPolicy(token).hint() { Text(warning).foregroundStyle(.red) }
        }
        .autocorrectionDisabled().textInputAutocapitalization(.never)
        Section {
            Button(tokenText("Сменить PIN на Рутокене")) { change(token) }
                .disabled(current.isEmpty || replacement.isEmpty || repeated.isEmpty || fieldsPolicy(token).hint() != nil)
            Button(tokenText("Отмена")) { clearFields() }
        } footer: {
            if savedSerials.contains(token.serial) {
                Text(tokenText("Перед сменой PIN сохранённая копия будет удалена с iPhone."))
            }
            Text(usb ? tokenText("Кнопка изменит PIN на подключённом Рутокене. Не отключайте его.")
                     : tokenText("Для изменения PIN после нажатия приложите тот же Рутокен ещё раз."))
        }
    }

    private func clearFields() {
        current = ""
        replacement = ""
        repeated = ""
        editing = false
    }

    private func reset() {
        clearFields()
        changed = false
        info = nil
    }

    private func read() {
        reset()
        busy = true
        let wired = usb
        LocalCheck.reader.async {
            let result = Result { try Token.info(usb: wired) }
            DispatchQueue.main.async {
                busy = false
                #if DEBUG
                refreshReports()
                #endif
                do {
                    info = try result.get()
                    // Адресный поиск позволяет удалить PIN старой сборки,
                    // даже если iOS не перечислила защищённые записи.
                    savedSerials = SavedPIN.vault.serials(including: info?.serial)
                } catch { issue = error.localizedDescription }
            }
        }
    }

    private func change(_ expected: RutokenInfo) {
        let old = pinBuffer(current)
        let new = pinBuffer(replacement)
        current = ""
        replacement = ""
        repeated = ""
        busy = true
        let wired = usb
        LocalCheck.reader.async {
            // При обрыве после C_SetPIN нельзя узнать, какой PIN действителен.
            // Удаляем старую запись до команды, чтобы он не тратил попытки.
            guard SavedPIN.forget(expected.serial) else {
                // Команда не отправлена, поэтому буферы до моста не дойдут.
                for bytes in [old, new] { bytes.resetBytes(in: NSRange(location: 0, length: bytes.length)) }
                DispatchQueue.main.async {
                    busy = false
                    issue = tokenText("Не удалось удалить сохранённый PIN.")
                }
                return
            }
            let result = Result { try Token.changePIN(old, replacement: new, expected: expected, usb: wired) }
            DispatchQueue.main.async {
                // После команды прежний счётчик уже нельзя показывать как
                // актуальный. Снова читаем его лишь по действию владельца.
                reset()
                busy = false
                #if DEBUG
                refreshReports()
                #endif
                savedSerials = SavedPIN.vault.serials()
                do { try result.get(); changed = true } catch { issue = error.localizedDescription }
            }
        }
    }
}
