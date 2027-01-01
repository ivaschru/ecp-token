import AppKit
import SwiftUI
import UniformTypeIdentifiers

enum WorkspaceTab: String, CaseIterable {
    case sign = "Подписать", verify = "Проверить", history = "История", device = "Мой Рутокен", settings = "Настройки", help = "Справка"
}

struct Delivery: Identifiable {
    let source: Document
    let signature: Data
    let report: Verification
    var id: UUID { source.id }
}

// Весь доступ к PKCS#11 и общей конфигурации OpenSSL идёт в одной очереди.
// Интерфейс не блокируется даже при медленном хешировании на USB-токене.
enum Work {
    static let queue = DispatchQueue(label: "ru.ravelin-ai.ecptoken.mac.reader", qos: .userInitiated)
    static var folder: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("ru.ravelin-ai.ecptoken.mac", isDirectory: true)
    }
    static let history = HistoryStore(directory: folder.appendingPathComponent("History", isDirectory: true))

    static let trust = Bundle.main.resourceURL!.appendingPathComponent("Trust")
    static let cache = folder.appendingPathComponent("CertificateLists")
    static func check(_ sig: Data, _ data: Data?, expected: Certificate? = nil) throws -> Verification {
        try Verification.check(data, signature: sig, expected: expected,
            trust: trust, cache: cache)
    }

    // При обрыве не повторяем вход по PIN и не подписываем заново.
    // Возвращаем по порядку только проверенные, не отозванные результаты.
    static func sign(_ docs: [Document], _ cert: Certificate, _ op: SigningOperation,
                     _ attached: Bool, source: PINSource) throws -> ([Delivery], [String]) {
        var warnings = [String]()
        // Буфер уже стёрт в Token.m. Решение о сохранении зависит от
        // единственного входа, даже если позже сорвалась подпись файла.
        let attempt = Result { try Token.sign(docs.map(\.bytes), certificate: cert, operation: op) }
        if let note = source.complete(accepted: op.loginSucceeded, rejected: op.pinRejected) {
            warnings.append(note)
        }
        if case .failure(let error) = attempt {
            warnings.insert(error.localizedDescription, at: 0)
            if op.detachedSignatures.isEmpty {
                throw NSError(domain: "Podpis", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: warnings.joined(separator: "\n")
                ])
            }
        }
        var deliveries = [Delivery]()
        for (doc, sig) in zip(docs, op.detachedSignatures) {
            do {
                let content = attached ? try Token.attach(sig, original: doc.bytes) : sig
                let result = try check(content, doc.bytes, expected: cert)
                if result.revoked { warnings.append(doc.name + " – сертификат отозван."); continue }
                deliveries.append(Delivery(source: doc, signature: content, report: result))
            } catch { warnings.append(doc.name + " – " + error.localizedDescription) }
        }
        let when = Date()
        do { try history.add(deliveries.compactMap { SignedRecord(signed: $0.source, at: $0.report.declaredTime ?? when) }) }
        catch { warnings.append("Не удалось записать историю. Подписи можно сохранить.") }
        return (deliveries, warnings)
    }

    // Файлы комплекта записываем в новую папку. Так исходные документы
    // не меняются, даже если получатель выбрал каталог с такими же именами.
    static func export(_ pairs: [Delivery], to directory: URL, includeFiles: Bool) throws -> URL {
        let fm = FileManager.default
        let date = DateFormatter()
        date.dateFormat = "yyyy-MM-dd HH.mm.ss"
        let base = "ЭЦП " + date.string(from: Date())
        var target = directory.appendingPathComponent(base, isDirectory: true)
        // Две выдачи одного пакета за секунду могут совпасть по имени.
        // Решение принимает атомарное создание, не запись в чужую папку.
        var number = 1
        while true {
            do {
                try fm.createDirectory(at: target, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                break
            } catch CocoaError.fileWriteFileExists {
                number += 1
                target = directory.appendingPathComponent(base + " (\(number))", isDirectory: true)
            }
        }
        for pair in pairs {
            let item = target.appendingPathComponent(pair.source.name)
            if includeFiles { try pair.source.bytes.write(to: item, options: .withoutOverwriting) }
            try pair.signature.write(to: item.appendingPathExtension("sig"), options: .withoutOverwriting)
        }
        return target
    }
}

@MainActor
final class Desk: ObservableObject {
    var attemptedRestore = false
    @Published var mcp: MCPService?
    @Published var waitingAgent: MCPSubmission?
    @Published var agentID: UUID?
    @Published var agentResult = false
    var revealRequest: (() -> Void)?
    @Published var tab: WorkspaceTab = .sign
    @Published var files = [Document]()
    @Published var fast = true
    @Published var attached = false
    @Published var certificates = [Certificate]()
    @Published var selected = 0
    @Published var takingPIN = false
    @Published var editingPIN = false
    @Published var changedPIN = false
    @Published var hasSavedPIN = false
    let reminders = CertificateReminders()
    var locked: Bool { busy != nil || takingPIN || editingPIN }
    @Published var originalBytes: Data?
    @Published var historyMatch: [UUID: String] = [:]
    private var incoming = [URL]()
    private var finderTask: Task<Void, Never>?

    // Finder отправляет выбранные документы по одному. Собираем один
    // пакет, не подменяя следующий файл содержимым предыдущего.
    func enqueue(_ url: URL) {
        incoming.append(url)
        finderTask?.cancel()
        finderTask = Task {
            do { try await Task.sleep(for: .milliseconds(150)) } catch { return }
            let urls = incoming
            incoming = []
            openFromFinder(urls)
        }
    }
    // Импорт через Finder не должен сбрасывать результаты предыдущего
    // подписания. Очередь нужна и для одновременного открытия нескольких URL.
    @Published var pending: [URL] = []
    @Published var results = [Delivery]()
    @Published var issue: String?
    @Published var notice: String?
    @Published var busy: String?
    @Published var operation: SigningOperation?
    @Published var token: RutokenInfo?
    @Published var history = [SignedRecord]()
    @Published var signature: Document?
    @Published var verification: Verification?
    @Published var originalName: String?
    @Published var needsFile = false
    @Published var preview: URL?
    private var previewCopy: Export?

    func run<T>(_ title: String, _ work: @escaping () throws -> T, failed: (() -> Void)? = nil, done: @escaping (T) -> Void) {
        busy = title
        notice = nil
        Work.queue.async {
            let result = Result { try work() }
            DispatchQueue.main.async {
                self.busy = nil
                self.operation = nil
                switch result {
                case .success(let value): done(value)
                case .failure(let error):
                    failed?()
                    self.issue = error.localizedDescription.replacingOccurrences(of: "на iPhone", with: "на Mac")
                }
            }
        }
    }

    func openFromFinder(_ urls: [URL]) {
        guard !urls.isEmpty else { return }
        let sign = !urls.contains { $0.pathExtension.lowercased() == "sig" }
        if locked || (sign && (!results.isEmpty || agentID != nil)) { pending.append(contentsOf: urls); return }
        load(urls, signing: sign)
    }

    func choose(sign: Bool) {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.prompt = "Выбрать"
        panel.message = sign ? "Выберите один или несколько исходных файлов" : "Выберите .sig или подпись вместе с оригиналом"
        if panel.runModal() == .OK { load(panel.urls, signing: sign) }
    }

    func load(_ urls: [URL], signing: Bool) {
        // Пока открыт запрос агента, выбор из Finder может ждать, но не
        // должен заменить документы при сохранении адресата подписи.
        if signing && agentID != nil { pending.append(contentsOf: urls); return }
        if signing && urls.contains(where: { $0.pathExtension.lowercased() == "sig" }) {
            // Отдельную подпись или пару сразу отправляем на проверку.
            // Смесь с несвязанными файлами явно отклонит FileSelection.
            load(urls, signing: false)
            return
        }
        if signing {
            run("Открываем файлы…", { try SigningFiles.prepare(urls) { try Data(contentsOf: $0) } }) { list in
                self.resetSign()
                self.files = list
                self.tab = .sign
            }
        } else {
            do {
                let pair = try FileSelection.pair.resolve(urls)
                guard let sig = pair.signature else { issue = "Выберите файл подписи .sig."; return }
                tab = .verify
                verification = nil
                needsFile = false
                originalName = nil
                originalBytes = nil
                signature = nil
                run("Читаем подпись…", {
                    Document(name: sig.lastPathComponent, bytes: try Data(contentsOf: sig))
                }) { value in
                    self.signature = value
                    self.verify(with: pair.source)
                }
            } catch { issue = error.localizedDescription }
        }
    }

    func verify(with original: URL?) {
        guard let signature else { return }
        verification = nil
        needsFile = true
        originalName = nil
        originalBytes = nil
        run("Проверяем подпись…", { () throws -> (Verification?, Data?) in
            let bytes = try original.map { try Data(contentsOf: $0) }
            do { return (try Work.check(signature.bytes, bytes), bytes) }
            catch let e as NSError where e.domain == "Podpis.Verification" && e.code == 2 { return (nil, nil) }
        }) { pair in
            let (value, bytes) = pair
            self.originalBytes = bytes
            self.verification = value
            self.originalName = original?.lastPathComponent
            self.needsFile = value == nil
        }
    }

    @Published var listExpiry: Date?
    @Published var readingLists = false

    // Читаем локальные списки по открытии настроек и после обновления, в той
    // же очереди, что проверяет подписи. Большой список ФНС не блокирует окно.
    func readListDates() {
        readingLists = true
        Work.queue.async {
            let date = Verification.listsValidUntil(trust: Work.trust, cache: Work.cache)
            DispatchQueue.main.async {
                self.listExpiry = date
                self.readingLists = false
            }
        }
    }

    func updateLists() {
        busy = "Обновляем списки отзыва…"
        // Обновление доступно и в настройках. Если в «Проверить» пока
        // выбрана только отдельная .sig без оригинала, отчёта ещё нет.
        // Когда есть готовый отчёт, проверяем ровно те же байты повторно.
        let snapshot = originalBytes, sig = verification == nil ? nil : signature, previous = results
        Task {
            // При сбое второго запроса первый список уже мог измениться.
            defer { if tab == .settings { readListDates() } }
            do {
                try await ListUpdate().fetch()
                run("Повторная проверка…", {
                    let report = try sig.map { try Work.check($0.bytes, snapshot) }
                    let reviewed = try previous.map { pair in
                        Delivery(source: pair.source, signature: pair.signature,
                            report: try Work.check(pair.signature, pair.source.bytes, expected: pair.report.certificate))
                    }
                    return (report, reviewed)
                }) { report, reviewed in
                    self.verification = report
                    self.results = reviewed
                    self.notice = "Списки отзыва обновлены."
                }
            } catch {
                busy = nil
                issue = "Не удалось обновить списки отзыва. " + error.localizedDescription
            }
        }
    }

    func chooseOriginal() {
        let panel = NSOpenPanel()
        panel.message = "Выберите исходный файл"
        if panel.runModal() == .OK, let url = panel.url {
            do { try FileSelection.requireSource(url); verify(with: url) }
            catch { issue = error.localizedDescription }
        }
    }

    func chooseRenamed() {
        let panel = NSOpenPanel()
        panel.message = "Выберите файл подписи, даже если его переименовали"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        verification = nil
        signature = nil
        needsFile = false
        originalName = nil
        originalBytes = nil
        run("Читаем подпись…", {
            Document(name: url.lastPathComponent, bytes: try Data(contentsOf: url))
        }) { value in self.signature = value; self.verify(with: nil) }
    }

    func removeFile(_ file: Document) {
        files.removeAll { $0.id == file.id }
        if files.isEmpty { resetSign() }
    }

    func removeRecord(_ row: SignedRecord) {
        // UUID создаётся при чтении списка и в файле не хранится. Меняем
        // снимок экрана, так как чтение заново создаст уже другие UUID.
        let next = history.filter { $0.id != row.id }
        run("Обновляем историю…", { try Work.history.replace(next) }) { _ in
            self.history = next
            self.historyMatch.removeValue(forKey: row.id)
        }
    }

    func resetSign() {
        if let id = agentID {
            mcp?.inbox.decline(id)
            agentID = nil
            removePreview()
        }
        agentResult = false
        files = []
        certificates = []
        results = []
        fast = true
        attached = false
        selected = 0
        notice = nil
    }

    func read() {
        let request = agentID
        certificates = []
        selected = 0
        run("Читаем сертификаты…", { try Token.read(usb: true) }) { list in
            guard request == self.agentID else { return }
            self.certificates = list
            self.selected = list.firstIndex(where: { $0.current }) ?? 0
        }
    }

    func inspect(forChange: Bool = false) {
        changedPIN = false
        token = nil
        run("Читаем сведения…", {
            let info = try Token.info(usb: true)
            return (info, TouchPIN.contains(info.serial))
        }) { info, saved in
            self.hasSavedPIN = saved
            self.token = info
            self.editingPIN = forChange && info.userMayChange && info.remaining > 0
        }
    }

    func changePIN(_ old: NSMutableData, new: NSMutableData, expected: RutokenInfo) {
        // Не показываем старое число попыток после операции. Даже если
        // запись не подтверждена, вход мог изменить этот счётчик.
        editingPIN = false
        token = nil
        run("Меняем PIN пользователя. Не отключайте Рутокен…", {
            // Даже при потере ответа на запись сохранённый PIN мог устареть.
            // Удаление выполняется после команды и не препятствует смене PIN.
            let result = Result { try Token.changePIN(old, replacement: new, expected: expected, usb: true) }
            let cleared = Result { try TouchPIN.forget(expected.serial) }
            try result.get()
            return (try? cleared.get()) != nil
        }) { cleared in
            self.hasSavedPIN = !cleared
            if !cleared {
                self.issue = "PIN на Рутокене изменён. Не удалось удалить прежний PIN с Mac. Перед использованием Touch ID забудьте его в разделе «Мой Рутокен»."
            }
            self.changedPIN = true
        }
    }

    func forgetPIN(_ serial: String) {
        run("Удаляем PIN с этого Mac…", { try TouchPIN.forget(serial) }) { _ in
            self.hasSavedPIN = false
            self.notice = "Сохранённый PIN удалён с Mac. PIN на Рутокене не изменился."
        }
    }

    func sign(_ buffer: NSMutableData, source: PINSource) {
        takingPIN = false
        // Сертификат и байты зафиксированы до первой команды. В Token.m
        // проверяется DER на подключённом устройстве до передачи PIN.
        let op = SigningOperation(buffer: buffer, usb: true, fastMode: fast)
        let docs = files, cert = certificates[selected], embed = attached
        // Переход в signing происходит исключительно отсюда, после
        // нажатия «Подписать» и ввода PIN или успешного Touch ID.
        let request = agentID
        if let request, mcp?.inbox.begin(request, documents: docs, attached: embed) != true {
            buffer.resetBytes(in: NSRange(location: 0, length: buffer.length))
            buffer.length = 0
            issue = "Состав заявки изменился. Подпись не создана."
            return
        }
        op.expectedTokenSerial = source.expectedSerial
        operation = op
        run("Подписываем…", {
            defer {
                if let serial = source.expectedSerial {
                    let saved = TouchPIN.contains(serial)
                    DispatchQueue.main.async {
                        if self.token?.serial == serial { self.hasSavedPIN = saved }
                    }
                }
            }
            return try Work.sign(docs, cert, op, embed, source: source)
        }, failed: {
            if let request, request == self.agentID {
                self.mcp?.inbox.complete(request, verified: [])
                self.resetSign()
            }
        }) { outcome in
            if let request, request == self.agentID {
                self.mcp?.inbox.complete(request, verified: outcome.0)
                self.agentID = nil
                self.agentResult = !outcome.0.isEmpty
                if outcome.0.isEmpty { self.resetSign() }
            }
            self.results = outcome.0
            if !outcome.0.isEmpty { self.reminders.remember(cert) }
            self.certificates = []
            if !outcome.1.isEmpty { self.issue = outcome.1.joined(separator: "\n") }
        }
    }

    func save(_ items: [Delivery], includeFiles: Bool) {
        if !includeFiles && items.count == 1, let first = items.first {
            saveAs(first.signature, name: first.source.name + ".sig")
            return
        }
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.prompt = "Сохранить"
        panel.message = "В выбранном месте будет создана отдельная папка"
        guard panel.runModal() == .OK, let folder = panel.url else { return }
        run("Сохраняем файлы…", { try Work.export(items, to: folder, includeFiles: includeFiles) }) {
            NSWorkspace.shared.activateFileViewerSelecting([$0])
        }
    }

    func saveAs(_ data: Data, name: String) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        run("Сохраняем файл…", { try data.write(to: url, options: .atomic) }) {
            NSWorkspace.shared.activateFileViewerSelecting([url])
        }
    }

    func refreshHistory(clear: Bool = false) {
        run("Читаем историю…", {
            if clear { try Work.history.replace([]) }
            return try Work.history.read()
        }) {
            self.history = $0
            self.historyMatch = [:]
        }
    }

    func openRecord(_ rec: SignedRecord) {
        run("Сверяем исходник…", {
            let bytes = try Data(contentsOf: rec.location.resolve())
            return (Document(name: rec.name, bytes: bytes), rec.compare(bytes))
        }) { file, match in
            switch match {
            case .same: self.notice = "Файл совпадает с подписанной версией."
            case .changed: self.notice = "Файл изменился после подписания. Доступна текущая версия."
            case .unknown: self.notice = "В записи нет контрольной суммы."
            }
            self.historyMatch[rec.id] = self.notice
            self.notice = nil
            self.show(file)
        }
    }

    // Quick Look читает копию именно тех байтов, что уйдут на подпись.
    // Не открываем оригинал по изменяемому пути для предпросмотра.
    func show(_ file: Document) {
        removePreview()
        do {
            let copy = try Export(extracted: file)
            previewCopy = copy
            preview = copy.files.first
        } catch { issue = error.localizedDescription }
    }

    func removePreview() {
        if let folder = previewCopy?.folder { try? FileManager.default.removeItem(at: folder) }
        previewCopy = nil
    }
}
