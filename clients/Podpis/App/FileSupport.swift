import Foundation
import CryptoKit

// Локализуем фразы до передачи в SwiftUI, системные уведомления и NSError.
// Подставляем имена и числа только как строки. Так символы % в имени файла
// не станут частью формата. Для тестов без ресурсов остаётся исходный текст.
func tokenText(_ key: String, _ values: CustomStringConvertible...) -> String {
    let template = NSLocalizedString(key, comment: "")
    if values.isEmpty { return template }
    return String(format: template, arguments: values.map(\.description))
}

// Для просмотра, подписи и экспорта существует один неизменяемый снимок.
// Возможность отрисовать содержимое не участвует в решении, можно ли его подписать.
struct Document: Identifiable {
    let id = UUID()
    let name: String
    let bytes: Data
    // Есть только у исходника из «Файлов». Для экспорта и проверки
    // всегда используем фиксированные bytes, не перечитываем этот адрес.
    var original: URL? = nil

    var size: String {
        ByteCountFormatter.string(fromByteCount: Int64(bytes.count), countStyle: .file)
    }
}

// В имени контейнера оставляем исходное расширение для удобства
// получателя. CMS защищает байты, но имя .sig можно изменить при пересылке.
enum SignatureFormat: CaseIterable {
    case detached, attached

    var countLabel: String { self == .attached ? tokenText("Один файл") : tokenText("Два файла") }
    var title: String { self == .attached ? tokenText("Присоединённая подпись") : tokenText("Отсоединённая подпись") }
    var explanation: String {
        self == .attached ? tokenText("Один файл .sig с оригиналом внутри.")
                          : tokenText("Два файла – оригинал и отдельная подпись .sig.")
    }
}

extension Document {
    func embeddedFile(_ content: Data) -> Document {
        // Имя берём только из локального имени файла, не из полей чужого
        // контейнера. После снятия .sig может получиться пустое имя, . или ..
        let leaf = (name as NSString).lastPathComponent
        let base = leaf.lowercased().hasSuffix(".sig") ? String(leaf.dropLast(4)) : ""
        let safeName = ["", ".", ".."].contains(base) ? tokenText("Документ") : base
        return Document(name: safeName, bytes: content)
    }
}

// Отдельное место для каждой отправки исключает смешивание одноимённых
// документов. Защищённые временные файлы удаляются после закрытия меню.
struct Export: Identifiable {
    let id = UUID()
    let folder: URL
    let files: [URL]
    static var root: URL { FileManager.default.temporaryDirectory.appendingPathComponent("PodpisPairs") }

    init(_ document: Document, _ signature: Data, format: SignatureFormat = .detached) throws {
        let signed = (document.name + ".sig", signature)
        try self.init(items: format == .attached ? [signed] : [(document.name, document.bytes), signed])
    }

    init(extracted document: Document) throws {
        try self.init(items: [(document.name, document.bytes)])
    }

    private init(items: [(String, Data)]) throws {
        let directory = Self.root.appendingPathComponent(id.uuidString)
        folder = directory
        files = items.map { directory.appendingPathComponent($0.0) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        do {
            // В режиме одного файла распакованный оригинал даже временно
            // не пишется в каталог отправки. Он доступен отдельным действием.
            for (url, item) in zip(files, items) {
                try item.1.write(to: url, options: [.atomic, .completeFileProtection])
            }
        } catch {
            try? FileManager.default.removeItem(at: folder)
            throw error
        }
    }
}

// .sig предназначен только для проверки. Единое правило действует при
// выборе исходника в приложении и при открытии из «Файлов». Содержимое
// подписи и её связь с исходником всегда проверяет CMS_verify.
enum FileSelection {
    case pair, source, signature

    private static func isSignature(_ url: URL) -> Bool {
        url.lastPathComponent.lowercased().hasSuffix(".sig")
    }

    static func requireSource(_ url: URL) throws {
        if isSignature(url) {
            throw NSError(domain: "Podpis", code: 4, userInfo: [NSLocalizedDescriptionKey:
                tokenText("Файл .sig – это подпись. Выберите исходный файл или откройте «Проверить подпись».")])
        }
    }

    func resolve(_ urls: [URL]) throws -> (source: URL?, signature: URL?) {
        if urls.count == 1 {
            let item = urls[0]
            if self == .signature || (self == .pair && Self.isSignature(item)) { return (nil, item) }
            try Self.requireSource(item)
            return (item, nil)
        }
        if self == .pair && urls.count == 2 {
            let first = Self.isSignature(urls[0])
            if first != Self.isSignature(urls[1]) {
                return first ? (urls[1], urls[0]) : (urls[0], urls[1])
            }
        }
        throw NSError(domain: "Podpis", code: 4, userInfo: [NSLocalizedDescriptionKey:
            tokenText("Выберите один .sig или оригинал и его .sig. Переименованную подпись можно указать отдельно.")])
    }
}

// Основание – два разовых отчёта сборки 13 на iPhone 15 Pro от 26.12.2026
// (sources/measurements-13). Общие коэффициенты для всех установок. Время в
// секундах включает инициализацию и обработку данных в digestPDF. Ожидание
// токена, чтение сертификата, PIN, подпись, проверка и экспорт не входят.
enum FileTiming {
    static func estimate(bytes: Int, usb: Bool, onPhone: Bool, count: Int = 1) -> TimeInterval {
        let kib = Double(bytes) / 1024
        // C_DigestInit выполняется заново для каждого документа, даже пустого.
        let starts = Double(count)
        // Наклон прямой через две точки даёт секунды на КиБ. В расчёте
        // на iPhone малый и большой буферы – 1 и 8 МиБ, на токене – 8 и 32 КиБ.
        // У USB на токене экстраполяция к нулю дала отрицательную задержку,
        // поэтому здесь берём среднюю скорость длинной пробы без смещения.
        switch (onPhone, usb) {
        case (true, true):   return starts * 0.01031141 + kib * 0.000007170294
        case (true, false):  return starts * 0.05969136 + kib * 0.000007538545
        case (false, true):  return kib * 0.13236882
        case (false, false): return starts * 0.16395543 + kib * 0.46758975
        }
    }

    // Время сеанса включает и другие операции. Ориентир Apple для Core NFC
    // https://developer.apple.com/videos/play/wwdc2020/10209/ – до 60 секунд.
    // Это повод предупредить, без запрета или автоматической смены режима.
    static func nfcWarning(bytes: Int, usb: Bool, onPhone: Bool, count: Int = 1) -> String? {
        guard !usb, estimate(bytes: bytes, usb: false, onPhone: onPhone, count: count) >= 60 else { return nil }
        return onPhone
            ? tokenText("Сеанс NFC может закончиться до подписания. Для такого файла лучше подключить Рутокен по USB.")
            : tokenText("Сеанс NFC может закончиться до подписания. Выберите «На iPhone» или подключите Рутокен по USB.")
    }

    static func forecast(bytes: Int, usb: Bool, onPhone: Bool, count: Int = 1) -> String {
        let time = estimate(bytes: bytes, usb: usb, onPhone: onPhone, count: count)
        return time < 1 ? approximate(time) : "≈ " + approximate(time)
    }

    // Во время самой подписи по USB уточняем остаток по уже переданным
    // блокам этого файла. Дополнительных обращений к устройству нет.
    static func remaining(total: Int, done: Int, elapsed: TimeInterval) -> TimeInterval? {
        guard done > 0, done < total, elapsed > 0 else { return nil }
        return elapsed * Double(total - done) / Double(done)
    }

    static func approximate(_ seconds: TimeInterval) -> String {
        if seconds < 1 { return tokenText("меньше секунды") }
        if seconds < 60 { return tokenText("%@ с", Int(seconds.rounded())) }
        let minutes = Int((seconds / 60).rounded())
        if minutes < 60 { return tokenText("%@ мин", minutes) }
        let hours = minutes / 60, rest = minutes % 60
        return rest == 0 ? tokenText("%@ ч", hours) : tokenText("%@ ч %@ мин", hours, rest)
    }
}

// Список исходников и их порядок одинаковы на всех шагах. Имя в экспорте
// определяем до подтверждения. На файловой системе без учёта регистра
// поставщики из двух папок могут дать «А.pdf» и «а.pdf» в одном выборе.
enum SigningFiles {
    static func label(_ count: Int) -> String {
        // В английском единственное число применяется только к одному
        // файлу, в русском и украинском учитывается также последняя цифра.
        if Bundle.main.preferredLocalizations.first == "en-GB" && count != 1 {
            return tokenText("%@ файлов", count)
        }
        if (11...14).contains(count % 100) { return tokenText("%@ файлов", count) }
        switch count % 10 {
        case 1: return tokenText("%@ файл", count)
        case 2...4: return tokenText("%@ файла", count)
        default: return tokenText("%@ файлов", count)
        }
    }

    static func prepare(_ urls: [URL], read: (URL) throws -> Data) throws -> [Document] {
        // Выбор подписи среди оригиналов останавливает импорт всего списка,
        // чтобы не получилось незаметно подписать только часть выбранного.
        for url in urls { try FileSelection.requireSource(url) }
        var used = Set<String>()
        return try urls.map { url in
            var name = url.lastPathComponent
            var number = 1
            while !used.insert(name.lowercased()).inserted {
                number += 1
                name = url.deletingPathExtension().lastPathComponent + " (\(number))"
                if !url.pathExtension.isEmpty { name += "." + url.pathExtension }
            }
            do {
                let bytes = try read(url)
                return Document(name: name, bytes: urls.count == 1 ? bytes : try snapshot(bytes), original: url)
            } catch {
                throw NSError(domain: "Podpis", code: 4, userInfo: [NSLocalizedDescriptionKey:
                    tokenText("Не удалось открыть «%@». ", url.lastPathComponent) + error.localizedDescription])
            }
        }
    }

    // В большом наборе не держим все файлы одновременно в оперативной памяти.
    // Отображаем только собственный снимок, иначе провайдер мог бы изменить
    // байты после просмотра. Система удерживает содержимое удалённого файла
    // до освобождения отображения. Для пустого файла отображать нечего.
    static func snapshot(_ bytes: Data) throws -> Data {
        if bytes.isEmpty { return bytes }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try bytes.write(to: url, options: [.atomic, .completeFileProtection])
        defer { try? FileManager.default.removeItem(at: url) }
        return try Data(contentsOf: url, options: .alwaysMapped)
    }
}

extension Export {
    // Здесь уже нет незавершённых, непроверенных и отозванных результатов.
    // Сохраняем пары рядом. В присоединённом формате выдаём по одному .sig.
    init(verified: [(Document, Data)], format: SignatureFormat, signaturesOnly: Bool = false) throws {
        var items: [(String, Data)] = []
        for (doc, signature) in verified {
            // Для отправки одних подписей даже временно не экспортируем
            // исходники. Подпись остаётся побайтно той же, что прошла проверку.
            if format == .detached && !signaturesOnly { items.append((doc.name, doc.bytes)) }
            items.append((doc.name + ".sig", signature))
        }
        try self.init(items: items)
    }
}

// Ссылка на исходник из «Файлов». Сама строка пути не продлевает права
// провайдера после перезапуска, поэтому сохраняем минимальную закладку iOS.
// Если провайдер не выдаёт закладку, остаётся только исходный адрес.
// Перечислять родительскую папку или искать одноимённый документ не нужно.
enum OriginalLocation: Codable {
    case bookmark(Data)
    case address(URL)

    init(url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        if let data = try? url.bookmarkData(options: .minimalBookmark,
                                            includingResourceValuesForKeys: nil, relativeTo: nil) {
            self = .bookmark(data)
        } else {
            self = .address(url)
        }
    }

    func resolve() throws -> URL {
        switch self {
        case .address(let url): return url
        case .bookmark(let data):
            var stale = false
            // Даже устаревшая закладка может вернуть доступный адрес.
            // Проверку доступа выполняем при открытии, без запуска диалога.
            return try URL(resolvingBookmarkData: data, options: .withoutUI,
                           relativeTo: nil, bookmarkDataIsStale: &stale)
        }
    }
}

// Для старых записей контрольной суммы нет. Никогда не заполняем её
// задним числом из текущего файла, который мог измениться после подписи.
struct SignedRecord: Codable, Identifiable {
    let id = UUID()
    let name: String
    let location: OriginalLocation
    let signedAt: Date
    let sha256: Data?
    private enum CodingKeys: String, CodingKey { case name, location, signedAt, sha256 }

    init?(signed document: Document, at date: Date) {
        guard let original = document.original else { return nil }
        name = document.name
        location = OriginalLocation(url: original)
        signedAt = date
        // В обоих форматах берём байты исходника, уже проверенные вместе
        // с подписью. Этот SHA-256 не участвует в создании подписи ГОСТ.
        sha256 = Data(SHA256.hash(data: document.bytes))
    }

    enum Match { case same, changed, unknown }
    func compare(_ bytes: Data) -> Match {
        guard let sha256 else { return .unknown }
        return sha256 == Data(SHA256.hash(data: bytes)) ? .same : .changed
    }
}

// Разные каталоги позволяют независимо очищать историю документов и
// отменять уведомления. Сохраняем путь и формат списка старых сборок.
typealias HistoryStore = ProtectedList<SignedRecord>
extension ProtectedList where Item == SignedRecord {
    static var local: Self { local("SigningHistory") }
    func add(_ records: [SignedRecord]) throws {
        if records.isEmpty { return }
        try replace(records + read())
    }
}

struct ProtectedList<Item: Codable> {
    let directory: URL
    static func local(_ folderName: String) -> Self {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return Self(directory: base.appendingPathComponent(folderName, isDirectory: true))
    }
    private var file: URL { directory.appendingPathComponent("records.plist") }

    // У каждого файла один владелец. Историю меняет очередь LocalCheck,
    // список сертификатов – CertificateReminders на MainActor. Повреждение
    // при чтении не должно приводить к замене старого списка пустым.
    func read() throws -> [Item] {
        do { return try PropertyListDecoder().decode([Item].self, from: Data(contentsOf: file)) }
        catch CocoaError.fileReadNoSuchFile { return [] }
    }

    func replace(_ records: [Item]) throws {
        if records.isEmpty {
            // Удаляется только список. Адреса из записей при этом не открываем.
            do { try FileManager.default.removeItem(at: file) }
            catch CocoaError.fileNoSuchFile { return }
            return
        }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        var folder = directory
        var flags = URLResourceValues()
        flags.isExcludedFromBackup = true
        try folder.setResourceValues(flags)
        let data = try PropertyListEncoder().encode(records)
        try data.write(to: file, options: [.atomic, .completeFileProtection])
    }
}

// Состояние только на время расчёта подсказки. PIN не попадает
// в историю, файлы настроек или данные сертификатов.
struct PINFields {
    let minimumBytes, maximumBytes: UInt
    let current, replacement, repeated: String

    // Сравниваем байты UTF-8. У визуально одинаковых символов могут
    // различаться байты, которые библиотека передаст устройству.
    func hint() -> String? {
        let length = UInt(replacement.utf8.count)
        if length > 0 && length < minimumBytes { return tokenText("PIN слишком короткий. Добавьте ещё символы.") }
        if length > maximumBytes { return tokenText("PIN слишком длинный. Уберите несколько символов.") }
        if !current.isEmpty && current.utf8.elementsEqual(replacement.utf8) {
            return tokenText("Укажите PIN, который отличается от текущего.")
        }
        if !repeated.isEmpty && !repeated.utf8.elementsEqual(replacement.utf8) {
            return tokenText("Новые PIN не совпадают.")
        }
        return nil
    }

    // Латиница A–Z, цифры и обычные знаки занимают ровно одну позицию
    // в лимите UTF-8. Для прочих алфавитов не подменяем длину количеством
    // видимых символов. У русских букв по две позиции, а при смешанном
    // вводе показываем результат для текущего кода без ручного пересчёта.
    func lengthTitle() -> String {
        let min = minimumBytes, max = maximumBytes
        if replacement.utf8.allSatisfy({ $0 < 128 }) {
            return tokenText("От %@ до %@ символов", min, max)
        }
        if replacement.unicodeScalars.allSatisfy({ (0x410...0x44F).contains($0.value) ||
            $0.value == 0x401 || $0.value == 0x451 }) {
            return tokenText("От %@ до %@ русских букв", (min + 1) / 2, max / 2)
        }
        let size = UInt(replacement.utf8.count)
        return size >= min && size <= max ? tokenText("Длина PIN подходит") : tokenText("Проверьте длину PIN")
    }

    var ready: Bool {
        !current.isEmpty && !replacement.isEmpty && !repeated.isEmpty && hint() == nil
    }
}
