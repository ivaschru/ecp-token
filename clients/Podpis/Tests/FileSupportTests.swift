import Foundation

// Выполняется в отдельном временном каталоге на Mac. Исходники и подписи
// синтетические. Проверяем сохранение байтов и выбор ролей независимо от UI.
@main
struct FileSupportTests {
    static func main() throws {
        // Реальные контрольные точки сборки 13, без устройства, таймеров
        // и личных данных. Проверяем выбор коэффициентов и единицы измерения.
        for (onPhone, usb, size, seconds) in [
            (true, true, 8388608, 0.06905046), (true, false, 8388608, 0.12144713),
            (false, true, 32768, 4.23580225), (false, false, 32768, 15.12682738)
        ] {
            let time = FileTiming.estimate(bytes: size, usb: usb, onPhone: onPhone)
            precondition(abs(time - seconds) < 0.00001)
        }
        // iOS показывает размер в десятичных МБ. Прогноз берём по байтам
        // документа, без округления исходного объёма и без размера контейнера.
        for usb in [true, false] {
            precondition(FileTiming.forecast(bytes: 15_000_000, usb: usb, onPhone: true) == "меньше секунды")
            precondition(FileTiming.forecast(bytes: 0, usb: usb, onPhone: false) == "меньше секунды")
        }
        precondition(FileTiming.forecast(bytes: 15_000_000, usb: true, onPhone: false) == "≈ 32 мин")
        precondition(FileTiming.forecast(bytes: 15_000_000, usb: false, onPhone: false) == "≈ 1 ч 54 мин")
        // Предупреждение зависит от оценки для конкретного режима,
        // без произвольного порога на размер и без блокировки файла.
        precondition(FileTiming.nfcWarning(bytes: 32_768, usb: false, onPhone: false) == nil)
        precondition(FileTiming.nfcWarning(bytes: 15_000_000, usb: false, onPhone: false) != nil)
        precondition(FileTiming.nfcWarning(bytes: 15_000_000, usb: true, onPhone: false) == nil)
        precondition(FileTiming.nfcWarning(bytes: 15_000_000, usb: false, onPhone: true) == nil)
        // Остаток оценивается по подтверждённым байтам без времени поиска токена.
        let left = FileTiming.remaining(total: 10000, done: 200, elapsed: 50)
        precondition(left == 2450 && FileTiming.approximate(left!) == "41 мин")
        precondition(FileTiming.remaining(total: 10000, done: 0, elapsed: 5) == nil)
        precondition(FileTiming.remaining(total: 10000, done: 10000, elapsed: 5) == nil)
        precondition(FileTiming.approximate(3900) == "1 ч 5 мин")
        precondition(FileTiming.approximate(0.01) == "меньше секунды")
// Два провайдера могут предоставить одноимённые документы. Для
        // каждой пары имя уникально до подписания, в том числе в разном регистре.
        let urls = ["/one/Акт.pdf", "/two/Акт.PDF", "/a/пустой", "/b/пустой"].map { URL(fileURLWithPath: $0) }
        let originals = try SigningFiles.prepare(urls) { url in
            url.pathExtension.isEmpty ? Data() : Data(url.path.utf8)
        }
        precondition(originals.map(\.name) == ["Акт.pdf", "Акт (2).PDF", "пустой", "пустой (2)"])
        let ready = originals.enumerated().map { ($0.element, Data([UInt8($0.offset)])) }
        for format in SignatureFormat.allCases {
            let exported = try Export(verified: ready, format: format)
            defer { try? FileManager.default.removeItem(at: exported.folder) }
            let n = format == .attached ? 1 : 2
            precondition(exported.files.count == originals.count * n)
            for (i, item) in ready.enumerated() {
                let url = exported.files[(i+1)*n-1]
                let sig = try Data(contentsOf: url)
                precondition(url.lastPathComponent == item.0.name + ".sig" && sig == item.1)
                if n == 2 {
                    let file = try Data(contentsOf: exported.files[i*n])
                    precondition(file == (i < 2 ? Data(urls[i].path.utf8) : Data()))
                }
            }
        }
// Второй вариант экспорта не создаёт копии исходников даже в
        // каталоге отправки и не меняет байты выбранных подписей.
        for list in [Array(ready.prefix(1)), ready] {
            let only = try Export(verified: list, format: .detached, signaturesOnly: true)
            defer { try? FileManager.default.removeItem(at: only.folder) }
            let listing = try FileManager.default.contentsOfDirectory(atPath: only.folder.path)
            precondition(listing.count == list.count && only.files.count == list.count)
            for (file, item) in zip(only.files, list) {
                let content = try Data(contentsOf: file)
                precondition(file.lastPathComponent == item.0.name + ".sig" && content == item.1)
            }
        }
        // Читаем с диска заново, чтобы не спутать запись истории с памятью
        // одного процесса. Реальных файлов пользователя в тесте нет.
        let historyRoot = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let store = HistoryStore(directory: historyRoot)
        defer { try? FileManager.default.removeItem(at: historyRoot) }
        let source = FileManager.default.temporaryDirectory.appendingPathComponent("Доходы.pdf")
        let marker = Data("содержимое только в исходнике".utf8)
        try marker.write(to: source)
        let initial = try store.read()
        precondition(initial.isEmpty)
        let selected = try SigningFiles.prepare([source], read: { try Data(contentsOf: $0) })
        let date = Date(timeIntervalSince1970: 1750487801)
        let entry = SignedRecord(signed: selected[0], at: date)!
        try store.add([entry])
        try store.add([entry, entry])
        let loaded = try HistoryStore(directory: historyRoot).read()
        precondition(loaded.count == 3 && loaded[0].name == "Доходы.pdf" && loaded[0].signedAt == date)
        let storedFiles = try FileManager.default.contentsOfDirectory(at: historyRoot, includingPropertiesForKeys: nil)
        precondition(storedFiles.count == 1)
        let history = try Data(contentsOf: storedFiles[0])
        let plist = try PropertyListSerialization.propertyList(from: history, format: nil) as! [[String:Any]]
        precondition(history.range(of: marker) == nil)
        precondition(Set(plist[0].keys) == ["name", "location", "signedAt", "sha256"])
        precondition(loaded[0].sha256?.count == 32 && loaded[0].compare(marker) == .same)
        // Формат записи до сборки 19. Восстановление не объявляет
        // найденный сегодня документ тем, который когда-то подписали.
        var old = plist[0]
        old.removeValue(forKey: "sha256")
        let bytes = try PropertyListSerialization.data(fromPropertyList: old, format: .binary, options: 0)
        let legacy = try PropertyListDecoder().decode(SignedRecord.self, from: bytes)
        precondition(legacy.compare(marker) == .unknown)
        precondition(loaded[0].compare(Data()) == .changed)
        var oneByte = marker
        oneByte[0] ^= 1
        precondition(loaded[0].compare(oneByte) == .changed)
        let address = try loaded[0].location.resolve()
        let current = try Data(contentsOf: address)
        precondition(current == marker)
        let changed = Data("другая версия".utf8)
        try changed.write(to: source)
        let updated = try Data(contentsOf: loaded[0].location.resolve())
        precondition(updated == changed && loaded[0].compare(updated) == .changed)
        let other = SignedRecord(signed: Document(name: entry.name, bytes: updated, original: address), at: date)!
        precondition(other.compare(updated) == .same && other.compare(marker) == .changed)
        try testExpiryNotices()
        try store.replace(Array(loaded.dropFirst()))
        let two = try store.read()
        precondition(two.count == 2)
        try store.replace([])
        let none = try store.read()
        let originalBytes = try Data(contentsOf: source)
        precondition(none.isEmpty && originalBytes == changed)
        try store.add([entry])
        try FileManager.default.removeItem(at: source)
        let missing = try store.read()
        let available = try? missing[0].location.resolve().checkResourceIsReachable()
        precondition(missing.count == 1 && available != true)
        print("Экспорт .sig без оригиналов. История после перезапуска, изменённый и удалённый оригинал, очистка без удаления файлов.")
        var reads = 0
        let bad = try? SigningFiles.prepare(urls + [URL(fileURLWithPath: "/bad.SIG")]) { _ in
            reads += 1
            return Data()
        }
        precondition(bad == nil && reads == 0)
        let mapped = try SigningFiles.snapshot(Data(repeating: 63, count: 500000))
        precondition(mapped.last == 63 && mapped.count == 500000)
        precondition(SigningFiles.label(22) == "22 файла" && SigningFiles.label(11) == "11 файлов")
        let each = FileTiming.estimate(bytes: 32_768, usb: false, onPhone: false)
        let all = FileTiming.estimate(bytes: 4 * 32_768, usb: false, onPhone: false, count: 4)
        precondition(abs(all - 4 * each) < 0.00001)
        precondition(FileTiming.nfcWarning(bytes: 4 * 32_768, usb: false, onPhone: false, count: 4) != nil)
        print("Пакет. Уникальные имена, запрет .sig, два формата экспорта, общая оценка времени.")
        let payload = Data([0, 0xff, 42, 0x0a, 0])
        let signature = Data([1, 2, 3])
        for name in ["Отчёт.docx", "данные.XML", "пакет.zip", "фото.jpg", "без расширения",
                     "binary.notarealtype", "пустой", "a.pdf"] {
            let bytes = name == "пустой" ? Data() : payload
            let files = try Export(Document(name: name, bytes: bytes), signature)
            defer { try? FileManager.default.removeItem(at: files.folder) }
            precondition(files.files.count == 2)
            let one = try Export(Document(name: name, bytes: bytes), signature, format: .attached)
            defer { try? FileManager.default.removeItem(at: one.folder) }
            let contents = try FileManager.default.contentsOfDirectory(atPath: one.folder.path)
            let containerBytes = try Data(contentsOf: one.files[0])
            precondition(one.files.count == 1 && contents == [name + ".sig"] && containerBytes == signature)
            let recovered = Document(name: name + ".SIG", bytes: signature).embeddedFile(bytes)
            let saved = try Export(extracted: recovered)
            defer { try? FileManager.default.removeItem(at: saved.folder) }
            let readBack = try Data(contentsOf: saved.files[0])
            precondition(saved.files.count == 1 && saved.files[0].lastPathComponent == name && readBack == bytes)
            let original = files.files[0], detached = files.files[1]
            precondition(original.lastPathComponent == name && detached.lastPathComponent == name + ".sig")
            let raw = try Data(contentsOf: original)
            let sig = try Data(contentsOf: detached)
            precondition(raw == bytes && sig == signature)
            for order in [[original, detached], [detached, original]] {
                let pair = try FileSelection.pair.resolve(order)
                precondition(pair.source == original && pair.signature == detached)
            }
            let explicit = try FileSelection.source.resolve([original])
            precondition(explicit.source == original && explicit.signature == nil)
        }
        for name in [".sig", "..SIG", "...sig", "renamed"] {
            precondition(Document(name: name, bytes: signature).embeddedFile(payload).name == "Документ")
        }
        let signatures = ["a.sig", "b.SIG", ".sig", "a.SiG"].map { URL(fileURLWithPath: $0) }
        for sig in signatures {
            let source = try? FileSelection.source.resolve([sig])
            let check = try FileSelection.pair.resolve([sig])
            precondition(source == nil && check.source == nil && check.signature == sig)
        }
        let bothSignatures = try? FileSelection.pair.resolve(Array(signatures.prefix(2)))
        precondition(bothSignatures == nil)
        let names = ["first", "second"].map { URL(fileURLWithPath: $0) }
        let ambiguous = try? FileSelection.pair.resolve(names)
        precondition(ambiguous == nil)
        let renamed = try FileSelection.signature.resolve([names[1]])
        precondition(renamed.signature == names[1] && renamed.source == nil)
        print("Произвольные файлы. По умолчанию два файла. Проверены контейнер и извлечение. Проверены обе роли и порядок выбора.")
    }
}
