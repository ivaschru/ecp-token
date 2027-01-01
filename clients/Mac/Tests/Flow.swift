import Foundation

// Консольный сценарий для Mac. Не создаём Desk, чтобы тесту не требовались
// NSApplication, уведомления, доступ к Рутокену или данные пользователя.
@main
struct Flow {
    @MainActor
    static func main() async throws {
        checkSidebar()
        checkFields()
        let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
        let sources = ["first", "second"].map { root.appendingPathComponent($0 + "/sample.txt") }
        let docs = try SigningFiles.prepare(sources) { try Data(contentsOf: $0) }
        precondition(docs.map(\.name) == ["sample.txt", "sample (2).txt"])
        let pairs = try Work.queue.sync {
            let detached = try verify(sources, docs, attached: false)
            let attached = try verify(sources, docs, attached: true)
            for (single, container) in zip(detached, attached) {
                precondition(single.report.certificate.der == container.report.certificate.der)
            }
            print("Work.check. Обе формы ГОСТ, подмена исходника и сертификата, отсутствие оригинала.")
            try export(detached, in: root.appendingPathComponent("pairs"), originals: true)
            try export(detached, in: root.appendingPathComponent("signatures"), originals: false)
            try export(attached, in: root.appendingPathComponent("containers"), originals: false)
            print("Work.export. Два одноимённых файла, комплекты, отдельные подписи и контейнеры с исходниками.")
            return (detached, attached)
        }
        try await MCPFlow().check(pairs.0, pairs.1)
    }

    // Границы выбраны для теста, интерфейс получает реальные значения из SDK.
    // Проверяем именно готовность формы, никаких команд PKCS#11 здесь нет.
    static func checkFields() {
        func fields(_ new: String, _ repeated: String? = nil, current: String = "Sample0") -> PINFields {
            PINFields(minimumBytes: 6, maximumBytes: 9, current: current,
                      replacement: new, repeated: repeated ?? new)
        }
        let short = fields("Short")
        precondition(!short.ready && short.hint() != nil)
        precondition(!fields("Sample0").ready && !fields("Sample1", "Sample2").ready)
        precondition(!fields("Sample1", "").ready && !fields("Sample1", current: "").ready)
        precondition(fields("abcdef").ready && fields("abcdefghi").ready && !fields("abcdefghij").ready)
        precondition(fields("abcdef").lengthTitle() == "От 6 до 9 символов")

        // В кириллице 3 и 4 буквы укладываются в 6…9 байтов, 2 и 5 выходят за пределы.
        precondition(!fields("Ёж").ready && fields("Ёжик").ready && !fields("Ёжики").ready)
        precondition(fields("Кот").ready && fields("Кот").lengthTitle() == "От 3 до 4 русских букв")
        // Swift считает оба представления ё равными. На устройстве решают
        // фактические байты, поэтому повторное поле должно совпадать побайтно.
        let composed = "дём"
        let decomposed = "де\u{0308}м"
        precondition(composed == decomposed && !composed.utf8.elementsEqual(decomposed.utf8))
        let different = fields(decomposed, composed)
        precondition(!different.ready && different.hint() == "Новые PIN не совпадают.")
        precondition(fields(decomposed, current: composed).ready)
        print("PINFields. Длина, повтор, совпадение с текущим PIN, кириллица и разные представления UTF-8.")
    }

    // Два самоподписанных тестовых сертификата позволяют отделить
    // соответствие подписи данным от наличия доверия к её издателю.
    static func verify(_ sources: [URL], _ docs: [Document], attached: Bool) throws -> [Delivery] {
        let pairs = try zip(sources, docs).map { url, doc in
            let sigURL = url.appendingPathExtension(attached ? "attached.sig" : "sig")
            let signature = try Data(contentsOf: sigURL)
            let report = try Work.check(signature, attached ? nil : doc.bytes)
            precondition(!report.chainValid && !report.revoked)
            precondition(report.embeddedContent == (attached ? doc.bytes : nil))
            if !attached {
                // Отдельный код позволяет предложить оригинал, сохранив выбор .sig.
                try expectFailure(code: 2) { try Work.check(signature, nil) }
            }
            return Delivery(source: doc, signature: signature, report: report)
        }
        let first = pairs[0], second = pairs[1]
        precondition(first.report.certificate.der != second.report.certificate.der)
        try expectFailure(code: 1) { try Work.check(first.signature, second.source.bytes) }
        try expectFailure(code: 1) {
            try Work.check(first.signature, first.source.bytes, expected: second.report.certificate)
        }
        return pairs
    }

    static func expectFailure(code: Int, _ verify: () throws -> Verification) throws {
        do {
            _ = try verify()
            preconditionFailure("Проверка ошибочно приняла тестовые данные")
        } catch let error as NSError where error.domain == "Podpis.Verification" && error.code == code {
            return
        }
    }

    // Каждый вид выгрузки направляем в отдельную папку, чтобы результат
    // не зависел от совпадения времени двух вызовов с точностью до секунды.
    // Сверяем весь список и содержимое. В режиме «Только подписи» оригинал
    // не должен оказаться в каталоге даже под другим именем.
    static func export(_ pairs: [Delivery], in directory: URL, originals: Bool) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: false)
        let result = try Work.export(pairs, to: directory, includeFiles: originals)
        var expected: [String: Data] = [:]
        for pair in pairs {
            if originals { expected[pair.source.name] = pair.source.bytes }
            expected[pair.source.name + ".sig"] = pair.signature
        }
        let names = try fm.contentsOfDirectory(atPath: result.path)
        precondition(Set(names) == Set(expected.keys))
        for (name, value) in expected {
            let exported = try Data(contentsOf: result.appendingPathComponent(name))
            precondition(exported == value)
        }
    }
}
