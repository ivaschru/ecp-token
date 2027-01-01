import SwiftUI
import UniformTypeIdentifiers

// Не разносить подпись и результат по разным очередям. При экспорте доступны
// ровно те байты, которые сверили с выбранным сертификатом и файлом.
struct CheckedPair {
    let signature: Data
    let report: Verification
}

enum LocalCheck {
    #if PODPIS_MAC
    // Списки отзыва устанавливаем в ту же папку и в той же очереди,
    // в которой их будет читать проверка macOS.
    static let reader = Work.queue
    static let trust = Work.trust
    static let cache = Work.cache
    #else
    static let reader = DispatchQueue(label: "ru.ravelin-ai.PodpisNFC.reader", qos: .userInitiated)
    static let trust = Bundle.main.bundleURL.appendingPathComponent("Trust", isDirectory: true)
    static let cache = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("CertificateLists", isDirectory: true)

    #endif

    // Этот метод не инициирует сетевых запросов. Вызов происходит после
    // закрытия сеанса токена или после чтения выбранной пользователем пары.
    static func run(pdf: Data?, signature: Data, expected: Certificate? = nil) throws -> CheckedPair {
        let report = try Verification.check(pdf, signature: signature, expected: expected,
                                            trust: trust, cache: cache)
        return CheckedPair(signature: signature, report: report)
    }

    static func bytes(_ url: URL) throws -> Data {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        return try Data(contentsOf: url)
    }
}

// Обновление запускается только отдельной кнопкой. У загрузчика нет параметров
// документа или сертификата. Все пользователи запрашивают два одинаковых
// открытых списка. Не доверяем ссылкам из .sig, редиректам и HTTP-ответу
// самому по себе. Проверка подписи УЦ выполняется до атомарной записи в кэш.
final class ListUpdate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func fetch() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.urlCache = nil
        config.urlCredentialStorage = nil
        let session = URLSession(configuration: config, delegate: self, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let sources = [
            ("root", "http://crl.gosuslugi.ru/cdp/guc2022.crl"),
            ("fns", "http://pki.tax.gov.ru/cdp/aeec619ebfcd5254b7ebb5c5b2842e161bb21f4c.crl")
        ]
        for (issuer, address) in sources {
            let (file, response) = try await session.download(from: URL(string: address)!)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else {
                throw URLError(.badServerResponse)
            }
            let data = try Data(contentsOf: file)
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                LocalCheck.reader.async {
                    do {
                        try Verification.install(data, issuer: issuer, trust: LocalCheck.trust,
                                                 cache: LocalCheck.cache)
                        continuation.resume()
                    } catch { continuation.resume(throwing: error) }
                }
            }
        }
    }
}

#if os(iOS)
struct CheckDetails: View {
    let report: Verification
    let refresh: (() -> Void)?
    private var cert: Certificate { report.certificate }

    private func field(_ label: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.subheadline.weight(.medium)).textSelection(.enabled)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 15) {
            Label(tokenText("Подпись соответствует файлу"), systemImage: "checkmark.circle.fill")
                .font(.headline).foregroundStyle(tokenAccent)
            // Совпадение подписи не доказывает доверие к имени владельца.
            // Выводим ограничение до имени, не прячем его внизу экрана.
            if report.revoked {
                Label(tokenText("В цепочке есть отозванный сертификат"), systemImage: "xmark.octagon.fill")
                    .foregroundStyle(.red)
            } else if !cert.current {
                Label(tokenText("Сертификат вне срока действия"), systemImage: "clock.badge.exclamationmark")
            } else if !report.chainValid {
                Label(tokenText("Цепочка не подтверждена. Доверие к владельцу и отзыв не проверены."),
                      systemImage: "exclamationmark.triangle")
            } else {
                TimelineView(.periodic(from: .now, by: 60)) { tick in
                    if report.listsChecked, let until = report.listsUntil, until > tick.date {
                        Label(tokenText("Цепочка проверена, отзыв не обнаружен"), systemImage: "checkmark.shield")
                    } else {
                        Label(tokenText("Цепочка проверена. Статус отзыва неизвестен."), systemImage: "exclamationmark.triangle")
                    }
                }
            }
            Divider()
            field(tokenText("Владелец сертификата"), cert.owner)
            if !cert.person.isEmpty && cert.person != cert.owner {
                field(tokenText("Подписант"), cert.person)
            }
            field(tokenText("Кем выдан"), cert.issuer)
            field(tokenText("Срок действия, UTC"), cert.validFrom + " – " + cert.expires)
            if let time = report.declaredTime {
                field(tokenText("Время по данным подписанта"), time.formatted(date: .abbreviated, time: .standard))
            }
            DisclosureGroup(tokenText("Номер сертификата")) {
                Text(cert.serial).font(.caption.monospaced()).textSelection(.enabled)
            }.font(.subheadline)
            if report.chainValid && !report.revoked {
                Divider()
                Text(tokenText("УЦ ФНС России → Минцифры России")).font(.subheadline.bold())
                TimelineView(.periodic(from: .now, by: 60)) { time in
                    if report.listsChecked, let until = report.listsUntil,
                       until > time.date, let date = report.listDate {
                        Text(tokenText("Список ФНС от %@. Данные действуют до %@.", date.formatted(date: .numeric, time: .shortened), until.formatted(date: .numeric, time: .shortened)))
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Label(tokenText("Отзыв не проверен. Обновите списки."), systemImage: "exclamationmark.triangle")
                    }
                }
                if let refresh {
                    Button(action: refresh) {
                        Label(tokenText("Обновить списки отзыва"), systemImage: "arrow.clockwise")
                    }.font(.subheadline.bold())
                    Text(tokenText("Загрузятся открытые списки ФНС и Минцифры. Оба файла останутся на iPhone."))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }.font(.subheadline).padding(20).background(card, in: RoundedRectangle(cornerRadius: 20))
        Text(tokenText("Техническая проверка на текущую дату. Статус УКЭП и точное время подписания не подтверждены."))
            .font(.footnote).foregroundStyle(.secondary)
    }
}

// Проверяем один контейнер либо пару, в том числе из разных папок.
// Вложение никогда не становится входом следующей проверки.
// Смена любого входа немедленно убирает предыдущий ответ. При неверной паре
// сохраняем оба выбора, чтобы можно было заменить только один из них.
struct VerificationView: View {
    @Binding var busy: Bool
    @Binding var issue: String?
    @State private var selection = FileSelection.pair
    @State private var importing = false
    @State private var source: Document?
    @State private var sig: Document?
    @State private var report: Verification?
    @State private var mismatch: String?
    @State private var embedded: Document?
    @State private var extracted: Export?
    @State private var needsSource = false
    @State private var showPreview = false
    @State private var updating = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                if report == nil && mismatch == nil {
                    Text(tokenText("Проверить подпись")).font(.largeTitle.bold())
                    Text(tokenText("Выберите .sig. Если оригинал хранится отдельно, можно выбрать оба файла сразу."))
                        .foregroundStyle(.secondary)
                }
                VStack(spacing: 16) {
                    pick(embedded == nil ? tokenText("Подпись .sig") : tokenText("Присоединённая подпись"), "checkmark.seal", sig, .signature)
                    Divider()
                    if let embedded {
                        HStack(spacing: 14) {
                            Image(systemName: "doc.text").font(.title2).foregroundStyle(tokenAccent).frame(width: 26)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(tokenText("Вложенный файл · ") + embedded.size).font(.caption).foregroundStyle(.secondary)
                                Text(embedded.name).font(.headline).lineLimit(2).truncationMode(.middle)
                            }
                            Spacer()
                        }
                    } else {
                        pick(tokenText("Исходный файл"), "doc.text", source, .source)
                    }
                }.padding(20).background(card, in: RoundedRectangle(cornerRadius: 20))
                if let embedded {
                    HStack {
                        Button(tokenText("Посмотреть")) { showPreview = true }
                        Spacer()
                        Button(tokenText("Сохранить оригинал")) {
                            do { extracted = try Export(extracted: embedded) }
                            catch { issue = error.localizedDescription }
                        }
                    }.font(.subheadline.bold())
                    Text(tokenText("Имя взято из названия .sig. Подпись защищает содержимое файла."))
                        .font(.footnote).foregroundStyle(.secondary)
                } else if source != nil {
                    Button(tokenText("Посмотреть файл")) { showPreview = true }
                }
                if busy {
                    ProgressView(updating ? tokenText("Обновляем списки…") : tokenText("Проверяем файлы…"))
                        .frame(maxWidth: .infinity).padding()
                } else if let report {
                    CheckDetails(report: report) { check(refresh: true) }
                    Action(tokenText("Проверить другую подпись"), "folder") { choose(.pair) }
                } else {
                    if let mismatch {
                        Label(mismatch, systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.red).padding(16)
                            .background(card, in: RoundedRectangle(cornerRadius: 16))
                    }
                    if needsSource {
                        Text(tokenText("Это отсоединённая подпись. Для проверки нужен оригинал."))
                        Action(tokenText("Выбрать оригинал"), "doc") { choose(.source) }
                    } else if source != nil && sig == nil {
                        Action(tokenText("Выбрать подпись"), "signature") { choose(.signature) }
                    } else {
                        Action(tokenText("Выбрать файлы"), "folder") { choose(.pair) }
                    }
                    Text(tokenText("ГОСТ 2012/256 · одна подпись CAdES-BES. Проверка выполняется на устройстве без токена и PIN."))
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }.padding(22).disabled(busy)
        }
        .sheet(isPresented: $showPreview) {
            NavigationStack {
                if let file = embedded ?? source {
                    FilePreview(file: file).id(file.id)
                        .navigationTitle(tokenText("Просмотр")).navigationBarTitleDisplayMode(.inline)
                        .toolbar { Button(tokenText("Готово")) { showPreview = false } }
                }
            }
        }
        .sheet(item: $extracted, onDismiss: { try? FileManager.default.removeItem(at: Export.root) }) {
            Share(files: $0.files)
        }
        .fileImporter(isPresented: $importing,
                      allowedContentTypes: [.data],
                      allowsMultipleSelection: selection == .pair) { result in
            do { load(try result.get()) } catch { issue = error.localizedDescription }
        }
        #if DEBUG && targetEnvironment(simulator)
        .onAppear {
            // Автотест на одноразовом симуляторе. В сборках на телефон этого
            // кода нет, файл и подпись никогда не входят в ресурсы приложения.
            if CommandLine.arguments.contains("-checkFixture"), source == nil, sig == nil {
                let dir = FileManager.default.temporaryDirectory
                let args = CommandLine.arguments
                let name = args.firstIndex(of: "-sourceName").flatMap { $0 + 1 < args.count ? args[$0+1] : nil } ?? "Test.pdf"
                let inputs = args.contains("-singleFixture") ? [name + ".sig"] : [name, name + ".sig"]
                load(inputs.map { dir.appendingPathComponent($0) })
            }
        }
        #endif
    }

    private func pick(_ label: String, _ icon: String, _ file: Document?, _ mode: FileSelection) -> some View {
        Button { choose(mode) } label: {
            HStack(spacing: 14) {
                Image(systemName: icon).font(.title2).frame(width: 26)
                VStack(alignment: .leading, spacing: 4) {
                    Text(label).font(.caption).foregroundStyle(Color(uiColor: .secondaryLabel))
                    Text(file?.name ?? tokenText("Выбрать файл")).font(.headline)
                        .lineLimit(2).truncationMode(.middle).multilineTextAlignment(.leading)
                }
                Spacer()
                Image(systemName: file == nil ? "plus.circle" : "arrow.triangle.2.circlepath")
            }
        }
    }

    private func choose(_ mode: FileSelection) {
        selection = mode
        importing = true
    }

    private func load(_ urls: [URL]) {
        let mode = selection
        guard !urls.isEmpty else { return }
        let roles: (source: URL?, signature: URL?)
        do { roles = try mode.resolve(urls) }
        catch { issue = error.localizedDescription; return }
        busy = true
        report = nil
        embedded = nil
        needsSource = false
        mismatch = nil
        LocalCheck.reader.async {
            let result = Result {
                func read(_ url: URL) throws -> Document {
                    Document(name: url.lastPathComponent, bytes: try LocalCheck.bytes(url))
                }
                return (try roles.source.map(read), try roles.signature.map(read))
            }
            DispatchQueue.main.async {
                busy = false
                do {
                    let (doc, signature) = try result.get()
                    if mode == .pair || mode == .source { source = doc }
                    if mode == .pair || mode == .signature { sig = signature }
                    #if DEBUG && targetEnvironment(simulator)
                    check(refresh: CommandLine.arguments.contains("-refreshLists"))
                    #else
                    check(refresh: false)
                    #endif
                } catch { issue = error.localizedDescription }
            }
        }
    }

    private func check(refresh: Bool) {
        // Одиночный .sig может быть самодостаточным. Только разбор CMS
        // определяет, нужен ли ещё исходный файл.
        guard let sig else { return }
        let original = source
        busy = true
        updating = refresh
        Task { @MainActor in
            if refresh {
                do { try await ListUpdate().fetch() }
                catch { issue = tokenText("Обновление не завершено. ") + error.localizedDescription }
            }
            LocalCheck.reader.async {
                let result = Result { try LocalCheck.run(pdf: original?.bytes, signature: sig.bytes) }
                DispatchQueue.main.async {
                    busy = false
                    updating = false
                    do {
                        let verified = try result.get().report
                        report = verified
                        if let bytes = verified.embeddedContent {
                            embedded = sig.embeddedFile(bytes)
                            // Внешняя копия, если она была, уже сверена.
                            // При смене .sig не подставляем её автоматически.
                            source = nil
                        }
                    } catch {
                        report = nil
                        embedded = nil
                        let error = error as NSError
                        if error.domain == "Podpis.Verification" && error.code == 2 {
                            needsSource = true
                        } else {
                            mismatch = error.localizedDescription
                        }
                    }
                }
            }
        }
    }
}

#endif
