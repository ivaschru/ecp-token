import SwiftUI
import PDFKit

// Тёмный текст на жёлтой кнопке читается и в ночном режиме. Для обычных
// ссылок используется отдельный AccentColor с двумя вариантами контраста.
let tokenAccent = Color("AccentColor")
let graphite = Color(red: 0.12, green: 0.11, blue: 0.16)
let amber = Color(red: 1.0, green: 0.72, blue: 0.07)

struct TokenButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .foregroundStyle(graphite)
            .padding(.horizontal, 16)
            .padding(.vertical, 16)
            .frame(maxWidth: .infinity, minHeight: 58)
            .background(
                LinearGradient(colors: [Color(red: 1, green: 0.80, blue: 0.17), amber],
                               startPoint: .topLeading, endPoint: .bottomTrailing),
                in: RoundedRectangle(cornerRadius: 20, style: .continuous)
            )
            .opacity(enabled ? (configuration.isPressed ? 0.82 : 1) : 0.46)
            .contentShape(Rectangle())
    }
}

// Экран только передаёт намерение владельцу SigningView. Доступ к файлам,
// чтение токена и подтверждение операции по-прежнему разделены в этом владельце.
struct TokenHome: View {
    let busy: Bool
    let chooseFile: () -> Void
    let verify: () -> Void
    let manage: () -> Void
    let history: () -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var showHelp = false

    private var header: some View {
        HStack(spacing: 12) {
            Image("BrandTile").resizable().frame(width: 46, height: 46)
                .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
                .accessibilityHidden(true)
            Text("ЭЦП Токен").font(.title.bold()).accessibilityAddTraits(.isHeader)
            Spacer(minLength: 4)
            Button { showHelp = true } label: {
                Image(systemName: "questionmark").font(.title3.weight(.semibold))
                    .foregroundStyle(.primary)
                    .frame(width: 44, height: 44)
                    .background(card, in: Circle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(tokenText("Как пользоваться приложением"))
        }
    }

    private func option(_ title: String, subtitle: String, symbol: String,
                        action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 13) {
                Image(systemName: symbol).font(.title2.weight(.medium))
                    .foregroundStyle(tokenAccent)
                    .frame(width: 44, height: 44)
                    .background(amber.opacity(0.14), in: RoundedRectangle(cornerRadius: 14))
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.headline)
                    Text(subtitle).font(.subheadline).foregroundStyle(.secondary)
                }
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 2)
                Image(systemName: "chevron.right").font(.footnote.bold()).foregroundStyle(.tertiary)
            }
            .multilineTextAlignment(.leading)
            .padding(.horizontal, 16).padding(.vertical, 18)
            .frame(minHeight: 84)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    var body: some View {
        // На небольших дисплеях, при увеличенном шрифте и в альбомном режиме
        // оставляем прокрутку. В портретной ориентации свободное место между
        // заголовком и кнопкой получает только декоративная иллюстрация.
        GeometryReader { area in
            ScrollView {
                VStack(spacing: 0) {
                    header
                    Spacer(minLength: 8)
                    Image("TokenFile")
                        .resizable().scaledToFit()
                        .frame(maxWidth: min(area.size.width, 440),
                               maxHeight: min(390, max(110, area.size.height - 515)))
                        .accessibilityHidden(true)
                    Spacer(minLength: 12)
                    Button(action: chooseFile) {
                        HStack(spacing: 10) {
                            if busy { ProgressView().tint(graphite) }
                            else { Image(systemName: "key") }
                            Text(busy ? tokenText("Открываем файл…") : tokenText("Подписать файл"))
                        }
                        .font(.title3.bold())
                        .frame(minHeight: 30)
                    }
                    .buttonStyle(TokenButtonStyle())
                    .shadow(color: amber.opacity(0.17), radius: 11, y: 6)
                    VStack(spacing: 0) {
                        option(tokenText("Проверить подпись"), subtitle: tokenText("Открыть файл .sig"),
                               symbol: "checkmark.shield", action: verify)
                        Divider().padding(.leading, 73)
                        option(tokenText("Мой Рутокен"), subtitle: tokenText("Сертификаты, устройство и PIN"),
                               symbol: "cable.connector", action: manage)
                        Divider().padding(.leading, 73)
                        option(tokenText("История"), subtitle: tokenText("Подписанные файлы и время"),
                               symbol: "clock.arrow.circlepath", action: history)
                    }
                    .background(card, in: RoundedRectangle(cornerRadius: 23, style: .continuous))
                    .padding(.top, 16)
                    Label(tokenText("Закрытый ключ остаётся на Рутокене"), systemImage: "lock")
                        .font(.footnote).foregroundStyle(.secondary)
                        .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 24)
                }
                .padding(.horizontal, 20).padding(.top, 12).padding(.bottom, 22)
                .frame(maxWidth: 560, minHeight: area.size.height)
                .frame(maxWidth: .infinity)
                .disabled(busy)
            }
        }
        .background(
            RadialGradient(colors: [amber.opacity(scheme == .dark ? 0.10 : 0.19), .clear],
                           center: UnitPoint(x: 0.64, y: 0.21), startRadius: 1, endRadius: 390)
                .ignoresSafeArea()
        )
        .toolbar(.hidden, for: .navigationBar)
        .sheet(isPresented: $showHelp) { TokenHelp() }
    }
}

// Условия доступны без интернета и без подключения устройства. Для
// соглашения оставляем текст издателя в исходном PDF,
// а остальные уведомления показываем с системным размером шрифта.
// Ресурсы читаем только при открытии, вне пути подписания документов.
private struct ComponentLicenses: View {
    var body: some View {
        List {
            if let url = Bundle.main.url(forResource: "License_Agreement", withExtension: "pdf"),
               let document = PDFDocument(url: url) {
                NavigationLink {
                    Preview(document: document)
                        .navigationTitle(tokenText("Соглашение Рутокена"))
                        .navigationBarTitleDisplayMode(.inline)
                } label: {
                    Label(tokenText("Соглашение Рутокена"), systemImage: "doc.text")
                }
            }
            if let url = Bundle.main.url(forResource: "ThirdPartyNotices", withExtension: "txt"),
               let notices = try? String(contentsOf: url, encoding: .utf8) {
                // Text(verbatim:) оставляет адреса и символы уведомлений
                // без Markdown-разметки и автоматических преобразований.
                Text(verbatim: notices)
                    .font(.callout)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .navigationTitle(tokenText("Лицензии компонентов"))
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct TokenHelp: View {
    private var privacyURL: URL {
        // На сайте языковые версии расположены в одном документе.
        // Фрагмент открывает нужную секцию и не передаётся на сервер.
        let fragment: String
        switch Bundle.main.preferredLocalizations.first {
        case "en-GB": fragment = "#en-GB"
        case "uk": fragment = "#uk"
        default: fragment = ""
        }
        return URL(string: "https://ravelin-ai.ru/digital-signature/privacy/" + fragment)!
    }

    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                // Справку можно открыть без выбора документа или подключения
                // токена. Ссылка ведёт на язык интерфейса и не содержит данных
                // документа, сертификата, состояния приложения или устройства.
                Section {
                    Link(destination: privacyURL) {
                        Label(tokenText("Политика конфиденциальности"), systemImage: "hand.raised")
                    }
                    NavigationLink {
                        ComponentLicenses()
                    } label: {
                        Label(tokenText("Лицензии компонентов"), systemImage: "doc.plaintext")
                    }
                }
                Section(tokenText("Подписать файл")) {
                    Text(tokenText("Выберите один или несколько файлов. Для просмотра в списке нажмите на имя. Смахните строку влево, чтобы убрать файл из списка. Если предпросмотра нет, откройте файл в подходящем приложении перед подписанием."))
                    Text(tokenText("По умолчанию файл обрабатывается на iPhone. Для обработки на самом токене выберите «На Рутокене». В обоих случаях подписывает Рутокен."))
                    Text(tokenText("Выберите сертификат и нажмите «Далее». Введите PIN или выберите биометрию и нажмите «Подписать». Для NFC приложите тот же токен ещё раз. При подключении по USB оставьте его подключённым до конца операции."))
                    Text(tokenText("При первом подписании можно сохранить PIN на этом iPhone. Каждый следующий пакет подтверждайте через Face ID или Touch ID. Удалить сохранённый PIN можно в разделе «Мой Рутокен»."))
                }
                Section(tokenText("Отправить результат")) {
                    Text(tokenText("Для каждого файла создаётся отдельная подпись. По умолчанию передайте каждый оригинал и его .sig. Если у получателя уже есть точный оригинал, можно отправить только подпись. В присоединённой подписи оригинал уже находится внутри .sig."))
                }
                Section(tokenText("Что проверяет приложение")) {
                    Text(tokenText("При выборе сертификата приложение проверяет срок его действия. После подписания оно сравнивает подпись с файлом и выбранным сертификатом, проверяет цепочку и при наличии актуальных списков выясняет, отозван ли сертификат."))
                    Text(tokenText("Результат показывает, совпадает ли подпись с документом. Юридический статус подписи приложение не определяет."))
                }
                Section(tokenText("Срок действия сертификатов")) {
                    Text(tokenText("После подписания сертификат появится в разделе «Мой Рутокен». Разрешите уведомления, чтобы получить напоминания за месяц, за две недели, за неделю, за три дня и в последний день."))
                    Text(tokenText("Смахните сертификат влево и нажмите «Убрать», чтобы отменить напоминания. Если снова подпишете им файл, напоминания возобновятся."))
                }
                Section(tokenText("История")) {
                    Text(tokenText("При открытии записи приложение сравнит файл с подписанным по контрольной сумме. В истории хранятся имя, ссылка на оригинал, дата, время и контрольная сумма. Копии файла и подписи в истории нет."))
                }
                Section(tokenText("Проверить подпись")) {
                    Text(tokenText("Откройте .sig. Если подпись хранится отдельно, выберите также исходный файл. Рутокен и PIN для проверки не нужны."))
                }
                Section(tokenText("Мой Рутокен")) {
                    Text(tokenText("Прочитайте данные устройства, чтобы посмотреть число оставшихся попыток или изменить PIN пользователя."))
                }
            }
            .navigationTitle(tokenText("Как пользоваться"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { Button(tokenText("Готово")) { dismiss() } }
        }
    }
}
