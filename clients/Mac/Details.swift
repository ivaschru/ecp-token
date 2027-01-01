import SwiftUI

// Карточки токена и PIN используют одинаковый фон и отступы.
// Содержимое может быть и собственным контуром устройства, и системным символом.
struct SymbolTile<Icon: View>: View {
    @ViewBuilder let icon: Icon
    var body: some View {
        icon.font(.system(size: 21, weight: .medium))
            .foregroundStyle(ink).frame(width: 42, height: 42)
            .background(gold, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .accessibilityHidden(true)
    }
}

struct PageHeading: View {
    let heading: String
    let detail: String
    init(_ heading: String, _ detail: String) { self.heading = heading; self.detail = detail }
    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(heading).font(.system(size: 28, weight: .bold))
            Text(detail).font(.system(size: 14)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct Surface<Content: View>: View {
    @ViewBuilder let content: () -> Content
    var body: some View {
        VStack(alignment: .leading, spacing: 14, content: content)
            .padding(18).frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 16))
            .overlay(RoundedRectangle(cornerRadius: 16).stroke(Color.secondary.opacity(0.14)))
    }
}

// Совпадение байтов и состояние сертификата – независимые результаты.
// Показываем ограничения над именем, включая истечение срока уже
// открытых списков отзыва. Дата CMS – заявление подписанта.
struct SignatureReport: View {
    let report: Verification
    let refresh: () -> Void
    var body: some View {
        let cert = report.certificate
        Surface {
            Label("Подпись соответствует файлу", systemImage: "checkmark.seal.fill").font(.title3.bold())
            TimelineView(.periodic(from: .now, by: 60)) { tick in
                VStack(alignment: .leading, spacing: 5) {
                    if !cert.current || cert.expiresAt <= tick.date {
                        Label("Сертификат вне срока действия", systemImage: "clock.badge.exclamationmark")
                    }
                    if report.revoked {
                        Label("В цепочке есть отозванный сертификат", systemImage: "xmark.octagon.fill").foregroundStyle(.red)
                    } else if !report.chainValid {
                        Label("Цепочка не подтверждена. Доверие к владельцу и отзыв не проверены.", systemImage: "exclamationmark.triangle")
                    } else if report.listsChecked, let until = report.listsUntil, until > tick.date {
                        Label("Цепочка проверена, отзыв не обнаружен", systemImage: "checkmark.shield").foregroundStyle(.green)
                        if let date = report.listDate {
                            Text("Список ФНС от " + date.formatted(date: .numeric, time: .shortened) +
                                 ". Данные действуют до " + until.formatted(date: .numeric, time: .shortened)).foregroundStyle(.secondary)
                        }
                    } else {
                        Label("Цепочка проверена. Статус отзыва неизвестен.", systemImage: "exclamationmark.triangle")
                    }
                }
            }
            Divider()
            Group {
                LabeledContent("Владелец", value: cert.owner)
                if !cert.person.isEmpty && cert.person != cert.owner { LabeledContent("Подписант", value: cert.person) }
                LabeledContent("Кем выдан", value: cert.issuer)
                LabeledContent("Срок действия, UTC", value: cert.validFrom + " – " + cert.expires)
                if let date = report.declaredTime {
                    LabeledContent("Время по данным подписанта", value: date.formatted(date: .abbreviated, time: .standard))
                }
                LabeledContent("Номер сертификата") { Text(cert.serial).font(.callout.monospaced()) }
            }.textSelection(.enabled)
            if report.chainValid && !report.revoked {
                Divider()
                Button("Обновить списки отзыва", systemImage: "arrow.clockwise", action: refresh)
                Text("Загрузятся открытые списки ФНС и Минцифры. Документ и подпись останутся на Mac.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }
}

struct HelpPane: View {
    var body: some View {
        PageHeading("Справка", "ЭЦП Токен для Mac  ·  " + (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""))
        Surface {
            section("Как подписать несколько файлов?", "Подключите Рутокен ЭЦП по USB. Перетащите файлы в окно и нажмите «Далее». Выберите сертификат и снова нажмите «Далее». Введите PIN и нажмите «Подписать». Каждый файл получит свою подпись.")
            Divider()
            section("Какой режим выбрать?", "На Mac хеш файла вычисляет библиотека Рутокена, а закрытый ключ и подписание остаются на устройстве. В режиме «На Рутокене» весь файл передаётся по USB для вычисления хеша. Для больших документов это дольше.")
            Divider()
            section("Что отправить получателю?", "Для отсоединённой подписи нужны исходник и .sig. Если оригинал уже у получателя, достаточно отправить .sig. При присоединённой подписи оригинал находится внутри контейнера .sig.")
            Divider()
            section("Как проверить подпись?", "Выберите .sig и при необходимости оригинал. Для проверки Рутокен не нужен. Приложение сверяет содержимое, отдельно показывает сведения о цепочке ФНС и об отзыве. Юридический статус УКЭП и точное время подписания оно не устанавливает.")
            Divider()
            section("Как подписывать с Touch ID?", "При вводе PIN отметьте «Сохранить PIN и использовать Touch ID». Опция доступна на Mac с настроенным Touch ID, если у токена прочитан серийный номер. Каждый пакет подтверждайте отдельно. Удалить запись можно в разделе «Мой Рутокен» → «Прочитать сведения» → «Забыть PIN на этом Mac».")
            Divider()
            section("Как подключить ИИ-агента?", "В «Настройках» один раз включите локальный MCP-сервер. Навык «ЭЦП Токен» подключится автоматически. Для других клиентов укажите адрес и ключ из настроек. Ключ хранится в связке ключей Mac. Выход останавливает сервер до открытия приложения. Отключение переключателя сохраняется. Команда «Сменить ключ» отзывает прежний доступ. Каждый пакет вы подтверждаете в приложении.")
            Divider()
            section("Как поменять PIN?", "Выберите «Мой Рутокен» → «Изменить PIN пользователя». Сначала появятся правила и остаток попыток. Для смены нужен текущий PIN. Если токен не подтвердил запись, не пробуйте оба кода по очереди.")
            Divider()
            section("Что хранится на этом Mac?", "В истории остаются имя, адрес, время и контрольная сумма. Оригиналы и подписи в историю не копируются. Список использованных сертификатов хранится отдельно. Удаление записи в нём отключает напоминания и не затрагивает ключ.")
            Divider()
            Link("Вопросы и ответы на ravelin-ai.ru", destination: URL(string: "https://ravelin-ai.ru/digital-signature/")!)
        }
    }
    private func section(_ title: String, _ detail: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.headline)
            Text(detail).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}
