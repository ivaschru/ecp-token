import Foundation
import CryptoKit

// Список принадлежит этому устройству и не связан с адресами документов.
// Отпечаток различает перевыпуски на одно имя и не требует сохранять DER.
// Для узнаваемости в списке достаточно владельца и конца номера.
struct UsedCertificate: Codable, Identifiable, Equatable {
    let id: String
    let owner: String
    let numberEnding: String
    let expiresAt: Date

    init(der: Data, owner: String, serial: String, expiresAt: Date) {
        id = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        self.owner = owner
        numberEnding = String(serial.suffix(4))
        self.expiresAt = expiresAt
    }

    // Пакет подписывается одним выбранным сертификатом. После удаления
    // новая успешная подпись этим сертификатом снова включает напоминания.
    func adding(to list: [Self]) -> [Self] {
        if list.contains(where: { $0.id == id }) { return list }
        return (list + [self]).sorted { $0.expiresAt < $1.expiresAt }
    }
}

struct ExpiryNotice: Equatable, Identifiable {
    enum Lead: String, CaseIterable {
        case month, fortnight, week, threeDays, lastDay

        var title: String {
            switch self {
            case .month: return tokenText("Сертификат истекает через месяц")
            case .fortnight: return tokenText("Сертификат истекает через две недели")
            case .week: return tokenText("Сертификат истекает через неделю")
            case .threeDays: return tokenText("Сертификат истекает через три дня")
            case .lastDay: return tokenText("Последний день действия сертификата")
            }
        }

        // Месяц календарный. Например, для 31 марта в високосном году
        // Calendar подберёт 29 февраля. Сутки при переходе часов бывают
        // короче или длиннее 24 часов, поэтому секунды здесь не вычитаем.
        var offset: DateComponents {
            switch self {
            case .month: return DateComponents(month: -1)
            case .fortnight: return DateComponents(day: -14)
            case .week: return DateComponents(day: -7)
            case .threeDays: return DateComponents(day: -3)
            case .lastDay: return DateComponents(day: 0)
            }
        }
    }

    let certificate: UsedCertificate
    let lead: Lead
    let fire: Date
    static let prefix = "certificate-expiry."
    var id: String { Self.prefix + certificate.id + "." + lead.rawValue }

    static func identifiers(for certificate: UsedCertificate) -> [String] {
        Lead.allCases.map { prefix + certificate.id + "." + $0.rawValue }
    }

    static func plan(for certificates: [UsedCertificate], now: Date, zone: TimeZone) -> [Self] {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        var events = [Self]()
        for certificate in certificates where certificate.expiresAt > now {
            let end = certificate.expiresAt
            let date = calendar.startOfDay(for: end)
            for lead in Lead.allCases {
                // Если notAfter приходится на полночь, последний доступный
                // день – предыдущий. При раннем окончании предупреждаем за
                // час до него или в начале дня, если осталось меньше часа.
                let base = lead == .lastDay && date == end
                    ? calendar.startOfDay(for: end.addingTimeInterval(-1)) : date
                guard let day = calendar.date(byAdding: lead.offset, to: base),
                      var fire = calendar.date(bySettingHour: 10, minute: 0, second: 0, of: day) else { continue }
                if lead == .lastDay {
                    fire = min(fire, max(base, end.addingTimeInterval(-3600)))
                }
                // Уже прошедшие пороги не доставляем скопом при первой
                // подписи, переустановке разрешения или открытии приложения.
                if fire > now && fire < end {
                    events.append(Self(certificate: certificate, lead: lead, fire: fire))
                }
            }
        }
        return events.sorted { $0.fire == $1.fire ? $0.id < $1.id : $0.fire < $1.fire }
    }
}

#if os(iOS) || PODPIS_MAC
import SwiftUI
import UserNotifications

// Когда приложение открыто, iOS передаёт уведомление делегату. Разрешаем
// тот же баннер, что и при закрытом приложении, без повторного запроса.
final class ReminderDelegate: NSObject, UNUserNotificationCenterDelegate {
    static let shared = ReminderDelegate()

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                willPresent notification: UNNotification,
                                withCompletionHandler completion: @escaping (UNNotificationPresentationOptions) -> Void) {
        completion([.banner, .list, .sound])
    }
}

@MainActor
final class CertificateReminders: ObservableObject {
    @Published private(set) var certificates = [UsedCertificate]()
    @Published private(set) var permission: UNAuthorizationStatus?
    @Published private(set) var problem: String?
    @Published private(set) var scheduleProblem: String?
    #if PODPIS_MAC
    // Десктоп без sandbox. Вся долговременная информация принадлежит
    // приложению и хранится рядом с историей, а не в корне Application Support.
    private let store = ProtectedList<UsedCertificate>(directory: Work.folder.appendingPathComponent("UsedCertificates"))
    #else
    private let store = ProtectedList<UsedCertificate>.local("UsedCertificates")
    #endif
    private let center = UNUserNotificationCenter.current()
    private var syncing = false
    private var needsSync = false
    private var askOnSync = false

    func remember(_ certificate: Certificate) {
        let item = UsedCertificate(der: certificate.der, owner: certificate.owner,
                                   serial: certificate.serial, expiresAt: certificate.expiresAt)
        do {
            // Ошибка чтения защищённого файла не должна обнулить список.
            let previous = try store.read()
            let next = item.adding(to: previous)
            if next != previous { try store.replace(next) }
            certificates = next
            problem = nil
            refresh(ask: true)
        } catch {
            problem = tokenText("Не удалось сохранить сертификат для напоминаний.")
        }
    }

    func forget(_ certificate: UsedCertificate) {
        do {
            let next = try store.read().filter { $0.id != certificate.id }
            try store.replace(next)
            certificates = next
            problem = nil
            // Отменяем только пять запросов этого сертификата, включая
            // уже показанные баннеры. К Рутокену и истории не обращаемся.
            cancel(ExpiryNotice.identifiers(for: certificate))
            refresh()
        } catch {
            problem = tokenText("Не удалось убрать сертификат. Напоминания сохранены.")
        }
    }

    private func cancel(_ ids: [String]) {
        center.removePendingNotificationRequests(withIdentifiers: ids)
        center.removeDeliveredNotifications(withIdentifiers: ids)
    }

    // При возвращении из настроек могут измениться разрешение и часовой
    // пояс. События объединяются в одну последовательную синхронизацию,
    // чтобы завершение старого add не вернуло удалённый сертификат.
    func refresh(ask: Bool = false) {
        needsSync = true
        askOnSync = askOnSync || ask
        guard !syncing else { return }
        syncing = true
        Task {
            defer { syncing = false }
            while needsSync {
                needsSync = false
                let mayAsk = askOnSync
                askOnSync = false
                await synchronize(ask: mayAsk)
            }
        }
    }

    private func synchronize(ask: Bool) async {
        do {
            certificates = try store.read()
            if problem == Self.readError { problem = nil }
        } catch {
            // При недоступном списке не трогаем действующие напоминания.
            problem = Self.readError
            return
        }
        scheduleProblem = nil
        var status = await center.notificationSettings().authorizationStatus
        if ask && status == .notDetermined && !certificates.isEmpty {
            do {
                _ = try await center.requestAuthorization(options: [.alert, .sound])
                status = await center.notificationSettings().authorizationStatus
            } catch {
                scheduleProblem = tokenText("Не удалось запросить разрешение на уведомления.")
            }
        }
        permission = status
        if needsSync { return }
        #if os(iOS)
        let enabled = status == .authorized || status == .provisional || status == .ephemeral
        #else
        let enabled = status == .authorized || status == .provisional
        #endif
        let now = Date()
        let plan = enabled ? ExpiryNotice.plan(for: certificates, now: now, zone: .current) : []
        let pending = await center.pendingNotificationRequests()
        if needsSync { return }
        let own = pending.filter { $0.identifier.hasPrefix(ExpiryNotice.prefix) }
        let existing = Dictionary(uniqueKeysWithValues: own.map { ($0.identifier, $0) })
        let wanted = Set(plan.map(\.id))
        let obsolete = existing.keys.filter { !wanted.contains($0) }
        if !obsolete.isEmpty { center.removePendingNotificationRequests(withIdentifiers: obsolete) }
        // Ставим первыми ближайшие события. Вместо предположений о
        // ёмкости очереди сверяем с тем, что действительно приняла iOS.
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let format = DateFormatter()
        format.locale = .autoupdatingCurrent
        format.dateStyle = .medium
        format.timeStyle = .short
        for event in plan {
            if needsSync { return }
            let content = UNMutableNotificationContent()
            content.title = event.lead.title
            // Имя владельца и документы не попадают на экран блокировки.
            let cert = event.certificate
            content.body = tokenText("Сертификат •••• %@ действует до %@.", cert.numberEnding, format.string(from: cert.expiresAt))
            content.sound = .default
            if let old = existing[event.id],
               let trigger = old.trigger as? UNCalendarNotificationTrigger,
               trigger.nextTriggerDate() == event.fire, old.content.body == content.body { continue }
            let components = calendar.dateComponents([.timeZone, .year, .month, .day, .hour, .minute, .second], from: event.fire)
            let trigger = UNCalendarNotificationTrigger(dateMatching: components, repeats: false)
            let request = UNNotificationRequest(identifier: event.id, content: content, trigger: trigger)
            do { try await center.add(request) }
            catch { scheduleProblem = Self.queueError }
            if !certificates.contains(where: { $0.id == cert.id }) { cancel([event.id]) }
        }
        if !plan.isEmpty && !needsSync {
            let actual = Set(await center.pendingNotificationRequests().map(\.identifier))
            if !wanted.isSubset(of: actual) { scheduleProblem = Self.queueError }
        }
    }

    private static let readError = tokenText("Список сертификатов сейчас недоступен.")
    #if PODPIS_MAC
    private static let queueError = "Mac принял не все напоминания. Повторим при следующем открытии."
    #else
    private static let queueError = tokenText("iPhone принял не все напоминания. При следующем открытии приложение попробует добавить оставшиеся.")
    #endif
}
#endif

#if os(iOS)
struct UsedCertificatesSection: View {
    @EnvironmentObject private var reminders: CertificateReminders
    @Environment(\.openURL) private var openURL

    var body: some View {
        Section {
            if reminders.certificates.isEmpty && reminders.problem == nil {
                Text(tokenText("Здесь появятся сертификаты, которыми вы подпишете файлы на этом iPhone."))
                    .foregroundStyle(.secondary)
            }
            ForEach(reminders.certificates) { cert in
                VStack(alignment: .leading, spacing: 5) {
                    Text(cert.owner).font(.headline)
                    Text(tokenText("Сертификат •••• %@", cert.numberEnding)).font(.subheadline).foregroundStyle(.secondary)
                    let end = cert.expiresAt.formatted(date: .abbreviated, time: .shortened)
                    if cert.expiresAt > Date() {
                        Text(tokenText("Действует до %@", end)).font(.subheadline)
                    } else {
                        Text(tokenText("Срок истёк %@", end)).font(.subheadline).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
                .swipeActions {
                    Button(role: .destructive) { reminders.forget(cert) } label: {
                        Label(tokenText("Убрать"), systemImage: "bell.slash")
                    }
                }
            }
            if let problem = reminders.problem { Text(problem).foregroundStyle(.red) }
            if let problem = reminders.scheduleProblem { Text(problem).foregroundStyle(.red) }
            if !reminders.certificates.isEmpty {
                if reminders.permission == .denied {
                    Button(tokenText("Разрешить уведомления в настройках iPhone")) {
                        if let url = URL(string: UIApplication.openNotificationSettingsURLString) { openURL(url) }
                    }
                } else if reminders.permission == .notDetermined {
                    Button(tokenText("Включить напоминания")) { reminders.refresh(ask: true) }
                }
            }
        } header: {
            Text(tokenText("Использованные сертификаты"))
        } footer: {
            if !reminders.certificates.isEmpty {
                Text(tokenText("Напомним в 10:00 за месяц, за 14, 7 и 3 дня и в последний день действия. Если срок истекает утром, предупредим раньше. Чтобы отключить их для одного сертификата, смахните его влево. На Рутокене он останется."))
            }
        }
    }
}
#endif
