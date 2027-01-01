import Foundation

// Прогоняем календарь без системных разрешений, файлов пользователя и
// участия реального ключа. У двух разных сертификатов одно имя и один срок.
func testExpiryNotices() throws {
    let zone = TimeZone(identifier: "Europe/Moscow")!
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = zone
    formatter.dateFormat = "yyyy-MM-dd HH:mm"
    func date(_ value: String) -> Date { formatter.date(from: value)! }
    func entry(_ id: UInt8, until: String = "2028-03-21 17:15") -> UsedCertificate {
        UsedCertificate(der: Data([id]), owner: "Пример", serial: "12345", expiresAt: date(until))
    }
    let one = entry(1), two = entry(2)
    let list = one.adding(to: two.adding(to: one.adding(to: [])))
    precondition(list == [one, two])
    let now = date("2028-01-01 10:00")
    func dates(_ cert: UsedCertificate, from: Date) -> [String] {
        ExpiryNotice.plan(for: [cert], now: from, zone: zone).map { formatter.string(from: $0.fire) }
    }
    precondition(dates(one, from: now) == ["2028-02-21 10:00", "2028-03-07 10:00",
        "2028-03-14 10:00", "2028-03-18 10:00", "2028-03-21 10:00"])
    precondition(dates(one, from: date("2028-03-14 10:00")).count == 2)
    precondition(dates(one, from: one.expiresAt).isEmpty)
    precondition(dates(entry(3, until: "2028-03-31 13:15"), from: now).first == "2028-02-29 10:00")
    precondition(dates(entry(4, until: "2029-03-31 07:15"), from: now).first == "2029-02-28 10:00")
    precondition(dates(entry(4, until: "2029-03-31 07:15"), from: now).last == "2029-03-31 06:15")
    precondition(dates(entry(5, until: "2028-04-01 00:00"), from: now).last == "2028-03-31 10:00")
    // Сутки перехода на летнее время не должны сдвинуть местный час.
    let berlin = TimeZone(identifier: "Europe/Berlin")!
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = berlin
    let spring = ExpiryNotice.plan(for: [entry(6, until: "2028-04-02 18:00")], now: now, zone: berlin)
    precondition(spring.allSatisfy { calendar.component(.hour, from: $0.fire) == 10 })
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: folder) }
    let store = ProtectedList<UsedCertificate>(directory: folder)
    try store.replace(list)
    let both = try store.read()
    let ids = Set(ExpiryNotice.plan(for: both, now: now, zone: zone).map(\.id))
    precondition(ids.count == 10)
    try store.replace(both.filter { $0.id != one.id })
    let saved = try store.read()
    let after = Set(ExpiryNotice.plan(for: saved, now: now, zone: zone).map(\.id))
    precondition(saved == [two] && after == ids.subtracting(ExpiryNotice.identifiers(for: one)))
    precondition(one.adding(to: saved).count == 2)
    // Изменение количества сертификатов не должно отсекать новые записи.
    let many = (1...20).map { entry(UInt8($0)) }
    precondition(ExpiryNotice.plan(for: many, now: now, zone: zone).count == 100)
    print("Сертификаты и пять сроков. Конец месяца, часовой пояс, удаление, повторная подпись и перезапуск.")
}
