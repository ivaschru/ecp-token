import SwiftUI
import UserNotifications

// Когда снимок получен из уже открытой карточки, внутри формы остаются
// его модель и номер. Перед фактической записью Token.m снова сверит
// устройство и попытки. Вторая карта не получит PIN от первой.
struct DevicePane: View {
    @ObservedObject var desk: Desk
    @ObservedObject var reminders: CertificateReminders
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            PageHeading("Мой Рутокен", "Подключите Рутокен по USB. Для чтения сведений PIN не нужен.")
            if desk.changedPIN {
                Label("PIN изменён. При следующей подписи введите новый PIN.", systemImage: "checkmark.circle.fill")
                    .font(.headline).foregroundStyle(.green)
            }
            Surface {
                HStack(spacing: 14) {
                    SymbolTile { TokenGlyph(size: 24) }
                    VStack(alignment: .leading, spacing: 4) {
                        Text(desk.token?.model ?? "Рутокен ЭЦП").font(.title3.bold())
                        Text(desk.token.map { "Прошивка " + $0.firmware } ?? "Сведения об устройстве и попытки ввода PIN")
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(desk.token == nil ? "Прочитать сведения" : "Обновить") { desk.inspect() }
                        .controlSize(.large)
                }
                if let info = desk.token {
                    LabeledContent("Серийный номер") { Text(info.serial).monospaced().textSelection(.enabled) }
                }
                Divider()
                HStack(spacing: 14) {
                    SymbolTile { Image(systemName: "lock.rotation") }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("PIN пользователя").font(.headline)
                        if let info = desk.token {
                            Text("Осталось попыток – \(info.remaining) из \(info.maximum)")
                                .foregroundStyle(info.remaining > 1 ? Color.secondary : Color.red)
                        } else {
                            Text("Покажем правила перед сменой").foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button("Изменить PIN пользователя") {
                        if desk.token != nil { desk.editingPIN = true }
                        else { desk.inspect(forChange: true) }
                    }.buttonStyle(MainButton()).disabled(desk.token.map { !$0.userMayChange || $0.remaining == 0 } ?? false)
                }
                if let info = desk.token {
                    if desk.hasSavedPIN {
                        Divider()
                        HStack {
                            Label("Подпись с Touch ID", systemImage: "touchid").font(.headline)
                            Spacer()
                            Button("Забыть PIN на этом Mac") { desk.forgetPIN(info.serial) }
                        }
                    }
                    if info.remaining == 0 {
                        Text("PIN заблокирован. Обратитесь к администратору.").foregroundStyle(.red)
                    } else if !info.userMayChange {
                        Text("Настройки Рутокена запрещают пользователю менять PIN.")
                    } else if info.remaining == 1 {
                        Text("Последняя попытка. Ошибка заблокирует PIN.").foregroundStyle(.red)
                    }
                }
            }
            Surface {
                Label("Использованные сертификаты", systemImage: "checkmark.seal").font(.headline)
                if reminders.certificates.isEmpty && reminders.problem == nil {
                    Text("После первой подписи на этом Mac здесь появятся владелец, номер и срок действия сертификата.")
                        .foregroundStyle(.secondary)
                }
                ForEach(reminders.certificates) { cert in
                    Divider()
                    HStack {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(cert.owner).font(.headline).textSelection(.enabled)
                            Text("•••• \(cert.numberEnding)  ·  " + (cert.expiresAt > Date() ? "До " : "Истёк ") +
                                 cert.expiresAt.formatted(date: .abbreviated, time: .shortened)).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Убрать") { reminders.forget(cert) }
                            .help("Убрать из списка и отключить напоминания. Сертификат на Рутокене останется.")
                    }
                }
                if let problem = reminders.problem ?? reminders.scheduleProblem { Text(problem).foregroundStyle(.red) }
                Divider()
                Label("Напоминания о продлении", systemImage: "bell").font(.headline)
                Text("В 10:00 за месяц, за 14, 7 и 3 дня и в последний день действия. Если срок истекает утром, предупредим раньше.")
                    .foregroundStyle(.secondary)
                if !reminders.certificates.isEmpty {
                    Text("«Убрать» отключит напоминания для этого сертификата до следующего подписания. На Рутокене он останется.")
                        .font(.callout).foregroundStyle(.secondary)
                    if reminders.permission == .denied {
                        Button("Открыть настройки уведомлений…") {
                            NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension")!)
                        }
                    } else if reminders.permission == .notDetermined {
                        Button("Включить напоминания") { reminders.refresh(ask: true) }
                    }
                }
            }
        }
        .onAppear { reminders.refresh() }
    }
}

// На границе Swift и PKCS#11 передаём точные байты UTF-8 без завершающего
// нуля. Владельцем буфера становится Token, который очищает его и при ошибке.
func pinBuffer(_ value: String) -> NSMutableData {
    let buffer = NSMutableData()
    value.utf8.withContiguousStorageIfAvailable { data in
        if let begin = data.baseAddress { buffer.append(begin, length: data.count) }
    }
    if buffer.length == 0 && !value.isEmpty {
        for var byte in value.utf8 { buffer.append(&byte, length: 1) }
    }
    return buffer
}

struct ChangePINSheet: View {
    @ObservedObject var desk: Desk
    let token: RutokenInfo
    @State private var old = ""
    @State private var new = ""
    @State private var repeated = ""
    enum Field { case current, next, repeatNew }
    @FocusState private var focus: Field?
    private var fields: PINFields {
        PINFields(minimumBytes: token.minimumBytes, maximumBytes: token.maximumBytes,
                  current: old, replacement: new, repeated: repeated)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 14) {
                SymbolTile { Image(systemName: "lock.rotation") }
                VStack(alignment: .leading, spacing: 4) {
                    Text("Смена PIN пользователя").font(.title2.bold())
                    Text(token.model + "  ·  " + token.serial).foregroundStyle(.secondary).textSelection(.enabled)
                }
            }
            Text(token.remaining == 1 ? "Последняя попытка. Ошибка заблокирует PIN." :
                "Осталось попыток – \(token.remaining) из \(token.maximum)")
                .foregroundStyle(token.remaining == 1 ? Color.red : Color.primary)
            SecureField("Текущий PIN", text: $old).focused($focus, equals: .current).onSubmit { focus = .next }
            Divider()
            VStack(alignment: .leading, spacing: 6) {
                Text(fields.lengthTitle()).font(.headline)
                Text(token.pinGuidance).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            SecureField("Новый PIN", text: $new).focused($focus, equals: .next).onSubmit { focus = .repeatNew }
            SecureField("Повторите новый PIN", text: $repeated).focused($focus, equals: .repeatNew)
            if let message = fields.hint() { Text(message).foregroundStyle(.red) }
            Text("PIN изменится на самом Рутокене. Оставьте его подключённым до ответа.").foregroundStyle(.secondary)
            HStack {
                Button("Отмена") { clear(); desk.editingPIN = false }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("Сменить PIN на Рутокене") {
                    let before = pinBuffer(old), after = pinBuffer(new)
                    clear()
                    desk.changePIN(before, new: after, expected: token)
                }.buttonStyle(MainButton()).disabled(!fields.ready)
            }
        }.controlSize(.large).frame(width: 440).padding(26)
        .onAppear { focus = .current }
        .onDisappear { clear() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in clear() }
    }
    private func clear() { old = ""; new = ""; repeated = "" }
}
