import SwiftUI

// Не показываем ключ текстом в интерфейсе, в том числе в дереве VoiceOver.
// Сведения для подключения копируют отдельно от файлов и подписей.
struct MCPConnectionView: View {
    @ObservedObject var server: MCPService
    @State private var feedback: String?

    var body: some View {
        if let url = server.endpoint {
            HStack(spacing: 7) {
                Circle().fill(.green).frame(width: 8, height: 8)
                Text("Работает на этом Mac").font(.headline)
                Spacer()
                Text("Запускается вместе с приложением").font(.callout).foregroundStyle(.secondary)
            }
            HStack(spacing: 10) {
                Text(url).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                Spacer()
                Button("Скопировать адрес") {
                    let clipboard = NSPasteboard.general
                    clipboard.clearContents()
                    clipboard.setString(url, forType: .string)
                    feedback = "Адрес скопирован."
                }
                Button("Скопировать ключ") {
                    server.copyKey()
                    feedback = "Ключ скопирован. Через минуту он удалится из буфера обмена."
                }
            }
            Button("Сменить ключ") {
                do {
                    try server.rotateKey()
                    feedback = "Прежний ключ отключён. Для внешних клиентов скопируйте новый."
                } catch { feedback = error.localizedDescription }
            }.help("Отключает прежний ключ у всех клиентов")
            if let feedback { Text(feedback).font(.callout).foregroundStyle(.secondary) }
            Text("Навык «ЭЦП Токен» подключается автоматически. Для других клиентов один раз укажите адрес и ключ в поле Bearer Token. Ключ сохраняется при выходе. Не отправляйте его в чат.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        } else {
            HStack { ProgressView().controlSize(.small); Text("Запускаем сервер…") }
        }
    }
}

struct AgentBanner: View {
    @ObservedObject var desk: Desk
    let id: UUID

    var body: some View {
        let attached = desk.waitingAgent?.attached ?? desk.attached
        let count = desk.waitingAgent?.documents.count ?? desk.files.count
        let occupied = desk.waitingAgent != nil && !desk.files.isEmpty
        Surface {
            HStack {
                Label("Запрос агента", systemImage: "desktopcomputer").font(.title3.bold())
                Spacer()
                Text(String(id.uuidString.prefix(8))).font(.system(.callout, design: .monospaced))
                    .foregroundStyle(.secondary).help(id.uuidString)
            }
            Text(SigningFiles.label(count) + " · " +
                 (attached ? "Подпись с оригиналом внутри" : "Отдельная подпись .sig")).font(.headline)
            if occupied {
                Text("Сначала завершите текущее подписание. Запрос агента останется в очереди.")
                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            } else {
                Text("После вашего подтверждения агент сможет получить " +
                     (attached ? "подписи с оригиналами внутри." : "отдельные файлы .sig."))
                    .fixedSize(horizontal: false, vertical: true).foregroundStyle(.secondary)
            }
            HStack {
                Button("Отклонить", role: .destructive) { desk.declineAgent() }
                Spacer()
                if desk.waitingAgent != nil && !occupied {
                    Button("К файлам") { desk.openAgent() }.buttonStyle(MainButton())
                } else if desk.tab != .sign {
                    Button("К файлам") { desk.tab = .sign }.buttonStyle(MainButton())
                }
            }
        }
    }
}
