import AppKit
import CryptoKit

// Один входящий пакет использует то же окно, что и обычная подпись.
// Публичный вызов может лишь передать байты или получить результат.
// Методы begin и complete вызываются только из локального сценария подписи.
@MainActor
final class MCPInbox {
    private struct Ticket {
        let names: [String]
        let fingerprints: [SHA256.Digest]
        let attached: Bool
        let documentIDs: [UUID]
        var state: MCPState = .pending
        var signatures: [MCPResult] = []
        var expires: ContinuousClock.Instant?
    }
    // Одновременно храним только один пакет. Присоединённая подпись
    // содержит оригинал, поэтому очередь старых результатов могла бы
    // занимать десятки мегабайт на каждое подписание.
    private var tickets: [UUID: Ticket] = [:]
    private var seen: Set<UUID> = []
    private var collected = false
    private(set) var active: UUID?
    private let retention: Duration

    init(retention: Duration = .seconds(15 * 60)) {
        self.retention = retention
    }

    func receive(_ action: MCPAction, offer: (MCPSubmission) -> Bool) -> MCPReply {
        switch action {
        case let .submit(batch):
            let names = batch.documents.map(\.name)
            if let previous = tickets[batch.id] {
                // Если ответ потерялся, возвращаем стадию той же заявки.
                // Отличающийся пакет не может унаследовать её подтверждение.
                guard previous.names == names, previous.fingerprints == batch.fingerprints,
                      previous.attached == batch.attached else {
                    return .problem("С этим requestId уже передан другой пакет.")
                }
                return report(batch.id, signatures: false)
            }
            guard !seen.contains(batch.id) else { return .problem("Заявка с этим номером уже обработана.") }
            if !collected, let old = tickets.values.first, !old.signatures.isEmpty,
               let expiry = old.expires, expiry > .now {
                return .problem("Сначала получите подписи предыдущего пакета.")
            }
            guard active == nil, offer(batch) else {
                return .problem("Окно подписи занято. Дождитесь завершения текущей работы.")
            }
            collected = false
            tickets.removeAll()
            seen.insert(batch.id)
            tickets[batch.id] = Ticket(names: names, fingerprints: batch.fingerprints,
                                       attached: batch.attached, documentIDs: batch.documents.map(\.id))
            active = batch.id
            return .report(batch.id, .pending, [])
        case let .query(id, signatures): return report(id, signatures: signatures)
        }
    }

    private func report(_ id: UUID, signatures: Bool) -> MCPReply {
        guard let ticket = tickets[id] else { return .problem("Заявка не найдена.") }
        // Проверяем срок также при чтении, в том числе сразу после сна Mac.
        if let expiry = ticket.expires, expiry <= .now {
            expire(id)
            return .problem("Срок выдачи результата истёк.")
        }
        if signatures && !ticket.signatures.isEmpty { collected = true }
        return .report(id, ticket.state, signatures ? ticket.signatures : [])
    }

    // Идентификатор Document относится к конкретному неизменяемому снимку.
    // Проверка не даёт передать агенту подпись чужого ручного пакета.
    func begin(_ id: UUID, documents: [Document], attached: Bool) -> Bool {
        guard active == id, let ticket = tickets[id], ticket.state == .pending,
              ticket.attached == attached, ticket.documentIDs == documents.map(\.id) else { return false }
        tickets[id]?.state = .signing
        return true
    }

    func decline(_ id: UUID) {
        guard active == id, tickets[id]?.state == .pending else { return }
        finish(id, .declined)
    }

    func complete(_ id: UUID, verified: [Delivery]) {
        guard active == id, let ticket = tickets[id], ticket.state == .signing else { return }
        // Work.sign возвращает только проверенные результаты. При обрыве
        // отдельные документы могут отсутствовать, повторно их не подписываем.
        let identifiers = Set(ticket.documentIDs)
        let allowed = verified.filter { identifiers.contains($0.source.id) && !$0.report.revoked }
        tickets[id]?.signatures = allowed.map { MCPResult(name: $0.source.name + ".sig", data: $0.signature) }
        let state: MCPState = allowed.isEmpty ? .failed : (allowed.count == identifiers.count ? .signed : .partial)
        finish(id, state)
    }

    private func finish(_ id: UUID, _ state: MCPState) {
        active = nil
        tickets[id]?.state = state
        let deadline = ContinuousClock.now.advanced(by: retention)
        tickets[id]?.expires = deadline
        Task { [weak self] in
            try? await Task.sleep(until: deadline, clock: .continuous)
            self?.expire(id)
        }
    }

    private func expire(_ id: UUID) {
        // До выключения сохраняем отметку об использованном UUID, чтобы
        // опоздавшая повторная посылка не показала ещё одно окно подписи.
        tickets.removeValue(forKey: id)
    }
}

// Один объект на одно включение. После остановки старый сетевой запрос
// не может попасть в очередь следующего включения даже при том же порте.
@MainActor
final class MCPService: ObservableObject {
    let inbox = MCPInbox()
    @Published private(set) var endpoint: String?
    private var transport: MCPHTTP?
    private var secret: String
    private var pasteboardChange: Int?

    init(secret: String) { self.secret = secret }

    func rotateKey() throws {
        let next = try MCPAccess.shared.replace()
        transport?.replaceKey(next)
        secret = next
        clearCopiedKey()
    }

    func start(desk: Desk) throws {
        let socket = try MCPHTTP(port: MCPAccess.port, secret: secret) { [weak self, weak desk] data, reply in
            Task.detached { [weak self, weak desk] in
                let result = await MCPProtocol.handle(data) { [weak self, weak desk] action in
                    guard let self, let desk else { return .problem("Сервер выключен.") }
                    return await self.process(action, desk: desk)
                }
                reply(result)
            }
        }
        transport = socket
        socket.start { [weak self, weak desk] state in
            Task { @MainActor in
                guard let self, let desk, desk.mcp === self else { return }
                switch state {
                case .success(let port):
                    UserDefaults.standard.set(true, forKey: MCPAccess.preference)
                    self.endpoint = "http://127.0.0.1:\(port)/mcp"
                case .failure:
                    desk.stopMCP(preserveSetting: true)
                    desk.issue = "Не удалось запустить локальный MCP-сервер. Проверьте, свободен ли порт 17843."
                }
            }
        }
    }

    private func process(_ action: MCPAction, desk: Desk) -> MCPReply {
        guard desk.mcp === self, transport != nil else { return .problem("Сервер выключен.") }
        return inbox.receive(action) { batch in desk.offer(batch) }
    }

    func stop() {
        transport?.stop()
        transport = nil
        endpoint = nil
        clearCopiedKey()
    }

    func copyKey() {
        let clipboard = NSPasteboard.general
        clipboard.prepareForNewContents(with: .currentHostOnly)
        let item = NSPasteboardItem()
        item.setString(secret, forType: .string)
        item.setString("", forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        clipboard.writeObjects([item])
        let change = clipboard.changeCount
        pasteboardChange = change
        // Чистим только собственную копию. Повторное копирование ключа
        // перезапускает минуту, а чужое новое содержимое не затрагиваем.
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(60))
            if self?.pasteboardChange == change { self?.clearCopiedKey() }
        }
    }

    private func clearCopiedKey() {
        guard let change = pasteboardChange else { return }
        pasteboardChange = nil
        let clipboard = NSPasteboard.general
        if clipboard.changeCount == change { clipboard.clearContents() }
    }
}

extension Desk {
    // Восстанавливаем только явно включённый сервер. Закрытие окна
    // и полный выход из приложения не равнозначны выключению переключателя.
    func restoreMCP() {
        guard !attemptedRestore else { return }
        attemptedRestore = true
        if UserDefaults.standard.bool(forKey: MCPAccess.preference) { startMCP(restoring: true) }
    }

    func startMCP(restoring: Bool = false) {
        guard mcp == nil else { return }
        do {
            let key = try MCPAccess.shared.key(create: !restoring)
            let service = MCPService(secret: key)
            mcp = service
            try service.start(desk: self)
        } catch {
            stopMCP(preserveSetting: true)
            issue = error is MCPAccess.Failure ? error.localizedDescription : "Не удалось открыть порт 17843 на этом Mac."
        }
    }

    func stopMCP(preserveSetting: Bool = false) {
        if !preserveSetting { UserDefaults.standard.set(false, forKey: MCPAccess.preference) }
        mcp?.stop()
        mcp = nil
        // При отключении окно ручного пакета и уже выданные пользователю
        // результаты не трогаем. Выполняющуюся операцию не повторяем.
        waitingAgent = nil
        if agentID != nil && operation == nil {
            // Закрываем незавершённый PIN даже при аварийной остановке
            // слушателя. Поздний ответ Touch ID не должен начать операцию.
            takingPIN = false
            resetSign()
        }
        agentID = nil
        agentResult = false
    }

    func offer(_ batch: MCPSubmission) -> Bool {
        // Запрос не может вытеснить незавершённую работу, включая выбор
        // файлов через системный диалог или ожидающий пакет из Finder.
        guard waitingAgent == nil, agentID == nil else { return false }
        waitingAgent = batch
        // Не закрываем другой раздел при входящем запросе. В нём видна
        // карточка с переходом к проверке документов и кнопкой отказа.
        revealRequest?()
        return true
    }

    func openAgent() {
        guard let batch = waitingAgent, !locked, files.isEmpty, results.isEmpty else { return }
        waitingAgent = nil
        resetSign()
        agentID = batch.id
        files = batch.documents
        attached = batch.attached
        tab = .sign
    }

    func declineAgent() {
        if let waiting = waitingAgent {
            mcp?.inbox.decline(waiting.id)
            waitingAgent = nil
        } else { resetSign() }
    }
}
