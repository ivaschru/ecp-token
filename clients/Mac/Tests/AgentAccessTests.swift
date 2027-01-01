import Foundation
import Darwin
import Security

// Здесь нет запуска рабочего приложения или доступа к MCPAccess.shared.
// Системная связка ключей видит ровно одну уникальную служебную запись.
// При ошибке выходим через throw, чтобы сначала удалить её. Не выводим
// значения, тела запросов, параметры дочернего процесса и описания ошибок ОС.
@main
struct AgentAccessTests {
    private enum Failure: Error {
        case arguments, entryExists, create, reopen, listen, peer, wrongOwner
        case rotation, stale, cleanup, handshake
    }

    private static func access(_ id: UUID) -> MCPAccess {
        MCPAccess(service: "ru.ravelin-ai.ecptoken.tests.mcp." + id.uuidString)
    }

    static func main() {
        do {
            let args = Array(CommandLine.arguments.dropFirst())
            if args.isEmpty {
                try check()
                print("AgentHTTP. Подтверждён владелец сокета, другой PID отклонён. Смена Bearer, повторное открытие и удаление отдельной записи Связки ключей.")
                return
            }
            guard args.count == 2, let id = UUID(uuidString: args[0]), let port = UInt16(args[1]), port > 0 else {
                throw Failure.arguments
            }
            // Тот же бинарник во втором процессе читает запись самостоятельно.
            // В аргументах только UUID теста и динамический номер порта.
            let value = try access(id).key(create: false)
            // Процесс клиента владеет своим концом соединения, но не парным
            // сокетом слушателя. Проверки одного адреса или порта недостаточно.
            do {
                try AgentHTTP(pid: getpid(), port: port, key: value).ready()
                throw Failure.wrongOwner
            } catch BridgeFailure.mismatch { }
            // Настоящий слушатель принадлежит тестовому родителю. Это также
            // проверяет, что proc_pidfdinfo работает между разными процессами.
            try AgentHTTP(pid: getppid(), port: port, key: value).ready()
        } catch {
            let step = error as? Failure ?? .handshake
            FileHandle.standardError.write(Data("AgentHTTP. Ошибка проверки — \(step).\n".utf8))
            exit(1)
        }
    }

    private static func check() throws {
        let id = UUID()
        let storage = access(id)
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrAccount: "loopback",
            kSecAttrService: storage.service, kSecAttrSynchronizable: false
        ]
        guard SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound else {
            throw Failure.entryExists
        }
        // Обе ветки, включая сбой теста второго процесса, проходят через
        // удаление и независимую проверку отсутствия записи с точным UUID.
        let attempted = Result { try roundTrip(id, storage) }
        let removed = SecItemDelete(query as CFDictionary)
        guard (removed == errSecSuccess || removed == errSecItemNotFound),
              SecItemCopyMatching(query as CFDictionary, nil) == errSecItemNotFound else {
            throw Failure.cleanup
        }
        try attempted.get()
        guard removed == errSecSuccess else { throw Failure.cleanup }
    }

    private static func roundTrip(_ id: UUID, _ storage: MCPAccess) throws {
        guard let first = try? storage.key(create: true), first.utf8.count == 64 else { throw Failure.create }
        guard try access(id).key(create: false) == first,
              try access(id).key(create: true) == first else { throw Failure.reopen }

        // Для этой проверки достаточно штатного initialize и уведомления.
        // Полный протокол с очередью и результатами проверяет MCPFlow.
        let probe = Handshake()
        let listener = try MCPHTTP(port: 0, secret: first, handler: probe.handle)
        defer { listener.stop() }
        let ready = DispatchSemaphore(value: 0)
        var address: UInt16?
        listener.start { state in
            address = try? state.get()
            ready.signal()
        }
        guard ready.wait(timeout: .now() + 10) == .success, let port = address,
              port != 0 else { throw Failure.listen }

        let child = Process()
        child.executableURL = Bundle.main.executableURL
        child.arguments = [id.uuidString, String(port)]
        try child.run()
        child.waitUntilExit()
        guard child.terminationStatus == 0, probe.calls == 2 else { throw Failure.peer }

        let next = try storage.replace()
        guard next != first, try access(id).key(create: false) == next else { throw Failure.rotation }
        listener.replaceKey(next)
        do {
            try AgentHTTP(pid: getpid(), port: port, key: first).ready()
            throw Failure.stale
        } catch BridgeFailure.credential { }
        guard probe.calls == 2 else { throw Failure.stale }
        try AgentHTTP(pid: getpid(), port: port, key: next).ready()
        guard probe.calls == 4 else { throw Failure.rotation }
    }
}

private final class Handshake {
    private let lock = NSLock()
    private var count = 0
    var calls: Int { lock.withLock { count } }

    func handle(_ data: Data, _ reply: @escaping (Data?) -> Void) {
        lock.withLock { count += 1 }
        let message = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        switch message?["method"] as? String {
        case "initialize":
            let response = #"{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"ecp-token"},"protocolVersion":"2025-11-25"}}"#
            reply(Data(response.utf8))
        case "notifications/initialized": reply(nil)
        default: reply(Data("{}".utf8))
        }
    }
}
