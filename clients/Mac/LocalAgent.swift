import AppKit
import Darwin

// Универсальный локальный клиент того же Streamable HTTP. Ключ читает
// непосредственно подписанное приложение, его нет в команде, окружении,
// ответе агенту и настройках навыка. Отдельного сервера для навыков нет.
enum BridgeFailure: String, Error {
    case arguments, files, size, disabled, credential, unavailable, mismatch, transport, rejected, invalid_response, output
    var message: String {
        switch self {
        case .arguments: return "Проверьте команду и номер заявки."
        case .files: return "Нужны обычные файлы с разными именами, кроме .sig."
        case .size: return "Запрос с учётом Base64 превышает 64 МиБ."
        case .disabled: return "Включите локальный MCP-сервер в настройках «ЭЦП Токен»."
        case .credential: return "Не удалось прочитать ключ MCP из связки ключей."
        case .unavailable: return "Не удалось подключиться к «ЭЦП Токен»."
        case .mismatch: return "Не удалось подтвердить подключение к приложению. Проверьте занятость порта."
        case .transport: return "Связь прервалась. Проверьте состояние по тому же номеру заявки."
        case .rejected: return "Заявка недоступна. Проверьте её номер и состояние окна."
        case .invalid_response: return "Не удалось проверить ответ приложения."
        case .output: return "Проверьте папку и уже сохранённые подписи. Новое подписание не требуется."
        }
    }
}

// Клиент не доверяет самому номеру порта. Между выходом и новым запуском
// на 17843 может слушать другая программа. Проверяем парный конец конкретного
// TCP-соединения внутри нужного приложения до передачи Bearer или документов.
// В отличие от проверки до connect, смена слушателя после проверки не может
// перенаправить уже открытый дескриптор. Прокси и редиректы не используются.
struct AgentHTTP {
    let pid: pid_t
    let port: UInt16
    let key: String
    typealias Object = [String: Any]
    static let maximum = 64 * 1024 * 1024

    private func owned(_ local: sockaddr_in) -> Bool {
        let stride = MemoryLayout<proc_fdinfo>.stride
        let needed = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
        guard needed > 0 else { return false }
        var files = Array(repeating: proc_fdinfo(), count: Int(needed) / stride + 16)
        let count = files.withUnsafeMutableBytes {
            proc_pidinfo(pid, PROC_PIDLISTFDS, 0, $0.baseAddress, Int32($0.count))
        }
        guard count > 0 else { return false }
        let size = Int32(MemoryLayout<socket_fdinfo>.size)
        for item in files.prefix(Int(count) / stride) where item.proc_fdtype == PROX_FDTYPE_SOCKET {
            var sock = socket_fdinfo()
            guard proc_pidfdinfo(pid, item.proc_fd, PROC_PIDFDSOCKETINFO, &sock, size) == size,
                  sock.psi.soi_kind == SOCKINFO_TCP, sock.psi.soi_family == AF_INET else { continue }
            let pair = sock.psi.soi_proto.pri_tcp.tcpsi_ini
            if pair.insi_fport == Int32(local.sin_port), pair.insi_lport == Int32(port.bigEndian),
               pair.insi_faddr.ina_46.i46a_addr4.s_addr == local.sin_addr.s_addr,
               pair.insi_laddr.ina_46.i46a_addr4.s_addr == INADDR_LOOPBACK.bigEndian { return true }
        }
        return false
    }

    private func post(_ obj: Object, id: Int?) throws -> Object {
        let bytes = try JSONSerialization.data(withJSONObject: obj, options: .withoutEscapingSlashes)
        guard bytes.count <= Self.maximum else { throw BridgeFailure.size }
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw BridgeFailure.unavailable }
        defer { close(fd) }
        var one: Int32 = 1, deadline = timeval(tv_sec: 60, tv_usec: 0)
        let sz = socklen_t(MemoryLayout<timeval>.size)
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, 4) == 0,
              setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &deadline, sz) == 0,
              setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &deadline, sz) == 0 else { throw BridgeFailure.transport }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        addr.sin_port = port.bigEndian
        var length = socklen_t(addr.sin_len)
        let connected = withUnsafeMutablePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0
            }
        }
        guard connected else { throw BridgeFailure.unavailable }
        // NWListener публикует принятый сокет асинхронно. До этого момента
        // не передаём ни одного байта. Сам запрос никогда не повторяется.
        let until = ContinuousClock.now.advanced(by: .seconds(4))
        while !owned(addr) {
            guard ContinuousClock.now < until else { throw BridgeFailure.mismatch }
            usleep(25_000)
        }
        let head = ["POST /mcp HTTP/1.1", "Host: 127.0.0.1:\(port)", "Authorization: Bearer \(key)",
                    "Content-Type: application/json", "Accept: application/json, text/event-stream",
                    "MCP-Protocol-Version: 2025-11-25", "Content-Length: \(bytes.count)", "Connection: close", "", ""]
        for chunk in [Data(head.joined(separator: "\r\n").utf8), bytes] {
            try chunk.withUnsafeBytes { data in
                var offset = 0
                while offset < data.count {
                    let n = Darwin.write(fd, data.baseAddress!.advanced(by: offset), data.count - offset)
                    if n < 0 && errno == EINTR { continue }
                    guard n > 0 else { throw BridgeFailure.transport }
                    offset += n
                }
            }
        }
        var packet = Data(), buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = Darwin.read(fd, &buffer, buffer.count)
            if n < 0 && errno == EINTR { continue }
            if n == 0 { break }
            // Сервер дублирует подпись в structuredContent и в content.text.
            guard n > 0, packet.count + n <= Self.maximum * 3 else { throw BridgeFailure.transport }
            packet.append(contentsOf: buffer.prefix(n))
        }
        guard let sep = packet.range(of: Data("\r\n\r\n".utf8)),
              let headers = String(data: packet[..<sep.lowerBound], encoding: .ascii) else { throw BridgeFailure.transport }
        let status = headers.split(separator: " ").dropFirst().first
        if status == "401" { throw BridgeFailure.credential }
        if status == "202" && id == nil { return [:] }
        guard status == "200", let id, let answer = try? JSONSerialization.jsonObject(with: packet[sep.upperBound...]) as? Object,
              answer["id"] as? Int == id, let result = answer["result"] as? Object else { throw BridgeFailure.invalid_response }
        if result["isError"] as? Bool == true { throw BridgeFailure.rejected }
        return result
    }

    func ready() throws {
        let params: Object = ["protocolVersion":"2025-11-25", "capabilities":Object(),
                              "clientInfo":["name":"ecp-token-cli","version":"1.0"]]
        let result = try post(["jsonrpc":"2.0","id":1,"method":"initialize","params":params], id: 1)
        guard (result["serverInfo"] as? Object)?["name"] as? String == "ecp-token",
              result["protocolVersion"] as? String == "2025-11-25" else { throw BridgeFailure.mismatch }
        _ = try post(["jsonrpc":"2.0","method":"notifications/initialized"], id: nil)
    }

    func call(_ tool: String, arguments: Object) throws -> Object {
        let params: Object = ["name":tool, "arguments":arguments]
        let result = try post(["jsonrpc":"2.0","id":2,"method":"tools/call","params":params], id: 2)
        guard let data = result["structuredContent"] as? Object else { throw BridgeFailure.invalid_response }
        return data
    }
}

enum AgentCommand {
    typealias Object = AgentHTTP.Object

    private static func application() -> NSRunningApplication? {
        guard let id = Bundle.main.bundleIdentifier, let exe = Bundle.main.executableURL else { return nil }
        return NSRunningApplication.runningApplications(withBundleIdentifier: id).first {
            $0.processIdentifier != getpid() && !$0.isTerminated &&
                $0.executableURL?.resolvingSymlinksInPath() == exe.resolvingSymlinksInPath()
        }
    }

    // Только submit запускает GUI. Диагностика не включает выключенный
    // сервер, не использует реальный токен и не подаёт заявку.
    private static func connect(launch: Bool) throws -> AgentHTTP {
        guard UserDefaults.standard.bool(forKey: MCPAccess.preference) else { throw BridgeFailure.disabled }
        if application() == nil {
            guard launch else { throw BridgeFailure.unavailable }
            DispatchQueue.main.async {
                NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: .init()) { _, _ in }
            }
        }
        let until = ContinuousClock.now.advanced(by: .seconds(launch ? 20 : 1))
        guard let key = try? MCPAccess.shared.key(create: false) else { throw BridgeFailure.credential }
        repeat {
            if let app = application() {
                let client = AgentHTTP(pid: app.processIdentifier, port: MCPAccess.port, key: key)
                do { try client.ready(); return client }
                catch BridgeFailure.unavailable { /* Ждём только готовность слушателя. */ }
            }
            usleep(150_000)
        } while ContinuousClock.now < until
        throw BridgeFailure.unavailable
    }

    static func files(_ paths: [String]) throws -> [[String:String]] {
        var remaining = AgentHTTP.maximum
        var names = Set<String>()
        guard (1...256).contains(paths.count) else { throw BridgeFailure.files }
        return try paths.map { path in
            guard path.hasPrefix("/") else { throw BridgeFailure.files }
            let url = URL(fileURLWithPath: path)
            let name = url.lastPathComponent
            guard !name.lowercased().hasSuffix(".sig"), names.insert(name.lowercased()).inserted,
                  (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                  let handle = try? FileHandle(forReadingFrom: url) else { throw BridgeFailure.files }
            defer { try? handle.close() }
            // При коротком чтении провайдер файлов может ещё не вернуть
            // все байты. Подписать только начало документа недопустимо.
            // Дополнительный байт отличает ровно допустимый объём от превышения.
            let limit = remaining / 4 * 3 + 1
            var bytes = Data()
            do {
                while bytes.count < limit,
                      let chunk = try handle.read(upToCount: min(limit - bytes.count, 1024 * 1024)),
                      !chunk.isEmpty { bytes.append(chunk) }
            } catch { throw BridgeFailure.files }
            let text = bytes.base64EncodedString()
            remaining -= text.utf8.count
            guard remaining >= 0 else { throw BridgeFailure.size }
            return ["name":name, "dataBase64":text]
        }
    }

    static func save(_ data: Object, folder: String) throws -> Int {
        guard let items = data["signatures"] as? [[String:String]], !items.isEmpty else { throw BridgeFailure.invalid_response }
        let root = URL(fileURLWithPath: folder, isDirectory: true)
        var names = Set<String>()
        let entries: [(URL,Data)] = try items.map { item in
            guard let name = item["name"], name.hasSuffix(".sig"),
                  !name.contains("/"), !name.contains("\\"), !name.contains(":"),
                  names.insert(name.lowercased()).inserted, let raw = item["dataBase64"],
                  let bytes = Data(base64Encoded: raw), !bytes.isEmpty else { throw BridgeFailure.invalid_response }
            let url = root.appendingPathComponent(name)
            guard !FileManager.default.fileExists(atPath: url.path) else { throw BridgeFailure.output }
            return (url,bytes)
        }
        // Ссылки и уже существующие результаты не перезаписываются даже
        // при одновременном сохранении несколькими клиентами.
        do {
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions:0o700])
            for (url,bytes) in entries { try bytes.write(to: url, options: .withoutOverwriting) }
        } catch { throw BridgeFailure.output }
        return entries.count
    }

    // Тесты подставляют свой локальный слушатель на свободном порту.
    // В приложении ни адрес, ни ключ не задаются аргументами --agent.
    static func execute(_ args: [String], id: inout String?,
                        connector: ((Bool) throws -> AgentHTTP)? = nil) throws -> Object {
        if args == ["doctor"] {
            let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
            guard UserDefaults.standard.bool(forKey: MCPAccess.preference) else { throw BridgeFailure.disabled }
            let running = application() != nil
            if running { _ = try connect(launch: false) }
            return ["ok":true,"version":version,"running":running]
        }
        guard args.count >= 2 else { throw BridgeFailure.arguments }
        let submit = args[0] == "submit", fetch = args[0] == "fetch"
        guard (submit && args.count > 6 && args[1] == "--id" && args[3] == "--format" &&
               ["attached","detached"].contains(args[4]) && args[5] == "--") ||
              (args[0] == "status" && args.count == 2) ||
              (fetch && args.count == 4 && args[2] == "--output" && args[3].hasPrefix("/")),
              let uuid = UUID(uuidString: args[submit ? 2 : 1]) else { throw BridgeFailure.arguments }
        let request = uuid.uuidString.lowercased()
        id = request
        let client = try connector?(submit) ?? connect(launch: submit)
        var input: Object = ["requestId":request]
        if submit {
            input["files"] = try files(Array(args.dropFirst(6)))
            input["format"] = args[4]
        }
        let result = try client.call(submit ? "request_signature" : fetch ? "get_signatures" : "signature_status", arguments: input)
        guard (result["requestId"] as? String)?.lowercased() == request,
              let status = result["status"] as? String,
              ["pending","signing","declined","failed","partial","signed"].contains(status)
        else { throw BridgeFailure.invalid_response }
        var report: Object = ["ok":true,"status":status,"requestId":request]
        if fetch { report["saved"] = try ["signed","partial"].contains(status) ? save(result, folder: args[3]) : 0 }
        return report
    }

    static func run(_ args: [String]) -> Int32 {
        var id: String?, report: Object
        do { report = try execute(args, id: &id) }
        catch {
            let reason = error as? BridgeFailure ?? .transport
            report = ["ok":false, "code":reason.rawValue, "message":reason.message]
            if let id { report["requestId"] = id }
        }
        if let data = try? JSONSerialization.data(withJSONObject: report) {
            FileHandle.standardOutput.write(data + Data([10]))
        }
        return report["ok"] as? Bool == true ? 0 : 1
    }
}
