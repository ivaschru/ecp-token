import Foundation
import Network

/// Stateless Streamable HTTP для локального приложения. Один запрос на соединение.
/// JSON-RPC, согласие пользователя и отмену уже переданной операции обрабатывает
/// владелец handler. Транспорт не разбирает, не записывает и не повторяет её.
/// https://modelcontextprotocol.io/specification/2025-11-25/basic/transports
final class MCPHTTP {
    typealias Handler = (Data, @escaping (Data?) -> Void) -> Void
    private let queue = DispatchQueue(label: "MCPHTTP.loopback")
    private let listener: NWListener
    private var secret: Data
    private let handler: Handler
    private var clients = [ObjectIdentifier: Exchange]()
    private var stopped = false

    init(port: UInt16 = 17843, secret: String, handler: @escaping Handler) throws {
        guard !secret.isEmpty else { throw URLError(.userAuthenticationRequired) }
        self.secret = Data(secret.utf8)
        self.handler = handler

        // Ограничиваем адрес самого сокета. Проверка HTTP Host сама по себе
        // не помешала бы подключению с другого компьютера в локальной сети.
        let parameters = NWParameters.tcp
        parameters.requiredInterfaceType = .loopback
        parameters.requiredLocalEndpoint = .hostPort(
            host: .ipv4(.loopback), port: NWEndpoint.Port(rawValue: port)!
        )
        listener = try NWListener(using: parameters)
    }

    /// Запускается один раз. Уведомления приходят на фоновой очереди, в том
    /// числе об отказе занятого порта. Для нового запуска создают новый сервер.
    func start(_ state: @escaping (Result<UInt16, Error>) -> Void) {
        listener.stateUpdateHandler = { [weak self] event in
            guard let self, !self.stopped else { return }
            switch event {
            case .ready:
                if let port = self.listener.port { state(.success(port.rawValue)) }
            case .failed(let error), .waiting(let error):
                self.shutdown()
                state(.failure(error))
            default: break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            guard let self, !self.stopped, let port = self.listener.port else {
                connection.cancel()
                return
            }
            let client = Exchange(connection, port.rawValue, self)
            self.clients[ObjectIdentifier(client)] = client
            client.start()
        }
        listener.start(queue: queue)
    }

    // Весь жизненный цикл старых подключений завершаем на очереди
    // слушателя до возврата из команды смены ключа. Порт не освобождаем.
    func replaceKey(_ next: String) {
        queue.sync {
            secret = Data(next.utf8)
            for client in Array(clients.values) { client.close() }
        }
    }

    func stop() {
        queue.async { self.shutdown() }
    }

    private func shutdown() {
        stopped = true
        listener.cancel()
        for client in clients.values { client.close() }
    }

    deinit {
        listener.cancel()
        for client in clients.values { client.connection.cancel() }
    }

    // Всё состояние одного соединения и реестр соединений меняются на queue.
    // Готовый ответ может прийти с любой очереди, в том числе после stop().
    private final class Exchange {
        let connection: NWConnection
        private let host: String
        private weak var server: MCPHTTP?
        private var timeout: DispatchWorkItem?
        private var input = Data()
        private var body = Data()
        private enum Stage {
            case headers, fixed(Int), chunkSize, chunk(Int), chunkEnd, lastChunk
            case pending, sending, closed
        }
        private var stage = Stage.headers
        private let limit = 64 * 1024 * 1024
        private let crlf = Data("\r\n".utf8)
        private let endOfHeaders = Data("\r\n\r\n".utf8)

        init(_ connection: NWConnection, _ port: UInt16, _ server: MCPHTTP) {
            self.connection = connection
            host = "127.0.0.1:\(port)"
            self.server = server
        }

        func start() {
            guard let server else { return }
            connection.stateUpdateHandler = { [weak self] state in
                if case .failed = state { self?.close() }
            }
            connection.start(queue: server.queue)
            deadline(15)
            receive()
        }

        // Общий срок этапа не продлевается каждым полученным байтом. При
        // ожидании ответа оставляем время на подтверждение в окне приложения.
        private func deadline(_ seconds: Int) {
            timeout?.cancel()
            let work = DispatchWorkItem { [weak self] in
                guard let self else { return }
                switch self.stage {
                case .sending, .closed: self.close()
                case .pending: self.respond(504)
                default: self.respond(408)
                }
            }
            timeout = work
            server?.queue.asyncAfter(deadline: .now() + .seconds(seconds), execute: work)
        }

        func close() {
            stage = .closed
            timeout?.cancel()
            connection.cancel()
            server?.clients.removeValue(forKey: ObjectIdentifier(self))
        }

        private func receive() {
            // До авторизации читаем только небольшие порции, даже когда клиент
            // анонсирует большое тело или отправил его в одном TCP-пакете.
            let size: Int
            if case .headers = stage { size = 4096 } else { size = 64 * 1024 }
            connection.receive(minimumIncompleteLength: 1, maximumLength: size) {
                [weak self] data, _, complete, error in
                guard let self else { return }
                if error != nil { return self.close() }
                if let data { self.input.append(data) }
                if self.consume() {
                    if complete { self.close() } else { self.receive() }
                }
            }
        }

        /// true означает, что нужен ещё один фрагмент TCP. Границы чтений
        /// могут проходить внутри заголовка, числа, UTF-8 символа или CRLF.
        private func consume() -> Bool {
            while true {
                switch stage {
                case .headers:
                    guard let end = input.range(of: endOfHeaders) else {
                        if input.count < 16384 { return true }
                        respond(431)
                        return false
                    }
                    if end.upperBound > 16384 { respond(431); return false }
                    let head = input[..<end.lowerBound]
                    input.removeSubrange(..<end.upperBound)
                    if let status = validate(head) { respond(status); return false }
                    deadline(60)
                case .fixed(let n), .chunk(let n):
                    let copied = min(n, input.count)
                    body.append(input.prefix(copied))
                    input.removeFirst(copied)
                    let fixed: Bool
                    if case .fixed = stage { fixed = true } else { fixed = false }
                    if copied < n {
                        stage = fixed ? .fixed(n - copied) : .chunk(n - copied)
                        return true
                    }
                    if fixed { deliver(); return false }
                    stage = .chunkEnd
                case .chunkSize:
                    guard let end = input.range(of: crlf) else {
                        if input.count < 8192 { return true }
                        respond(400)
                        return false
                    }
                    let digits = input[..<end.lowerBound].prefix { $0 != 59 } // до ";"
                    guard !digits.isEmpty, digits.allSatisfy({ $0.isASCIIHex }) else {
                        respond(400)
                        return false
                    }
                    guard let n = Int(String(decoding: digits, as: UTF8.self), radix: 16),
                          n <= limit - body.count else { respond(413); return false }
                    input.removeSubrange(..<end.upperBound)
                    stage = n == 0 ? .lastChunk : .chunk(n)
                case .chunkEnd, .lastChunk:
                    guard input.count >= 2 else { return true }
                    // Дополнительные заголовки после тела не поддерживаются.
                    guard input.starts(with: crlf) else { respond(400); return false }
                    input.removeFirst(2)
                    if case .lastChunk = stage { deliver(); return false }
                    stage = .chunkSize
                case .pending, .sending, .closed: return false
                }
            }
        }

        /// Проверяем Origin даже для GET и DELETE. При отказе возвращаем
        /// только код HTTP, без копии заголовков, пути, секрета или документа.
        private func validate(_ head: Data) -> Int? {
            guard let server, let text = String(data: head, encoding: .ascii) else { return 400 }
            let lines = text.components(separatedBy: "\r\n")
            let request = lines[0].components(separatedBy: " ")
            guard request.count == 3, request[2] == "HTTP/1.1" else { return 400 }
            var fields = [String: String]()
            for line in lines.dropFirst() {
                guard let colon = line.firstIndex(of: ":"), colon != line.startIndex,
                      line[..<colon].utf8.allSatisfy({ $0 > 32 && $0 < 127 }),
                      line.utf8.allSatisfy({ $0 == 9 || (32...126).contains($0) }) else { return 400 }
                let name = line[..<colon].lowercased()
                let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                // Запрещаем два прочтения Origin, Host, авторизации или длины.
                // Поля, не влияющие на этот транспорт, могут повторяться.
                switch name {
                case "accept": fields[name] = fields[name].map { $0 + "," + value } ?? value
                case "host", "origin", "authorization", "mcp-protocol-version",
                     "content-type", "content-encoding", "transfer-encoding", "content-length", "expect":
                    if fields.updateValue(value, forKey: name) != nil { return 400 }
                default: continue
                }
            }
            if let origin = fields["origin"], origin != "http://\(host)" { return 403 }
            guard fields["host"] == host else { return 400 }
            guard request[1] == "/mcp" else { return 404 }
            guard request[0] == "POST" else { return 405 }
            guard let auth = fields["authorization"], auth.prefix(7).lowercased() == "bearer ",
                  auth.utf8.count - 7 == server.secret.count else { return 401 }
            // Сравниваем все байты, без выхода по первому различию.
            var difference: UInt8 = 0
            for (a, b) in zip(auth.utf8.dropFirst(7), server.secret) { difference |= a ^ b }
            guard difference == 0 else { return 401 }
            if let v = fields["mcp-protocol-version"],
               !["2025-11-25", "2025-06-18", "2025-03-26"].contains(v) { return 400 }
            guard fields["content-type"]?.components(separatedBy: ";").first?
                    .trimmingCharacters(in: .whitespaces).lowercased() == "application/json",
                  fields["content-encoding", default: "identity"].lowercased() == "identity"
            else { return 415 }
            guard acceptsJSON(fields["accept", default: ""]) else { return 406 }

            // У запроса ровно один способ задания длины. Для chunked считаем
            // сумму полезных байтов, для Content-Length проверяем до чтения.
            if let encoding = fields["transfer-encoding"] {
                guard fields["content-length"] == nil, encoding.lowercased() == "chunked"
                else { return 400 }
                stage = .chunkSize
            } else {
                guard let length = fields["content-length"] else { return 411 }
                guard !length.isEmpty, length.utf8.allSatisfy({ (48...57).contains($0) })
                else { return 400 }
                guard let n = Int(length), n <= limit else { return 413 }
                stage = .fixed(n)
            }
            if let expect = fields["expect"] {
                guard expect.lowercased() == "100-continue" else { return 417 }
                connection.send(content: Data("HTTP/1.1 100 Continue\r\n\r\n".utf8),
                                completion: .idempotent)
            }
            return nil
        }

        // Представление ответа у нас всегда JSON. Помимо двух стандартных
        // типов MCP допускаем */* от обычных HTTP-клиентов. Явный q=0 важнее.
        private func acceptsJSON(_ header: String) -> Bool {
            var accepted = [String: Bool]()
            for range in header.lowercased().components(separatedBy: ",") {
                let parts = range.components(separatedBy: ";").map { $0.trimmingCharacters(in: .whitespaces) }
                let quality = parts.dropFirst().first { $0.hasPrefix("q=") }
                accepted[parts[0]] = quality.map { (Double($0.dropFirst(2)) ?? 0) > 0 } ?? true
            }
            let any = accepted["*/*"] ?? false
            return (accepted["application/json"] ?? any) && (accepted["text/event-stream"] ?? any)
        }

        private func deliver() {
            guard let server else { return }
            stage = .pending
            deadline(600)
            let request = body
            body = Data()
            // Разбор крупного JSON и ожидание решения пользователя не должны
            // блокировать другие подключения и обработку stop(). Ответ принимаем
            // ровно один раз, даже если handler завершился после тайм-аута.
            let queue = server.queue
            DispatchQueue.global(qos: .userInitiated).async { [weak self, handler = server.handler] in
                guard self != nil else { return }
                handler(request) { [weak self] response in
                    queue.async { [weak self] in
                        guard let self, case .pending = self.stage else { return }
                        self.respond(response == nil ? 202 : 200, response)
                    }
                }
            }
        }

        private func respond(_ status: Int, _ data: Data? = nil) {
            stage = .sending
            deadline(60)
            // Строка HTTP/1.1 должна оставаться ASCII при любом языке macOS.
            let reason = [200: "OK", 202: "Accepted", 400: "Bad Request", 401: "Unauthorized",
                          403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
                          406: "Not Acceptable", 408: "Request Timeout", 411: "Length Required",
                          413: "Content Too Large", 415: "Unsupported Media Type",
                          417: "Expectation Failed", 431: "Request Header Fields Too Large",
                          504: "Gateway Timeout"][status] ?? ""
            var head = "HTTP/1.1 \(status) \(reason)\r\nConnection: close\r\nCache-Control: no-store\r\n"
            if status == 200 { head += "Content-Type: application/json\r\n" }
            if status == 401 { head += "WWW-Authenticate: Bearer\r\n" }
            if status == 405 { head += "Allow: POST\r\n" }
            head += "Content-Length: \(data?.count ?? 0)\r\n\r\n"
            // Очередь отправки TCP сохраняет порядок. Передаём тело отдельно,
            // чтобы не копировать крупный JSON с результатом в буфер заголовков.
            let header = Data(head.utf8)
            if data != nil { connection.send(content: header, completion: .idempotent) }
            connection.send(content: data ?? header, contentContext: .finalMessage, isComplete: true,
                            completion: .contentProcessed { [weak self] _ in self?.close() })
        }
    }
}

private extension UInt8 {
    var isASCIIHex: Bool {
        (48...57).contains(self) || (65...70).contains(self) || (97...102).contains(self)
    }
}
