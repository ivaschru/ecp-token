import Foundation
import Darwin

// Автономный процесс без приложения, моста USB и настоящих данных.
// xcrun swiftc -parse-as-library MCPHTTP.swift Tests/MCPHTTPTests.swift -o "$scratch/http"
// Первый сервер получает порт от ОС. Остальные проверяют занятость и возврат
// именно этого порта. Никогда не отправляем запрос, пока не подняли свой сервер.
@main
struct MCPHTTPTests {
    static func main() throws {
        let secret = UUID().uuidString
        let probe = Probe()
        let server = try MCPHTTP(port: 0, secret: secret, handler: probe.handle)
        let port = try launch(server).get()
        defer { server.stop() }
        check(port != 0, "динамический порт")
        let host = "127.0.0.1:\(port)"
        let auth = "Authorization: Bearer \(secret)"
        let mime = "Content-Type: application/json; charset=utf-8"
        let accept = "Accept: application/json, text/event-stream"
        let start = "POST /mcp HTTP/1.1\r\nHost: \(host)\r\n"
        let json = #"{"message":"Тест"}"#
        let valid = "\(start)\(auth)\r\n\(mime)\r\n\(accept)\r\n"
        let idle = Client(port)
        idle.write(start)
        let second = try MCPHTTP(port: port, secret: UUID().uuidString, handler: probe.handle)
        if case .success = launch(second) { fail("повторная привязка к занятому порту") }
        second.stop()

        // Заголовки и тело могут идти отдельно. Нарочно не досылаем тело
        // в ошибочных запросах, чтобы проверить момент отказа до загрузки.
        func reject(_ status: Int, _ head: String, _ name: String) {
            let c = Client(port)
            c.write(head + "\r\n")
            c.expect(status, name)
        }
        let length = "Content-Length: 12345\r\n"
        reject(401, start + length, "нет авторизации")
        reject(401, start + "Expect: 100-continue\r\n" + length, "Expect до авторизации")
        reject(401, start + "Authorization: Bearer \(UUID().uuidString)\r\n" + length, "другой секрет")
        reject(401, start + "Authorization: Basic \(secret)\r\n" + length, "другая схема")
        reject(400, valid.replacingOccurrences(of: host, with: "localhost:\(port)") + length, "Host")
        reject(400, valid + "Host: \(host)\r\n" + length, "повтор Host")
        reject(400, valid + "\(auth)\r\n" + length, "повтор Authorization")
        reject(403, valid + "Origin: http://\(host).invalid\r\n" + length, "чужой Origin")
        reject(403, start + "Origin: null\r\n" + length, "Origin до авторизации")
        reject(404, valid.replacingOccurrences(of: "/mcp", with: "/mcp/") + length, "путь")
        for method in ["GET", "DELETE"] {
            reject(405, valid.replacingOccurrences(of: "POST", with: method), method)
        }
        reject(400, valid + "MCP-Protocol-Version: unknown\r\n" + length, "версия")
        reject(415, valid.replacingOccurrences(of: mime, with: "Content-Type: text/plain") + length, "MIME")
        reject(406, valid.replacingOccurrences(of: accept, with: "Accept: text/event-stream") + length, "SSE")
        reject(406, valid.replacingOccurrences(of: accept, with: "Accept: */*, application/json;q=0") + length, "q=0")
        reject(411, valid, "нет длины")
        reject(400, valid + "Content-Length: -1\r\n", "отрицательная длина")
        reject(400, valid + length + length, "двойная длина")
        reject(400, valid + length + "Transfer-Encoding: chunked\r\n", "конфликт длины и chunked")
        reject(413, valid + "Content-Length: 67108865\r\n", "64 МиБ + байт")
        reject(413, valid + "Content-Length: 9999999999999999999999\r\n", "переполнение")
        reject(431, valid + "X: " + String(repeating: "a", count: 16400) + "\r\n", "длинный заголовок")
        let chunks = valid + "Transfer-Encoding: chunked\r\n\r\n"
        let over = Client(port)
        over.write(chunks + "1\r\n{\r\n4000000\r\n")
        over.expect(413, "сумма блоков")
        let broken = Client(port)
        broken.write(chunks + "X\r\n")
        broken.expect(400, "длина блока")
        let partial = Client(port)
        partial.write(valid + length + "\r\n{")
        partial.endRequest()
        check(partial.read().isEmpty, "оборванное тело")
        check(probe.count == 0, "данные до завершения запроса дошли до обработчика")

        // Ломаем границы CRLF, UTF-8 и самих блоков. Ответ повторяет байты
        // запроса. Повторный вызов completion не создаёт вторую отправку.
        func send(_ body: String, _ c: Client, head: String) {
            c.write(head + "Content-Length: \(body.utf8.count)\r\n\r\n" + body)
        }
        for version in ["2025-03-26", "2025-06-18", "2025-11-25"] {
            let c = Client(port)
            let head = valid + "Origin: http://\(host)\r\nMCP-Protocol-Version: \(version)\r\n"
            c.fragments(head + "Content-Length: \(json.utf8.count)\r\n\r\n" + json)
            c.expect(200, version, body: json)
        }
        let chunked = Client(port)
        chunked.fragments(chunks + "1\r\n{\r\n1\r\n}\r\n0\r\n\r\n")
        chunked.expect(200, "chunked", body: "{}")
        let expect = Client(port)
        expect.write(valid + "Content-Length: 2\r\nExpect: 100-continue\r\n\r\n")
        expect.waitContinue()
        expect.write("{}")
        expect.expect(200, "Expect после авторизации", body: "{}")
        let notification = Client(port)
        send(Probe.notification, notification, head: valid.replacingOccurrences(of: accept, with: "Accept: */*"))
        notification.expect(202, "уведомление")
        let big = Client(port)
        big.write(valid + "Content-Length: 67108864\r\n\r\n[")
        let padding = Data(repeating: 32, count: 65536)
        for _ in 0..<1023 { big.write(padding) }
        big.write(padding.prefix(65534))
        big.write("]")
        big.expect(200, "точно 64 МиБ", body: "[]")
        check(probe.count == 7, "число переданных тел")
        idle.expect(408, "тайм-аут заголовков")

        // Останавливаем сервер во время ожидания решения пользователя и
        // во время приёма тела. Поздний callback не должен возобновить обмен.
        let pending = Client(port)
        send(Probe.wait, pending, head: valid)
        check(probe.entered.wait(timeout: .now() + 5) == .success, "ожидание обработчика")
        let loading = Client(port)
        loading.write(valid + length + "\r\n{")
        server.stop()
        check(pending.read().isEmpty && loading.read().isEmpty, "закрытие активных клиентов")
        probe.finish?()
        let replacement = try MCPHTTP(port: port, secret: secret, handler: probe.handle)
        let rebound = try launch(replacement).get()
        check(rebound == port, "повторная привязка после остановки")
        let after = Client(rebound)
        send(json, after, head: valid)
        after.expect(200, "после остановки", body: json)
        check(probe.count == 9, "число операций после остановки")
        replacement.stop()
        print("MCPHTTP OK – loopback, авторизация, MCP, фрагменты, 64 МиБ, тайм-аут, остановка и повторный запуск")
    }

    static func launch(_ server: MCPHTTP) -> Result<UInt16, Error> {
        let ready = DispatchSemaphore(value: 0)
        var result: Result<UInt16, Error>?
        server.start { state in result = state; ready.signal() }
        guard ready.wait(timeout: .now() + 5) == .success, let result else { fail("запуск") }
        return result
    }
}

private final class Probe {
    static let notification = #"{"method":"notifications/initialized"}"#
    static let wait = #"{"method":"wait"}"#
    private let lock = NSLock()
    private var calls = 0
    var count: Int { lock.withLock { calls } }
    let entered = DispatchSemaphore(value: 0)
    var finish: (() -> Void)?

    func handle(_ data: Data, _ reply: @escaping (Data?) -> Void) {
        check(!Thread.isMainThread, "обработчик на главном потоке")
        lock.withLock { calls += 1 }
        if data.count == 67108864, data.first == 91, data.last == 93 {
            reply(Data("[]".utf8))
        } else if data == Data(Self.wait.utf8) {
            finish = { reply(data) }
            entered.signal()
        } else {
            reply(data == Data(Self.notification.utf8) ? nil : data)
            reply(Data("{}".utf8))
        }
    }
}

// Низкоуровневый клиент намеренно не исправляет HTTP-заголовки за тест.
private final class Client {
    private let fd = socket(AF_INET, SOCK_STREAM, 0)
    init(_ port: UInt16) {
        var one: Int32 = 1
        var timeout = timeval(tv_sec: 22, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout.size(ofValue: one)))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout.size(ofValue: timeout)))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let result = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        check(result == 0, "подключение к loopback")
    }
    deinit { Darwin.close(fd) }
    func endRequest() { Darwin.shutdown(fd, SHUT_WR) }
    func write(_ text: String) { write(Data(text.utf8)) }
    func write(_ data: Data) {
        data.withUnsafeBytes { buffer in
            var offset = 0
            while offset < buffer.count {
                let n = Darwin.send(fd, buffer.baseAddress! + offset, buffer.count - offset, 0)
                check(n > 0, "отправка")
                offset += n
            }
        }
    }
    func fragments(_ text: String) {
        for byte in text.utf8 { write(Data([byte])); usleep(150) }
    }
    func waitContinue() {
        var byte: UInt8 = 0
        for expected in "HTTP/1.1 100 Continue\r\n\r\n".utf8 {
            check(Darwin.recv(fd, &byte, 1, 0) == 1 && byte == expected, "ожидание 100 Continue")
        }
    }
    func read() -> String {
        var bytes = [UInt8](repeating: 0, count: 4096)
        var result = Data()
        while true {
            let n = Darwin.recv(fd, &bytes, bytes.count, 0)
            if n == 0 || (n == -1 && errno == ECONNRESET) { break }
            check(n > 0, "ожидание ответа")
            result.append(contentsOf: bytes.prefix(n))
        }
        return String(decoding: result, as: UTF8.self)
    }
    func expect(_ status: Int, _ name: String, body: String = "") {
        let parts = read().components(separatedBy: "\r\n\r\n")
        let head = parts[0]
        check(head.hasPrefix("HTTP/1.1 \(status) "), name)
        check(parts.count == 2 && parts[1] == body, name + " – тело")
        check(head.contains("Cache-Control: no-store"), name + " – кеш")
        check(head.contains("Content-Length: \(body.utf8.count)"), name + " – длина")
        if status == 200 { check(head.contains("Content-Type: application/json"), name + " – JSON") }
        if status == 401 { check(head.contains("WWW-Authenticate: Bearer"), name + " – Bearer") }
        if status == 405 { check(head.contains("Allow: POST"), name + " – POST") }
    }
}

private func check(_ valid: Bool, _ name: String) { if !valid { fail(name) } }
private func fail(_ name: String) -> Never { print("MCPHTTP FAILED – \(name)"); exit(1) }
