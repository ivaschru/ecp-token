import Foundation
import CryptoKit

// Единственный формат данных на границе агента и приложения. Дескрипторы
// файлов, адреса в Finder, сертификаты, PIN и команды токена сюда не входят.
struct MCPSubmission {
    let id: UUID
    let documents: [Document]
    let attached: Bool
    let fingerprints: [SHA256.Digest]
}

enum MCPAction {
    case submit(MCPSubmission)
    case query(UUID, signatures: Bool)
}

struct MCPResult {
    let name: String
    let data: Data
}

enum MCPState: String {
    case pending, signing, signed, partial, declined, failed
}

enum MCPReply {
    case report(UUID, MCPState, [MCPResult])
    case problem(String)
}

// JSON и Base64 разбираем вне главного потока. Обработчик принимает только
// три типизированные операции. Даже корректный tools/call не приводит к входу
// на Рутокен. Всё, что касается подписи, остаётся в обычном окне приложения.
enum MCPProtocol {
    typealias Object = [String: Any]
    static let versions = ["2025-11-25", "2025-06-18", "2025-03-26"]
    static let maxFiles = 256
    static let tools: [Object] = {
        let id: Object = ["type": "string", "format": "uuid",
            "description": "Новый UUID для пакета. Сохраните его для проверки статуса и получения подписей."]
        let file: Object = ["type": "object", "required": ["name", "dataBase64"],
            "additionalProperties": false, "properties": [
                "name": ["type": "string", "description": "Имя исходного файла без пути, кроме .sig"],
                "dataBase64": ["type": "string", "contentEncoding": "base64",
                               "description": "Байты исходного файла в Base64, без префикса data:"]
            ]]
        func tool(_ name: String, _ description: String, submit: Bool = false) -> Object {
            var props: Object = ["requestId": id]
            if submit {
                props["files"] = ["type": "array", "minItems": 1, "maxItems": maxFiles, "items": file] as Object
                props["format"] = ["type": "string", "enum": ["detached", "attached"], "default": "detached"] as Object
            }
            let schema: Object = ["type": "object", "properties": props, "additionalProperties": false,
                                  "required": submit ? ["requestId", "files"] : ["requestId"]]
            return ["name": name, "description": description, "inputSchema": schema,
                    "annotations": ["readOnlyHint": !submit, "destructiveHint": false,
                                    "idempotentHint": true, "openWorldHint": false]]
        }
        return [
            tool("request_signature", "Передать файлы в «ЭЦП Токен» на этом Mac. Владелец рассматривает пакет и подтверждает его в приложении. Не запрашивайте PIN. Повторяйте тот же пакет с тем же requestId. Лимит всего HTTP-запроса 64 МиБ.", submit: true),
            tool("signature_status", "Узнать состояние заявки. pending – ждёт владельца, signing – подписание, signed или partial – есть результат, declined – отказ, failed – ошибка. Не повторяйте подписание самостоятельно."),
            tool("get_signatures", "Получить готовые .sig как signatures с name и dataBase64. Доступны 15 минут после подписания, пока сервер включён.")
        ]
    }()

    static func handle(_ data: Data, dispatch: (MCPAction) async -> MCPReply) async -> Data? {
        let raw: Any
        do { raw = try JSONSerialization.jsonObject(with: data, options: .fragmentsAllowed) }
        catch { return failure(nil, -32700, "Ошибка разбора JSON.") }
        guard let request = raw as? Object, request["jsonrpc"] as? String == "2.0" else {
            return failure(nil, -32600, "Ожидается запрос JSON-RPC 2.0.")
        }
        guard let method = request["method"] as? String else {
            // У сервера нет исходящих запросов. Ответы клиента, как и
            // уведомления, не должны порождать встречный вызов.
            if request["id"] != nil && (request["result"] != nil || request["error"] != nil) { return nil }
            return failure(nil, -32600, "Нет метода JSON-RPC.")
        }
        // Уведомления не выполняют действий. В частности, tools/call без id
        // нельзя превратить в невидимую заявку, не получив ответ.
        guard let id = request["id"] else { return nil }
        guard id is String || ((id as? NSNumber).map {
            CFGetTypeID($0) != CFBooleanGetTypeID() && $0.doubleValue.rounded() == $0.doubleValue
        } == true) else { return failure(nil, -32600, "Неверный id.") }
        let params = request["params"] as? Object
        var result: Object
        switch method {
        case "initialize":
            guard let version = params?["protocolVersion"] as? String else {
                return failure(id, -32602, "Укажите версию протокола.")
            }
            result = ["protocolVersion": versions.contains(version) ? version : versions[0],
                      "capabilities": ["tools": ["listChanged": false]],
                      "serverInfo": ["name": "ecp-token", "version":
                        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "dev"],
                      "instructions": "Подпись требует решения владельца в приложении. Никогда не передавайте PIN или ключ доступа в аргументах инструмента."]
        case "ping": result = [:]
        case "tools/list": result = ["tools": tools]
        case "tools/call":
            guard let name = params?["name"] as? String, tools.contains(where: { $0["name"] as? String == name }) else {
                return failure(id, -32602, "Инструмент не найден.")
            }
            do {
                let action = try parse(name, params?["arguments"] as? Object)
                result = render(await dispatch(action))
            } catch { result = render(.problem(error.localizedDescription)) }
        default: return failure(id, -32601, "Неизвестный метод.")
        }
        return encode(["jsonrpc": "2.0", "id": id, "result": result])
    }

    private static func parse(_ tool: String, _ args: Object?) throws -> MCPAction {
        func invalid(_ message: String) -> NSError {
            NSError(domain: "MCP.Input", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
        }
        guard let args, let rawID = args["requestId"] as? String, let id = UUID(uuidString: rawID) else {
            throw invalid("Нужен requestId в формате UUID.")
        }
        if tool != "request_signature" {
            guard args.count == 1 else { throw invalid("Допустим только requestId.") }
            return .query(id, signatures: tool == "get_signatures")
        }
        guard Set(args.keys).isSubset(of: ["requestId", "files", "format"]),
              let files = args["files"] as? [Object], (1...maxFiles).contains(files.count),
              let format = (args["format"] ?? "detached") as? String,
              format == "attached" || format == "detached" else {
            throw invalid("Нужны requestId и от 1 до \(maxFiles) файлов. Допустимые форматы – detached и attached.")
        }
        var names = Set<String>()
        var documents = [Document]()
        var fingerprints = [SHA256.Digest]()
        for file in files {
            // Имя используют Quick Look и экспорт. Исключаем выход из
            // временной папки и подмену видимого расширения управляющими
            // символами. Оставляем место для суффикса .sig на диске.
            guard file.count == 2, let name = file["name"] as? String,
                  !name.isEmpty, name.utf8.count <= 251,
                  name != ".", name != "..", !name.lowercased().hasSuffix(".sig"),
                  name == name.trimmingCharacters(in: .whitespacesAndNewlines),
                  name.rangeOfCharacter(from: CharacterSet(charactersIn: "/\\:")) == nil,
                  name.rangeOfCharacter(from: .controlCharacters.union(.newlines)) == nil,
                  names.insert(name.lowercased()).inserted else {
                throw invalid("Нужны разные имена исходных файлов без путей и расширения .sig.")
            }
            guard let base64 = file["dataBase64"] as? String, let bytes = Data(base64Encoded: base64) else {
                throw invalid("Содержимое каждого файла нужно передать в dataBase64.")
            }
            documents.append(Document(name: name, bytes: bytes))
            fingerprints.append(SHA256.hash(data: bytes))
        }
        return .submit(MCPSubmission(id: id, documents: documents, attached: format == "attached",
                                     fingerprints: fingerprints))
    }

    private static func render(_ reply: MCPReply) -> Object {
        switch reply {
        case let .problem(message):
            return ["isError": true, "content": [["type": "text", "text": message]]]
        case let .report(id, status, signatures):
            var payload: Object = ["requestId": id.uuidString.lowercased(), "status": status.rawValue]
            if !signatures.isEmpty {
                payload["signatures"] = signatures.map { ["name": $0.name, "dataBase64": $0.data.base64EncodedString()] }
            }
            // Старые клиенты читают text, новые – structuredContent.
            return ["isError": false, "structuredContent": payload,
                    "content": [["type": "text", "text": String(decoding: encode(payload), as: UTF8.self)]]]
        }
    }

    private static func failure(_ id: Any?, _ code: Int, _ message: String) -> Data {
        encode(["jsonrpc": "2.0", "id": id ?? NSNull(), "error": ["code": code, "message": message] as Object])
    }

    private static func encode(_ object: Object) -> Data {
        // Ответы содержат лишь JSON-примитивы и идентификатор из разобранного JSON.
        (try? JSONSerialization.data(withJSONObject: object, options: .withoutEscapingSlashes)) ??
            Data(#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"Ошибка ответа."}}"#.utf8)
    }
}
