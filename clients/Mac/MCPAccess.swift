import Foundation
import CryptoKit
import Security

// Только флаг включения попадает в настройки. Пароль Bearer живёт в связке
// ключей входа отдельно от PIN Рутокена. Он общий для обычного HTTP-клиента
// и встроенной команды --agent, работающей под той же подписью Developer ID.
struct MCPAccess {
    static let shared = MCPAccess(service: "ru.ravelin-ai.ecptoken.mac.mcp.v1")
    static let port: UInt16 = 17843
    static let preference = "restoreMCP"
    let service: String

    private var query: [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service,
         kSecAttrAccount: "loopback", kSecAttrSynchronizable: false]
    }

    enum Failure: LocalizedError {
        case storage
        var errorDescription: String? {
            "Ключ MCP недоступен. Разблокируйте связку ключей входа и повторите включение."
        }
    }

    private func fresh() -> Data {
        SymmetricKey(size: .bits256).withUnsafeBytes { Data($0) }
    }

    private func encode(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    func key(create: Bool) throws -> String {
        var request = query
        request[kSecReturnData] = true
        var answer: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &answer)
        if status == errSecSuccess, let data = answer as? Data, data.count == 32 {
            return encode(data)
        }
        // Ошибка доступа не должна разрывать существующие подключения.
        // Создание возможно только при первом явном включении в приложении.
        guard create && status == errSecItemNotFound else { throw Failure.storage }
        let bytes = fresh()
        var entry = query
        entry[kSecValueData] = bytes
        entry[kSecAttrLabel] = "ЭЦП Токен · Локальный MCP"
        let added = SecItemAdd(entry as CFDictionary, nil)
        if added == errSecDuplicateItem { return try key(create: false) }
        guard added == errSecSuccess else { throw Failure.storage }
        return encode(bytes)
    }

    // Сначала заменяем существующую запись, затем обновляем слушатель.
    // При отказе Связки ключей предыдущий пароль продолжает работать.
    func replace() throws -> String {
        let bytes = fresh()
        guard SecItemUpdate(query as CFDictionary, [kSecValueData: bytes] as CFDictionary) == errSecSuccess
        else { throw Failure.storage }
        return encode(bytes)
    }
}
