import Foundation
import CryptoKit
import LocalAuthentication
import Security

// Связка ключей входа в macOS содержит только зашифрованный пакет.
// В нём нет закрытого ключа Рутокена. Отдельный ключ Secure Enclave
// открывает PIN лишь на создавшем его Mac и при прежнем наборе отпечатков.
enum TouchPIN {
    private struct Envelope: Codable {
        let protectedKey: Data
        let encapsulatedKey: Data
        let ciphertext: Data
    }

    enum Failure: LocalizedError {
        case storage, unavailable
        var errorDescription: String? {
            switch self {
            case .storage: return "Не удалось обратиться к Связке ключей этого Mac."
            case .unavailable: return "Touch ID недоступен. Введите PIN Рутокена."
            }
        }
    }

    static var available: Bool {
        let context = LAContext()
        return SecureEnclave.isAvailable &&
            context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) &&
            context.biometryType == .touchID
    }

    private static let service = "ru.ravelin-ai.ecptoken.mac.touchpin.v1"
    private static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    // Для двух сертификатов на одном носителе PIN один. Номер устройства
    // входит также в контекст HPKE, чтобы перестановка записей между
    // устройствами не расходовала попытку входа на другом токене.
    private static func context(_ serial: String) -> Data {
        Data((service + "/" + serial).utf8)
    }

    static func seal(_ pin: NSMutableData, serial: String) throws -> Data {
        guard let policy = SecAccessControlCreateWithFlags(nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryCurrentSet], nil)
        else { throw Failure.unavailable }
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: policy)
        var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: context(serial))
        // Заимствуем буфер ровно на время seal. Затем он принадлежит одной
        // SigningOperation и стирается мостом при входе, отмене или ошибке.
        let bytes = Data(bytesNoCopy: pin.mutableBytes, count: pin.length, deallocator: .none)
        let box = try Envelope(protectedKey: key.dataRepresentation,
            encapsulatedKey: sender.encapsulatedKey, ciphertext: sender.seal(bytes))
        return try PropertyListEncoder().encode(box)
    }

    // Новый LAContext для каждого отдельного подтверждения. Проверку
    // отпечатка требует сам ключ при открытии пакета, в том числе если
    // приложение уже получало разрешение для предыдущей подписи.
    static func open(_ record: Data, serial: String, authentication: LAContext) throws -> Data {
        let box = try PropertyListDecoder().decode(Envelope.self, from: record)
        let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: box.protectedKey, authenticationContext: authentication)
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: suite,
            info: context(serial), encapsulatedKey: box.encapsulatedKey)
        return try recipient.open(box.ciphertext)
    }

    // Установленная версия с Developer ID использует локальную связку
    // входа без синхронизации. За биометрию отвечает ключ Secure Enclave.
    // Другие сервисы и учётные записи в запрос удаления не попадают.
    private static func query(_ serial: String) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: serial]
    }

    static func contains(_ serial: String) -> Bool {
        SecItemCopyMatching(query(serial) as CFDictionary, nil) == errSecSuccess
    }

    static func save(_ record: Data, serial: String) throws {
        var entry = query(serial)
        entry[kSecValueData] = record
        entry[kSecAttrLabel] = "ЭЦП Токен · Touch ID"
        var result = SecItemAdd(entry as CFDictionary, nil)
        if result == errSecDuplicateItem {
            result = SecItemUpdate(query(serial) as CFDictionary, [kSecValueData: record] as CFDictionary)
        }
        guard result == errSecSuccess else { throw Failure.storage }
    }

    static func read(_ serial: String, authentication: LAContext) throws -> Data {
        var request = query(serial)
        request[kSecReturnData] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(request as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { throw Failure.storage }
        return try open(data, serial: serial, authentication: authentication)
    }

    static func forget(_ serial: String) throws {
        let status = SecItemDelete(query(serial) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.storage }
    }
}

// До успешного C_Login зашифрованная запись живёт только в памяти.
// Сетевые и аппаратные ошибки не интерпретируем как неверный PIN.
enum PINSource {
    case manual
    case remember(String, Data)
    case touch(String)

    var expectedSerial: String? {
        switch self {
        case .manual: return nil
        case let .remember(serial, _), let .touch(serial): return serial
        }
    }

    func complete(accepted: Bool, rejected: Bool) -> String? {
        switch self {
        case let .remember(serial, data) where accepted:
            do { try TouchPIN.save(data, serial: serial) }
            catch { return "PIN не сохранён. При следующей подписи введите его вручную." }
        case let .touch(serial) where rejected:
            do { try TouchPIN.forget(serial) }
            catch { return "Не удалось удалить старый PIN. Выберите ручной ввод." }
            return "Сохранённый PIN удалён с Mac. Повторного входа не было."
        default: break
        }
        return nil
    }
}
