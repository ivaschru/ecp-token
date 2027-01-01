import Foundation
import LocalAuthentication
import Security

// В тесте подставляем ответы Keychain без чтения настоящих записей. Данные
// получает только операция с явным kSecReturnData и отдельным LAContext.
struct PINVault {
    typealias Query = [String: Any]
    var find: (Query) -> (OSStatus, Any?) = { query in
        var value: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &value)
        return (status, value)
    }
    var add: (Query) -> OSStatus = { SecItemAdd($0 as CFDictionary, nil) }
    var update: (Query, Query) -> OSStatus = {
        SecItemUpdate($0 as CFDictionary, $1 as CFDictionary)
    }
    var remove: (Query) -> OSStatus = { SecItemDelete($0 as CFDictionary) }

    // Имя службы и формат номера из 1.1 (23) не меняем. Отдельная служба
    // содержит по одной несекретной метке на носитель. Она нужна, чтобы
    // «Мой Рутокен» мог показать список без биометрии и подключённого токена.
    private let service = "ru.ravelin-ai.PodpisNFC.signing-pin.v1"
    private func item(_ serial: String? = nil, marker: Bool = false) -> Query {
        var query: Query = [kSecClass as String: kSecClassGenericPassword,
                            kSecAttrService as String: marker ? service + ".index" : service]
        if let serial { query[kSecAttrAccount as String] = serial }
        return query
    }

    private func attributes(_ query: Query, all: Bool) -> (OSStatus, Any?) {
        let context = LAContext()
        context.interactionNotAllowed = true
        var request = query
        request[kSecUseAuthenticationContext as String] = context
        request[kSecMatchLimit as String] = all ? kSecMatchLimitAll : kSecMatchLimitOne
        request[kSecReturnAttributes as String] = true
        return find(request)
    }

    // Не выводим наличие PIN из результата перечисления всех паролей.
    // На iPhone со сборкой 23 первое сохранение могло пройти, а список
    // без показа Face ID был пустым. При адресном запросе защищённой
    // записи требование интерактивного доступа означает, что можно
    // предложить Face ID. Это НЕ разрешение передать PIN на токен.
    func contains(_ serial: String) -> Bool {
        if attributes(item(serial, marker: true), all: false).0 == errSecSuccess { return true }
        let status = attributes(item(serial), all: false).0
        return status == errSecSuccess || status == errSecInteractionNotAllowed
    }

    func serials(including connected: String? = nil) -> [String] {
        var numbers = Set<String>()
        // Старые записи до первого использования могут не иметь метки.
        // Сбой перечисления одной службы не обнуляет результаты другой.
        for marker in [true, false] {
            let (status, value) = attributes(item(marker: marker), all: true)
            if status == errSecSuccess, let rows = value as? [NSDictionary] {
                for row in rows {
                    if let number = row[kSecAttrAccount] as? String { numbers.insert(number) }
                }
            }
        }
        if let connected, contains(connected) { numbers.insert(connected) }
        return numbers.sorted()
    }

    // Метка не содержит PIN, его хеша, сертификата или документа. Как и
    // пароль, остаётся только на этом устройстве с кодом блокировки.
    @discardableResult private func mark(_ serial: String) -> OSStatus {
        var marker = item(serial, marker: true)
        marker[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        marker[kSecValueData as String] = Data([1])
        let status = add(marker)
        return status == errSecDuplicateItem ? errSecSuccess : status
    }

    func save(_ buffer: NSMutableData, serial: String, access: SecAccessControl) -> OSStatus {
        var record = item(serial)
        record[kSecAttrAccessControl as String] = access
        record[kSecValueData as String] = buffer
        var status = add(record)
        if status == errSecDuplicateItem {
            // Обновляем только данные уже защищённой записи. Не удаляем
            // предыдущий PIN при отказе или отмене системной проверки.
            // Здесь буфер уже принят самим Рутокеном в единственном C_Login.
            status = update(item(serial), [kSecValueData as String: buffer])
        }
        guard status == errSecSuccess else { return status }
        return mark(serial)
    }

    func forget(_ serial: String) -> OSStatus {
        for marker in [false, true] {
            let status = remove(item(serial, marker: marker))
            if status != errSecSuccess && status != errSecItemNotFound { return status }
        }
        return errSecSuccess
    }

    enum Unlock {
        case opened(NSMutableData)
        case missing
        case denied(OSStatus)
    }

    // Отдельный контекст на каждое нажатие. Ни метка, ни чтение атрибутов
    // не участвуют в расшифровке. PIN выдаёт сама Связка ключей после
    // биометрии. При отмене не меняем ни запись, ни остаток попыток.
    func unlock(serial: String, context: LAContext) -> Unlock {
        var request = item(serial)
        request[kSecUseAuthenticationContext as String] = context
        request[kSecReturnData as String] = true
        let (status, value) = find(request)
        if status == errSecItemNotFound {
            // Например, запись с biometryCurrentSet стала недействительна
            // после смены набора лиц. Удаляем только устаревшую метку.
            _ = remove(item(serial, marker: true))
            return .missing
        }
        guard status == errSecSuccess else { return .denied(status) }
        guard let data = value as? Data, !data.isEmpty else { return .denied(errSecDecode) }
        mark(serial)
        return .opened(NSMutableData(data: data))
    }
}

enum SavedPIN {
    enum Source { case manual, remember, biometric }
    static let vault = PINVault()

    static var method: String? {
        let context = LAContext()
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else { return nil }
        switch context.biometryType {
        case .faceID: return "Face ID"
        case .touchID: return "Touch ID"
        default: return nil
        }
    }

    @discardableResult static func forget(_ serial: String) -> Bool {
        vault.forget(serial) == errSecSuccess
    }

    // Не даём ошибке Keychain изменить ответ токена. Не повторяем C_Login
    // или подпись даже в случае, когда первый пакет завершился только частично.
    static func finish(_ operation: SigningOperation) -> OSStatus {
        defer {
            if let bytes = operation.verifiedPIN {
                bytes.resetBytes(in: NSRange(location: 0, length: bytes.length))
                bytes.length = 0
            }
        }
        guard let serial = operation.expectedTokenSerial else { return errSecSuccess }
        if operation.usingSavedPIN && operation.pinRejected { return vault.forget(serial) }
        guard operation.loginSucceeded, let bytes = operation.verifiedPIN else { return errSecSuccess }
        guard let access = SecAccessControlCreateWithFlags(nil,
                  kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil) else {
            return errSecParam
        }
        return vault.save(bytes, serial: serial, access: access)
    }
}
