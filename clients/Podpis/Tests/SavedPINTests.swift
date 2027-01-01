import Foundation
import LocalAuthentication
import Security

// Тестовая модель ответа моста. Этот файл не включён в приложение.
// Ни один из методов ниже не обращается к реальному Рутокену или PIN.
final class SigningOperation {
    var verifiedPIN: NSMutableData?
    var expectedTokenSerial: String?
    var usingSavedPIN = false
    var pinRejected = false
    var loginSucceeded = false
}

@main struct SavedPINTests {
    static func main() {
        let serial = "000000000000000A"
        let alternate = "000000000000000B"
        let service = "ru.ravelin-ai.PodpisNFC.signing-pin.v1"
        let account = kSecAttrAccount as String
        let kind = kSecAttrService as String
        let value = kSecValueData as String
        let acl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                  .biometryCurrentSet, nil)!
        let synthetic = NSMutableData(length: 8)!
        let context = LAContext()
        var fileExists = true
        var marker = false
        var updates = 0
        var reads = 0
        var removals = 0
        var unlockStatus = errSecUserCanceled
        var updateStatus = errSecSuccess

        // Симулируем расхождение в 23. Перечисление скрывает защищённый
        // элемент, точечный запрос требует Face ID, повторный Add видит дубликат.
        let store = PINVault(find: { query in
            let isIndex = query[kind] as? String == service + ".index"
            let requested = query[account] as? String
            if query[kSecReturnData as String] as? Bool == true {
                precondition(!isIndex && requested == serial)
                precondition(query[kSecUseAuthenticationContext as String] as? LAContext === context)
                reads += 1
                return (unlockStatus, unlockStatus == errSecSuccess ? synthetic : nil)
            }
            precondition((query[kSecUseAuthenticationContext as String] as? LAContext)?.interactionNotAllowed == true)
            if requested == nil {
                if isIndex && marker { return (errSecSuccess, [[account: serial]]) }
                return (errSecInteractionNotAllowed, nil)
            }
            if requested != serial { return (errSecItemNotFound, nil) }
            if isIndex { return (marker ? errSecSuccess : errSecItemNotFound, nil) }
            return (fileExists ? errSecInteractionNotAllowed : errSecItemNotFound, nil)
        }, add: { record in
            precondition(record[account] as? String == serial)
            if record[kind] as? String == service {
                precondition(record[kSecAttrAccessControl as String] != nil && record[value] as? NSMutableData === synthetic)
                if fileExists { return errSecDuplicateItem }
                fileExists = true
            } else {
                precondition(record[value] as? Data == Data([1]))
                if marker { return errSecDuplicateItem }
                marker = true
            }
            return errSecSuccess
        }, update: { query, changes in
            precondition(query[kind] as? String == service && query[account] as? String == serial)
            precondition(changes.count == 1 && changes[value] as? NSMutableData === synthetic)
            updates += 1
            return updateStatus
        }, remove: { query in
            precondition(query[account] as? String == serial)
            if query[kind] as? String == service { fileExists = false; removals += 1 }
            else { marker = false }
            return errSecSuccess
        })
        precondition(store.serials().isEmpty && store.contains(serial))
        precondition(!store.contains(alternate) && store.serials(including: serial) == [serial] && reads == 0)
        guard case .denied(errSecUserCanceled) = store.unlock(serial: serial, context: context) else { fatalError() }
        precondition(reads == 1 && !marker && fileExists)
        unlockStatus = errSecSuccess
        guard case .opened(let data) = store.unlock(serial: serial, context: context) else { fatalError() }
        precondition(data.length == synthetic.length && marker && store.serials() == [serial])
        precondition(store.save(synthetic, serial: serial, access: acl) == errSecSuccess)
        precondition(updates == 1 && removals == 0 && reads == 2)
        updateStatus = errSecAuthFailed
        precondition(store.save(synthetic, serial: serial, access: acl) == errSecAuthFailed)
        precondition(removals == 0 && marker && fileExists)
        fileExists = false
        unlockStatus = errSecItemNotFound
        guard case .missing = store.unlock(serial: serial, context: context) else { fatalError() }
        precondition(!marker && !store.contains(serial) && removals == 0)
        precondition(store.save(synthetic, serial: serial, access: acl) == errSecSuccess)
        precondition(store.contains(serial) && marker && store.serials() == [serial])
        precondition(store.forget(serial) == errSecSuccess && !marker && !fileExists && removals == 1)
        print("PIN. Скрытая запись 23, поиск по номеру, отмена, перенос, повторная запись, отказ обновления и удаление.")
    }
}
