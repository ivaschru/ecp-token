import Foundation
import LocalAuthentication

// Отдельная аппаратная проверка для Mac с Touch ID. Используем новый
// идентификатор и случайные данные, без Рутокена и системного запроса
// отпечатка. Все действия относятся только к созданной тестом записи.
@main
struct TouchPINTests {
    static func main() throws {
        guard TouchPIN.available else {
            print("Нет настроенного Touch ID. Проверка Secure Enclave пропущена.")
            return
        }
        let serial = "test-" + UUID().uuidString
        let mock = NSMutableData(data: Data(UUID().uuidString.utf8))
        let blob = try TouchPIN.seal(mock, serial: serial)
        let pending = PINSource.remember(serial, blob)
        let touch = PINSource.touch(serial)
        precondition(!TouchPIN.contains(serial))
        precondition(pending.complete(accepted: false, rejected: true) == nil)
        precondition(!TouchPIN.contains(serial))
        try checkRecord(serial, pending, touch)
        precondition(!TouchPIN.contains(serial))
        print("Touch ID. Отказ входа, запись после успеха, запрет фонового доступа, обрыв, удаление.")
    }

    static func checkRecord(_ serial: String, _ pending: PINSource, _ touch: PINSource) throws {
        defer { try? TouchPIN.forget(serial) }
        guard pending.complete(accepted: true, rejected: false) == nil,
              TouchPIN.contains(serial) else { throw TouchPIN.Failure.storage }

        let context = LAContext()
        context.interactionNotAllowed = true
        do {
            _ = try TouchPIN.read(serial, authentication: context)
            throw TestError.unattendedAccess
        } catch let failure as LAError where failure.code == .notInteractive {
            // При выключенном UI требуется именно отказ аутентификации.
            // Ошибка распаковки или чтения записи не засчитывается как успех.
        }
        guard touch.complete(accepted: false, rejected: false) == nil,
              TouchPIN.contains(serial),
              touch.complete(accepted: false, rejected: true) != nil,
              !TouchPIN.contains(serial) else { throw TouchPIN.Failure.storage }
    }

    enum TestError: Error { case unattendedAccess }
}
