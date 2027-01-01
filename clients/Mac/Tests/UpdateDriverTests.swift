import AppKit
import Sparkle

// Запускается в одноразовом .app с отдельным идентификатором и ключом.
// Участвуют настоящие SPUUpdater и загрузчик Sparkle. Подменены только
// адреса двух серверов, действия человека и точка завершения проверки.
@MainActor
final class Probe: UpdateDriver {
    let scenario = CommandLine.arguments[1]
    // В режиме live любой запрос к резерву означает сбой первого источника.
    // Для mirror только первый XML отвечает локальной ошибкой. Дальнейшие
    // запросы Sparkle идут на настоящую ленту и DMG из GitHub Releases.
    override var primaryFeed: String? {
        scenario == "live" ? super.primaryFeed : CommandLine.arguments[2] + "/main.xml"
    }
    override var mirrorFeed: String {
        if scenario == "live" { exit(71) }
        return scenario == "mirror" ? super.mirrorFeed : CommandLine.arguments[2] + "/mirror.xml"
    }
    var offers = 0
    var errors = 0
    var cycles = 0

    override func showUserInitiatedUpdateCheck(cancellation: @escaping () -> Void) {}
    override func showDownloadInitiated(cancellation: @escaping () -> Void) {
        if scenario == "cancel" { cancellation() }
    }
    override func showDownloadDidReceiveExpectedContentLength(_ length: UInt64) {}
    override func showDownloadDidReceiveData(ofLength length: UInt64) {}
    override func showUpdateNotFoundWithError(_ error: Error, acknowledgement: @escaping () -> Void) {
        acknowledgement()
    }
    override func presentFailure(_ error: Error, acknowledgement: @escaping () -> Void) {
        errors += 1
        acknowledgement()
    }
    override func presentOffer(_ item: SUAppcastItem, state: SPUUserUpdateState,
                               reply: @escaping (SPUUserUpdateChoice) -> Void) {
        offers += 1
        reply(scenario == "decline" ? .dismiss : .install)
    }
    func updater(_ updater: SPUUpdater, didDownloadUpdate item: SUAppcastItem) {
        // Тест не распаковывает и тем более не устанавливает данные.
        if scenario == "live" || scenario == "mirror" {
            let host = scenario == "live" ? "ravelin-ai.ru" : "github.com"
            guard item.versionString == CommandLine.arguments[3], item.fileURL?.host == host,
                  item.signingValidationStatus == .succeeded else { exit(72) }
        }
        finish("download")
    }
    override func updater(_ updater: SPUUpdater, didFinishUpdateCycleFor check: SPUUpdateCheck, error: Error?) {
        cycles += 1
        super.updater(updater, didFinishUpdateCycleFor: check, error: error)
        if !usingMirror {
            precondition(feedURLString(for: updater) == primaryFeed)
            finish("end")
        }
    }
    func finish(_ reason: String) -> Never {
        print(reason, offers, errors, cycles)
        exit(0)
    }
}

@main enum UpdateTest {
    @MainActor static func main() throws {
        _ = NSApplication.shared
        let driver = Probe(hostBundle: .main, delegate: nil)
        let updater = SPUUpdater(hostBundle: .main, applicationBundle: .main, userDriver: driver, delegate: driver)
        try updater.start()
        if driver.scenario == "background" || driver.scenario == "auto" {
            updater.checkForUpdatesInBackground()
        } else {
            updater.checkForUpdates()
        }
        withExtendedLifetime(updater) { RunLoop.main.run() }
    }
}
