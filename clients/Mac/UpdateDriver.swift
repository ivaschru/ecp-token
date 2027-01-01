import AppKit
import Sparkle

/// Один объект обслуживает меню, настройки и проверки по расписанию.
/// SPUUpdater удерживает свой userDriver, а delegate у Sparkle слабый.
/// Между запусками остаются только штатные настройки обновления.
@MainActor
class UpdateDriver: SPUStandardUserDriver, SPUUpdaterDelegate {
    static func startUpdater() -> SPUUpdater {
        let driver = UpdateDriver(hostBundle: .main, delegate: nil)
        let updater = SPUUpdater(hostBundle: .main, applicationBundle: .main,
                                 userDriver: driver, delegate: driver)
        do {
            try updater.start()
        } catch {
            // Ошибку конфигурации нельзя исправить сменой сервера.
            DispatchQueue.main.async { NSApp.presentError(error) }
        }
        return updater
    }

    // Оба адреса зашиты в подписанное приложение. Вторая лента подписана
    // отдельно и содержит прямую ссылку на тот же DMG в GitHub Releases.
    // Не записываем выбор в UserDefaults или updater.feedURL. Иначе один
    // сетевой сбой навсегда переключил бы пользователя на GitHub.
    var primaryFeed: String? { Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") as? String }
    var mirrorFeed: String { "https://raw.githubusercontent.com/ivaschru/ecp-token/main/mac/appcast.xml" }
    private(set) var usingMirror = false

    func feedURLString(for updater: SPUUpdater) -> String? {
        usingMirror ? mirrorFeed : primaryFeed
    }

    /// Версия и подпись из проверенной ленты определяют точный установщик.
    /// URL на двух площадках различается. Один номер версии не исключает
    /// пересборку, поэтому согласие нельзя переносить только по номеру.
    private struct Package: Equatable {
        let build: String
        let signature: String

        init?(_ item: SUAppcastItem) {
            guard item.signingValidationStatus == .succeeded,
                  let enclosure = item.propertiesDictionary["enclosure"] as? [String: Any],
                  let signature = enclosure["sparkle:edSignature"] as? String,
                  !signature.isEmpty else { return nil }
            self.build = item.versionString
            self.signature = signature
        }
    }
    private var approved: Package?

    override func showUpdateFound(with item: SUAppcastItem, state: SPUUserUpdateState,
                                  reply: @escaping (SPUUserUpdateChoice) -> Void) {
        if usingMirror, state.stage == .notDownloaded, let approved, approved == Package(item) {
            // Человек уже выбрал установку именно этого файла. Закрываем
            // индикатор повторной проверки перед штатным прогрессом загрузки.
            super.dismissUpdateInstallation()
            reply(.install)
        } else {
            presentOffer(item, state: state) { [weak self] choice in
                self?.approved = choice == .install && state.stage == .notDownloaded ? Package(item) : nil
                reply(choice)
            }
        }
    }

    // Отделяем окна Sparkle от решения о повторе. В интеграционном тесте
    // вместо окон фиксируются вопросы пользователю и окончательная ошибка.
    func presentOffer(_ item: SUAppcastItem, state: SPUUserUpdateState,
                      reply: @escaping (SPUUserUpdateChoice) -> Void) {
        super.showUpdateFound(with: item, state: state, reply: reply)
    }

    func presentFailure(_ error: Error, acknowledgement: @escaping () -> Void) {
        super.showUpdaterError(error, acknowledgement: acknowledgement)
    }

    private func shouldRetry(_ error: Error) -> Bool {
        let issue = error as NSError
        guard !usingMirror, issue.domain == SUSparkleErrorDomain else { return false }
        // Sparkle оборачивает сетевые ошибки как ленты, так и DMG в
        // SUDownloadError. Не возобновляем отменённую пользователем загрузку.
        if let cause = issue.userInfo[NSUnderlyingErrorKey] as? URLError, cause.code == .cancelled {
            return false
        }
        // HTML вместо XML и испорченная лента требуют новой независимо
        // проверенной ленты. Ошибки установки и проверки подписи самого
        // приложения остаются штатными ошибками Sparkle.
        return issue.code == Int(SUError.downloadError.rawValue)
            || issue.code == Int(SUError.appcastParseError.rawValue)
            || issue.code == Int(SUError.appcastError.rawValue)
    }

    override func showUpdaterError(_ error: Error, acknowledgement: @escaping () -> Void) {
        // При ручной проверке Sparkle ждёт закрытия окна до завершения цикла.
        // Подтверждаем только первую сетевую ошибку, иначе без клика
        // пользователя управление никогда не дошло бы до didFinish.
        if shouldRetry(error) { acknowledgement() }
        else { presentFailure(error, acknowledgement: acknowledgement) }
    }

    func updater(_ updater: SPUUpdater, didFinishUpdateCycleFor check: SPUUpdateCheck, error: Error?) {
        guard let error, shouldRetry(error) else {
            usingMirror = false
            approved = nil
            return
        }
        // В didFinish Sparkle уже освободил предыдущую сессию. Повторяем
        // ровно один раз тем же способом, без собственного таймера, изменения
        // опций автоустановки или показа окна при фоновой проверке.
        usingMirror = true
        switch check {
        case .updates: updater.checkForUpdates()
        case .updatesInBackground: updater.checkForUpdatesInBackground()
        case .updateInformation: updater.checkForUpdateInformation()
        @unknown default:
            usingMirror = false
            approved = nil
        }
    }
}
