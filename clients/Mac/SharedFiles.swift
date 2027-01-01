import AppKit

// «Скопировать» кладёт в буфер ссылку на файл. Успех системной службы
// означает, что ссылка передана, но Telegram или Finder могут открыть её
// гораздо позже. Отслеживаем только счётчик изменений и типы буфера.
// Содержимое буфера пользователя не читаем и не меняем.
@MainActor
final class SharedFiles {
    static let current = SharedFiles(root: Export.root, board: .general)
    private let root: URL
    private let board: NSPasteboard
    private var timer: Task<Void, Never>?
    private var entries: [UUID: Entry] = [:]
    private var ledger: URL { root.appendingPathComponent(".mac-share.plist") }

    private struct Entry: Codable, Equatable {
        let before: Int?
        var change: Int?
        var release: Date
    }

    init(root: URL, board: NSPasteboard) {
        self.root = root
        self.board = board
        // Служебный файл в системном временном каталоге нужен для вставки
        // после выхода из приложения. В нём только UUID папок, счётчики и
        // сроки. Чужие каталоги, включая открытый Quick Look, не перебираем.
        if let data = try? Data(contentsOf: ledger),
           let saved = try? PropertyListDecoder().decode([UUID: Entry].self, from: data) {
            entries = saved
        }
    }

    var generation: Int { board.changeCount }

    func retain(_ id: UUID, since before: Int, now: Date = Date()) {
        // Служба может объявить fileURL чуть позже didShareItems и даже
        // после didChoose(nil). Держим ссылку до замены содержимого буфера
        // и даём получателю пять минут на отложенную загрузку после вставки.
        entries[id] = Entry(before: before, change: nil, release: now.addingTimeInterval(300))
        collect(now: now, forceWrite: true)
    }

    func collect(now: Date = Date(), forceWrite: Bool = false) {
        guard !entries.isEmpty else { return }
        let value = board.changeCount
        let filesOnBoard = board.types?.contains(.fileURL) == true
        var changed = forceWrite
        for (id, var entry) in entries {
            if let copy = entry.change {
                if copy == value { continue }
                entry.release = now.addingTimeInterval(300)
                // Помечаем предыдущую копию завершённой. Иначе последующее
                // копирование других файлов могло бы продлевать её срок.
                entry.change = nil
                entries[id] = Entry(before: nil, change: nil, release: entry.release)
                changed = true
            } else if now >= entry.release {
                let url = root.appendingPathComponent(id.uuidString, isDirectory: true)
                do { try FileManager.default.removeItem(at: url) }
                catch CocoaError.fileNoSuchFile { }
                catch { continue }
                entries.removeValue(forKey: id)
                changed = true
            } else if let before = entry.before, filesOnBoard && value != before && entry.release.timeIntervalSince(now) >= 285 {
                entry.change = value
                entries[id] = entry
                changed = true
            }
        }
        if changed {
            if entries.isEmpty { try? FileManager.default.removeItem(at: ledger) }
            else if let data = try? PropertyListEncoder().encode(entries) {
                try? data.write(to: ledger, options: [.atomic, .completeFileProtection])
            }
        }
    }

    func resume() {
        collect()
        guard timer == nil, !entries.isEmpty else { return }
        timer = Task { [weak self] in
            while let self, !self.entries.isEmpty {
                try? await Task.sleep(for: .seconds(5))
                if Task.isCancelled { break }
                self.collect()
            }
            self?.timer = nil
        }
    }
}
