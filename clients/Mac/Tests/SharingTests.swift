import AppKit

// Используем отдельный буфер обмена, чтобы проверка не подменяла то, что
// пользователь скопировал в другой программе. Для файлов нужен изолированный
// TMPDIR, который создаёт check.sh.
@main
struct SharingTests {
    @MainActor
    static func main() throws {
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let start = Date()
        let doc = Document(name: "Образец.png", bytes: Data("Снимок".utf8))
        let signature = Data([0, 4, 8, 0, 10])
        for onlySignature in [true, false] {
            let item = try Export(verified: [(doc, signature)], format: .detached, signaturesOnly: onlySignature)
            let paths = item.files.map { $0 as NSURL }
            let files = SharedFiles(root: Export.root, board: board)
            let before = files.generation
            // Проверяем оба порядка. Одна служба присылает didShareItems
            // сразу после записи, другая закрывает меню до публикации URL.
            if onlySignature { files.retain(item.id, since: before, now: start) }
            board.clearContents()
            precondition(board.writeObjects(paths))
            if !onlySignature { files.retain(item.id, since: before, now: start) }
            files.collect(now: start.addingTimeInterval(5))
            // Новый экземпляр читает только состояние из временной папки.
            let restored = SharedFiles(root: Export.root, board: board)
            restored.collect(now: start.addingTimeInterval(900))
            let urls = board.readObjects(forClasses: [NSURL.self]) as! [URL]
            precondition(urls.count == (onlySignature ? 1 : 2))
            let sig = try Data(contentsOf: urls.first(where: { $0.pathExtension == "sig" })!)
            precondition(sig == signature)
            if !onlySignature {
                let image = try Data(contentsOf: urls.first(where: { $0.pathExtension == "png" })!)
                precondition(image == doc.bytes)
            }
            board.clearContents()
            board.setString("Другое содержимое", forType: .string)
            restored.collect(now: start.addingTimeInterval(901))
            precondition(FileManager.default.fileExists(atPath: item.files.last!.path))
            restored.collect(now: start.addingTimeInterval(1202))
            precondition(!FileManager.default.fileExists(atPath: item.folder.path))
            precondition(board.string(forType: .string) == "Другое содержимое")
        }
        print("Поделиться. Отдельная .sig и комплект читаются после закрытия меню и восстановления состояния. Временные файлы удалены после замены буфера.")
    }
}
