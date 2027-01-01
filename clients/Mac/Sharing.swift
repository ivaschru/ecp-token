import AppKit

// Системное меню macOS получает URL временных снимков только после команды
// «Поделиться». Выбор сервиса и адресата остаётся у владельца. Служба
// может читать файлы асинхронно уже после закрытия всплывающего меню.
@MainActor
final class Sharing: NSObject, NSSharingServicePickerDelegate, NSSharingServiceDelegate {
    private static var pending = [UUID: Sharing]()
    private let before = SharedFiles.current.generation
    private let files: Export
    private let picker: NSSharingServicePicker
    private weak var desk: Desk?

    private init(_ files: Export, desk: Desk) {
        self.files = files
        self.desk = desk
        self.picker = NSSharingServicePicker(items: files.files)
        super.init()
        picker.delegate = self
    }

    static func show(_ files: Export, desk: Desk) {
        let session = Sharing(files, desk: desk)
        guard let window = NSApp.mainWindow, let view = window.contentView else {
            try? FileManager.default.removeItem(at: files.folder)
            return
        }
        pending[files.id] = session
        let anchor = view.convert(window.mouseLocationOutsideOfEventStream, from: nil)
        let rect = NSRect(origin: anchor, size: NSSize(width: 1, height: 1))
        session.picker.show(relativeTo: rect, of: view, preferredEdge: .minY)
    }

    nonisolated func sharingServicePicker(_ sharingServicePicker: NSSharingServicePicker,
                              delegateFor sharingService: NSSharingService) -> (any NSSharingServiceDelegate)? { self }

    nonisolated func sharingServicePicker(_ sharingServicePicker: NSSharingServicePicker,
                              didChoose service: NSSharingService?) {
        if service == nil { Task { @MainActor in self.close() } }
    }

    func sharingService(_ sharingService: NSSharingService, didShareItems items: [Any]) { close() }

    func sharingService(_ sharingService: NSSharingService, didFailToShareItems items: [Any], error: Error) {
        if (error as NSError).code != NSUserCancelledError { desk?.issue = error.localizedDescription }
        close()
    }

    private func close() {
        // Выбор службы и её завершение могут прийти независимо. Передаём
        // владение папкой ровно один раз, не удаляя URL из буфера обмена.
        guard Self.pending.removeValue(forKey: files.id) != nil else { return }
        SharedFiles.current.retain(files.id, since: before)
        SharedFiles.current.resume()
    }

    static func cleanUp() {
        for session in Array(pending.values) { session.close() }
    }
}

extension Desk {
    func share(_ pairs: [Delivery], includeFiles: Bool) {
        let form: SignatureFormat = attached ? .attached : .detached
        run("Готовим файлы…", {
            try Export(verified: pairs.map { ($0.source, $0.signature) }, format: form, signaturesOnly: !includeFiles)
        }) { Sharing.show($0, desk: self) }
    }
}
