import Foundation
import AppKit
import Security
import Darwin

// В этом приложении нет SDK Рутокена, подписания или интерфейса.
// Единственный возможный ответ на запрос – отказ. Все имена изолированы.
struct Document { let name: String; let bytes: Data }
@main enum LaunchTest {
    static var server: MCPHTTP?
    @MainActor static func main() throws {
        let service = MCPAccess.shared.service
        guard service.hasPrefix("ru.ravelin-ai.test-local-"), service == Bundle.main.bundleIdentifier else { exit(78) }
        let cmd = CommandLine.arguments.dropFirst().first
        if cmd == "--agent" {
            DispatchQueue.global().async {
                exit(AgentCommand.run(Array(CommandLine.arguments.dropFirst(2))))
            }
            dispatchMain()
        }
        if cmd == "setup" {
            _ = try MCPAccess.shared.key(create: true)
            UserDefaults.standard.set(true, forKey:MCPAccess.preference)
            UserDefaults.standard.synchronize()
            return
        }
        if cmd == "clean" {
            UserDefaults.standard.removePersistentDomain(forName:service)
            UserDefaults.standard.synchronize()
            let q: [CFString:Any] = [kSecClass:kSecClassGenericPassword,kSecAttrService:service,kSecAttrAccount:"loopback",kSecAttrSynchronizable:false]
            let status = SecItemDelete(q as CFDictionary)
            guard (status == errSecSuccess || status == errSecItemNotFound),SecItemCopyMatching(q as CFDictionary,nil) == errSecItemNotFound else {exit(70)}
            print("Keychain очистка подтверждена.")
            return
        }
        guard UserDefaults.standard.bool(forKey:MCPAccess.preference) else {exit(61)}
        let app = NSApplication.shared
        let secret = try MCPAccess.shared.key(create: false)
        let listener = try MCPHTTP(port:MCPAccess.port,secret:secret) { data, answer in
            Task.detached {
                answer(await MCPProtocol.handle(data) { action in
                    switch action {
                    case .submit(let batch): return .report(batch.id,.declined,[])
                    case .query(let id,_): return .report(id,.declined,[])
                    }
                })
            }
        }
        server=listener
        listener.start { result in if case .failure = result { exit(77) } }
        DispatchQueue.main.asyncAfter(deadline:.now()+13) {exit(0)}
        app.run()
    }
}
