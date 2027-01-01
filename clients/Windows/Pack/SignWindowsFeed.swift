// Утилита издателя на Mac. Команда init выводит только открытый ключ.
// xcrun swift SignWindowsFeed.swift init
// xcrun swift SignWindowsFeed.swift sign releases.win.json update.json "$PUBLIC_KEY"
// PUBLIC_KEY — опубликованный ключ из клиента Windows, его можно передавать открыто.
import CryptoKit
import Foundation
import Security

private typealias SigningKey = Curve25519.Signing.PrivateKey
private struct Failure: Error {
    let message: String
    init(_ message: String) { self.message = message }
}

private func signingKey(create: Bool) throws -> SigningKey {
    // Отдельная запись для Windows. Поиск не зависит от пути к скрипту.
    // Секрет не передаётся сборщику, не записывается на диск вне Связки ключей.
    let item: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: "ru.ravelin-ai.ecptoken.windows.release",
        kSecAttrAccount as String: "Ed25519-v1"
    ]
    var query = item
    query[kSecReturnData as String] = true
    var data: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &data)
    if status == errSecItemNotFound && create {
        var entry = item
        entry[kSecAttrLabel as String] = "ЭЦП Токен для Windows – обновления Ed25519"
        entry[kSecValueData as String] = SigningKey().rawRepresentation
        let result = SecItemAdd(entry as CFDictionary, nil)
        guard result == errSecSuccess || result == errSecDuplicateItem else {
            throw Failure("Не удалось сохранить ключ выпуска в Связке ключей (\(result)).")
        }
        // Даже при одновременной инициализации берём фактически сохранённый ключ.
        return try signingKey(create: false)
    }
    guard status == errSecSuccess, let bytes = data as? Data else {
        throw Failure("Ключ выпуска недоступен в Связке ключей (\(status)).")
    }
    return try SigningKey(rawRepresentation: bytes)
}

private struct Feed: Decodable {
    struct Asset: Decodable {
        let PackageId, `Type`, FileName, SHA256: String
        let Size: Int
    }
    let Assets: [Asset]
}

private func sign(input: URL, output: URL, expected: String, key: SigningKey) throws {
    // Случайная смена пары ключей прервёт обновления уже установленных клиентов.
    guard key.publicKey.rawRepresentation == Data(base64Encoded: expected) else {
        throw Failure("Открытый ключ не совпадает с ключом выпуска Windows.")
    }
    let payload = try Data(contentsOf: input)
    let feed = try JSONDecoder().decode(Feed.self, from: payload)
    guard feed.Assets.count == 1, let asset = feed.Assets.first,
          asset.PackageId == "Ravelin.EcpToken", asset.Type == "Full",
          asset.FileName.hasSuffix(".nupkg"), !asset.FileName.contains("/"),
          !asset.FileName.contains("\\") else {
        throw Failure("В ленте ожидается один полный пакет Ravelin.EcpToken рядом с JSON.")
    }
    let package = input.deletingLastPathComponent().appendingPathComponent(asset.FileName)
    guard output.standardizedFileURL != input.standardizedFileURL,
          output.standardizedFileURL != package.standardizedFileURL else {
        throw Failure("Для подписанной ленты укажите отдельный файл.")
    }
    let bytes = try Data(contentsOf: package, options: .mappedIfSafe)
    let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    guard asset.Size == bytes.count, asset.SHA256.lowercased() == digest else {
        throw Failure("Размер или SHA-256 пакета отличается от записи в ленте.")
    }

    // Подписываем исходные байты vpk, включая пробелы и переводы строк.
    // Клиент сначала проверяет подпись и только затем читает поля ленты.
    let signature = try key.signature(for: payload)
    let envelope = ["payload": payload.base64EncodedString(), "signature": signature.base64EncodedString()]
    try JSONEncoder().encode(envelope).write(to: output, options: .atomic)
}

do {
    let args = CommandLine.arguments
    if args.count == 2 && args[1] == "init" {
        print(try signingKey(create: true).publicKey.rawRepresentation.base64EncodedString())
    } else if args.count == 5 && args[1] == "sign" {
        try sign(input: URL(fileURLWithPath: args[2]), output: URL(fileURLWithPath: args[3]),
                 expected: args[4], key: signingKey(create: false))
    } else {
        throw Failure("Команды: init или sign releases.win.json update.json PUBLIC_KEY")
    }
} catch {
    // Не выводим содержимое запросов Security и аргументы командной строки.
    let message = (error as? Failure)?.message ?? "Проверьте JSON ленты, файл пакета и доступ к ключу выпуска."
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}
