// Проверка без запуска приложения и без доступа к устройству. В check.sh
// читаем исходные .strings. Тот же тест с путём к Podpis.app проверяет,
// что Xcode упаковал все переводы, системный запрос NFC и privacy manifest.
import Foundation

let source = URL(fileURLWithPath: "App", isDirectory: true)
let built = CommandLine.arguments.dropFirst().first.map { URL(fileURLWithPath: $0, isDirectory: true) }
let languages = ["ru", "en-GB", "uk"]

func plist(_ url: URL) throws -> [String: Any] {
    let bytes = try Data(contentsOf: url)
    return try PropertyListSerialization.propertyList(from: bytes, format: nil) as! [String: Any]
}

func strings(_ root: URL, _ locale: String, _ file: String) throws -> [String: String] {
    try plist(root.appendingPathComponent("\(locale).lproj/\(file).strings")) as! [String: String]
}

// Все подстановки в приложении позиционно последовательные. Даже если
// перевод выглядит правильно, неверный тип аргумента может прервать вызов
// stringWithFormat, в том числе в сообщении о результате смены PIN.
let formats = try NSRegularExpression(pattern: #"%[0-9.]*l?[@Xudf]"#)
func placeholders(_ string: String) -> [String] {
    let all = NSRange(string.startIndex..., in: string)
    return formats.matches(in: string, range: all).map { (string as NSString).substring(with: $0.range) }
}

let russian = try strings(source, "ru", "Localizable")
precondition(russian.allSatisfy { $0 == $1 })
let literal = try NSRegularExpression(pattern: #"(?:tokenText|NSLocalizedString)\(@?"([^"]*)""#)
var used = Set<String>()
for file in try FileManager.default.contentsOfDirectory(at: source, includingPropertiesForKeys: nil)
    where ["swift", "m", "h"].contains(file.pathExtension) {
    let code = try String(contentsOf: file, encoding: .utf8)
    for match in literal.matches(in: code, range: NSRange(code.startIndex..., in: code)) {
        let key = (code as NSString).substring(with: match.range(at: 1))
        used.insert(key.replacingOccurrences(of: "\\n", with: "\n"))
    }
}
precondition(used == Set(russian.keys), "Строки расходятся с исходниками: \(used.symmetricDifference(russian.keys))")

for language in languages {
    let table = try strings(source, language, "Localizable")
    let info = try strings(source, language, "InfoPlist")
    precondition(!info["NFCReaderUsageDescription", default: ""].isEmpty)
    precondition(!info["NSFaceIDUsageDescription", default: ""].isEmpty)
    precondition(info["CFBundleDisplayName"] == "ЭЦП Токен")
    precondition(Set(table.keys) == used)
    for (key, value) in table {
        precondition(!value.isEmpty && placeholders(key) == placeholders(value), "\(language): \(key)")
        precondition(key.hasPrefix(" ") == value.hasPrefix(" ") && key.hasSuffix(" ") == value.hasSuffix(" "),
                     "\(language): \(key)")
    }
    if let built {
        let packed = try strings(built, language, "Localizable")
        let packedInfo = try strings(built, language, "InfoPlist")
        precondition(table == packed && info == packedInfo)
    }
}
// Проверяем файлы из собранного приложения отдельно от проекта.
// Если Xcode пропустит один из ресурсов, строка в интерфейсе останется,
// но пользователь не получит документ. Сравнение ловит и усечение текста.
let noticesPath = source.appendingPathComponent("ThirdPartyNotices.txt")
let notices = try Data(contentsOf: noticesPath)
let contents = String(decoding: notices, as: UTF8.self)
for expected in ["Apache License", "END OF TERMS AND CONDITIONS", "PCSC-lite", "Boost Software License", "Copyright 2022 Aktiv Co."] {
    precondition(contents.contains(expected), expected)
}
if let built {
    let included = try Data(contentsOf: built.appendingPathComponent("ThirdPartyNotices.txt"))
    let agreement = try Data(contentsOf: built.appendingPathComponent("License_Agreement.pdf"))
    let original = try Data(contentsOf: URL(fileURLWithPath: "Vendor/License_Agreement.pdf"))
    precondition(included == notices && agreement == original)
}
let privacy = try plist((built ?? source).appendingPathComponent("PrivacyInfo.xcprivacy"))
let types = privacy["NSPrivacyAccessedAPITypes"] as! [[String: Any]]
precondition(types.contains {
    $0["NSPrivacyAccessedAPIType"] as? String == "NSPrivacyAccessedAPICategorySystemBootTime" &&
    ($0["NSPrivacyAccessedAPITypeReasons"] as? [String])?.contains("35F9.1") == true
})
print("Локализация. \(used.count) строк для \(languages.joined(separator: ", ")), подстановки, Face ID, NFC и privacy manifest.")
