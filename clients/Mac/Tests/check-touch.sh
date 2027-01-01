#!/bin/bash
# Проверка отдельной тестовой записи в Связке ключей текущего пользователя.
# Запускается явно на Mac с Touch ID. Не требует Рутокена и не запрашивает
# отпечаток. При обычном запуске check.sh аппаратная проверка не выполняется.
set -euo pipefail
cd "$(dirname "$0")/.."
identity="${SIGN_IDENTITY:?Укажите Developer ID Application для тестовой программы}"
scratch=$(mktemp -d)
trap 'rm -r "$scratch"' EXIT
app="$scratch/Check.app"
contents="$app/Contents"
mkdir -p "$contents/MacOS"

# Сохраняем условия подписанного приложения, но используем отдельный
# идентификатор. Тест обращается только к случайному номеру с префиксом test-.
cp Info.plist "$contents/"
plutil -replace CFBundleIdentifier -string ru.ravelin-ai.ecptoken.mac.probe "$contents/Info.plist"
plutil -replace CFBundleExecutable -string Check "$contents/Info.plist"
xcrun swiftc -parse-as-library TouchPIN.swift Tests/TouchPINTests.swift -o "$contents/MacOS/Check"
codesign --force --options runtime --sign "$identity" --timestamp=none "$app"
"$contents/MacOS/Check"
