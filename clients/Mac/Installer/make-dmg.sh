#!/bin/bash
# Формируем один DMG для Intel и Apple Silicon из уже подписанного приложения.
# Весь каталог вывода временный. Сборка не изменяет установленное приложение.
# Аргументы – путь к .app и каталог сборки. SIGN_IDENTITY и NOTARY_PROFILE
# обозначают существующие записи Связки ключей. Данные входа не экспортируем.
set -euo pipefail
src="$(cd "$(dirname "$0")" && pwd)"
app="$(cd "$1" && pwd)"
mkdir -p "$2"
out="$(cd "$2" && pwd)"
name="$out/EcpToken-Mac-Universal.dmg"
: "${SIGN_IDENTITY:?Developer ID Application}" "${NOTARY_PROFILE:?notarytool profile}"
codesign --verify --deep --strict "$app"
xcrun stapler validate "$app"
archs=" $(xcrun lipo -archs "$app/Contents/MacOS/TokenMac") "
[[ "$archs" == *" arm64 "* && "$archs" == *" x86_64 "* ]]
xcrun swift "$src/InstallerBackground.swift" "$out"
# Не скрываем расширение через FinderInfo. Лишние атрибуты каталога .app
# приводят к отказу строгой проверки codesign после упаковки.
dmgbuild -s "$src/installer-layout.py" -D "app=$app" -D "background=$out/background.png" 'ЭЦП Токен' "$name"
codesign --force --timestamp --sign "$SIGN_IDENTITY" "$name"
hdiutil verify "$name" > /dev/null
mkdir -p "$out/check"
hdiutil attach -readonly -noautoopen -nobrowse -mountpoint "$out/check" "$name" > /dev/null
# После проверки stapler метаданные могут ещё кратковременно индексироваться.
# Даём системе отпустить образ и не применяем принудительное размонтирование.
detach_image() {
    for delay in 1 2 3; do
        if hdiutil detach "$out/check" >/dev/null; then return 0; fi
        sleep "$delay"
    done
    return 1
}
trap detach_image EXIT
test "$(readlink "$out/check/Applications")" = /Applications
codesign --verify --strict --deep "$out/check/ЭЦП Токен.app"
xcrun stapler validate "$out/check/ЭЦП Токен.app"
test -f "$out/check/.DS_Store"
test -f "$out/check/.background.tiff"
detach_image
trap - EXIT
# Билет приложения не заменяет проверку внешнего образа. После прикрепления
# билета байты DMG изменятся, поэтому только итоговый образ подписываем Sparkle.
xcrun notarytool submit "$name" --keychain-profile "$NOTARY_PROFILE" --wait --output-format json > "$out/notary.json"
cat "$out/notary.json"
test "$(plutil -extract status raw "$out/notary.json")" = Accepted
xcrun stapler staple "$name"
xcrun stapler validate "$name"
codesign --verify --strict "$name"
spctl -a -t open --context context:primary-signature -vv "$name"
shasum -a 256 "$name"
wc -c "$name"
