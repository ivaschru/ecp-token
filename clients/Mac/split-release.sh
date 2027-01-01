#!/bin/bash
# Вход – результат build.sh и два пустых каталога для отдельных публикаций.
# Секреты остаются в Связке ключей. Сценарий подписывает приложение,
# но не отправляет его в Apple и не выкладывает файлы в интернет.
set -euo pipefail
out="${1:?Путь к результату build.sh}"
identity="${SIGN_IDENTITY:?Укажите Developer ID Application}"
for arch in arm64 x86_64; do
    # Каждый ZIP содержит одно приложение с тем же bundle ID и набором
    # ресурсов. ditto выбирает готовую часть Mach-O в том числе у SDK,
    # XPC и Sparkle, сохраняя символьные ссылки Versions и тексты лицензий.
    dest="$out/$arch"
    mkdir "$dest"
    app="$dest/ЭЦП Токен.app"
    ditto --arch "$arch" "$out/ЭЦП Токен.app" "$app"
    # Все прежние установки с исходным адресом были на Apple Silicon.
    # Старый канал сохраняем. Для Intel задаём собственный до подписи.
    if [[ "$arch" == x86_64 ]]; then
        plutil -replace SUFeedURL -string 'https://ravelin-ai.ru/digital-signature/mac/appcast-intel.xml' "$app/Contents/Info.plist"
    fi
    fw="$app/Contents/Frameworks"
    sp="$fw/Sparkle.framework/Versions/B"
    for child in "$sp"/XPCServices/*.xpc "$sp"/Autoupdate "$sp"/Updater.app "$fw"/*.framework "$app"; do
        codesign --force --sign "$identity" --options runtime --timestamp "$child"
    done
    # Отказ до нотарификации, если пакет оказался смешанным или код
    # вложенного помощника подписан неверно. Для Sparkle это существенно
    # при установке будущих обновлений, а не только при первом запуске.
    while IFS= read -r -d '' file; do
        if [[ "$(file -b "$file")" == Mach-O* ]]; then
            [[ "$(xcrun lipo -archs "$file")" == "$arch" ]] || { echo "$file" >&2; exit 1; }
        fi
    done < <(find "$app" -type f -print0)
    codesign --verify --strict --deep "$app"
    ditto -c -k --keepParent "$app" "$dest/Notary-$arch.zip"
done
