#!/bin/bash
# Универсальная сборка для Mac с Apple Silicon и Intel. Путь вывода задаётся снаружи,
# чтобы объектные файлы и загруженные зависимости не попадали в исходники.
set -euo pipefail
cd "$(dirname "$0")"
base="$(pwd)"
src="$base/../Podpis"
out="${1:?Укажите отдельную папку сборки}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
vendor="$src/Vendor"
sparkle="${SPARKLE_DIR:-$out/Sparkle}"
if [[ ! -f "$vendor/Trust/root.crt" || ! -f "$vendor/License_Agreement.pdf" ]]; then (cd "$src"; bash prepare.sh); fi
if [[ ! -d "$sparkle/Sparkle.xcframework" ]]; then
    # Это тот же двоичный артефакт, чью контрольную сумму публикует Package.swift 2.10.1.
    curl -fsSL "https://github.com/sparkle-project/Sparkle/releases/download/2.10.1/Sparkle-for-Swift-Package-Manager.zip" -o "$out/Sparkle.zip"
    echo "4c2e48a3e50ebcc2c88a58a4c7264a1a99c3c31857ce754357afb9cdb323022a  $out/Sparkle.zip" | shasum -c -a 256
    ditto -x -k "$out/Sparkle.zip" "$sparkle"
fi
app="$out/ЭЦП Токен.app"
bin="$app/Contents/MacOS"
fw="$app/Contents/Frameworks"
res="$app/Contents/Resources"
mkdir -p "$bin" "$fw" "$res"
cp Info.plist "$app/Contents/"
ditto "$vendor/Trust" "$res/Trust"
# Условия распространения и уведомления идут в том же подписанном пакете,
# что и библиотеки. Оба процессора используют общие ресурсы и фреймворки.
cp "$vendor/License_Agreement.pdf" "$src/App/ThirdPartyNotices.txt" "$res/"
cp "$sparkle/LICENSE" "$res/Sparkle-LICENSE.txt"
# Все размеры иконки собираются из исходного знака iOS. Дубликатов PNG
# в репозитории и постоянной копии иконки для каждого масштаба нет.
icon="$out/Token.iconset"
mkdir -p "$icon"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        suffix=''
        if [[ "$scale" == 2 ]]; then suffix='@2x'; fi
        sips -z "$((size*scale))" "$((size*scale))" "$src/App/Assets.xcassets/AppIcon.appiconset/Token.png" --out "$icon/icon_${size}x$size$suffix.png" >/dev/null
    done
done
iconutil -c icns "$icon" -o "$res/Token.icns"
cp "$src/App/Assets.xcassets/BrandTile.imageset/BrandTile.png" "$res/Badge.png"
args=()
link=()
for name in rtpkcs11ecp libcrypto rtengine Sparkle; do
    path="$vendor/$name.xcframework/macos-arm64_x86_64"
    if [[ "$name" == Sparkle ]]; then path="$sparkle/Sparkle.xcframework/macos-arm64_x86_64"; fi
    args+=(-F "$path" -I "$path/$name.framework/Headers")
    link+=(-framework "$name")
    # Сохраняем структуру Versions и относительные символьные ссылки фреймворка.
    ditto "$path/$name.framework" "$fw/$name.framework"
done
# Обе части собираем одним SDK. Swift импортирует мост с целевой ABI,
# поэтому объектные файлы Objective-C нельзя переиспользовать между ними.
# lipo объединяет только основной бинарник. Поставщики уже выпустили
# универсальные фреймворки, их не пересобираем и не меняем состав.
for cpu in arm64 x86_64; do
    target="$cpu-apple-macosx14.0"
    for unit in Token Verification; do
        xcrun clang -O2 -target "$target" -fobjc-arc -DPODPIS_MAC=1 "${args[@]}" \
            -c "$src/App/$unit.m" -o "$out/$unit-$cpu.o"
    done
    xcrun swiftc -whole-module-optimization -swift-version 5 -D PODPIS_MAC -target "$target" -O -parse-as-library \
        -import-objc-header "$src/App/Token.h" "$src/App/FileSupport.swift" \
        "$src/App/CertificateReminders.swift" "$src/App/VerificationView.swift" ./*.swift \
        "$out/Token-$cpu.o" "$out/Verification-$cpu.o" "${args[@]}" "${link[@]}" \
        -Xlinker -rpath -Xlinker '@executable_path/../Frameworks' -o "$out/TokenMac-$cpu"
done
# После склейки подпись должна охватывать обе архитектуры. В том числе
# проверяем, что у каждого зависимого фреймворка есть обе части.
xcrun lipo -create "$out/TokenMac-arm64" "$out/TokenMac-x86_64" -output "$bin/TokenMac"
for name in rtpkcs11ecp libcrypto rtengine Sparkle; do
    archs=" $(xcrun lipo -archs "$fw/$name.framework/$name") "
    [[ "$archs" == *" arm64 "* && "$archs" == *" x86_64 "* ]] || { echo "$name: $archs" >&2; exit 1; }
done
# У внутренних сборок временная метка не нужна. Распространяемая сборка
# должна получить доверенную метку времени и пройти отдельную нотарификацию.
sign=(--force --sign "${SIGN_IDENTITY:--}" --options runtime)
if [[ "${DISTRIBUTE:-0}" == 1 ]]; then sign+=(--timestamp); else sign+=(--timestamp=none); fi
sp="$fw/Sparkle.framework/Versions/B"
for child in "$sp"/XPCServices/*.xpc "$sp"/Autoupdate "$sp"/Updater.app "$fw"/*.framework "$app"; do
    codesign "${sign[@]}" "$child"
done
codesign --verify --deep --strict --verbose=2 "$app"
