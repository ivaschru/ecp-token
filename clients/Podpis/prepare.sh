#!/bin/bash
# Скачиваем только готовые фреймворки из манифестов производителя.
# В проект и в историю папки бинарные зависимости не входят.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p Vendor
scratch=$(mktemp -d)
trap 'rm -r "$scratch"' EXIT
fetch() {
    local name="$1" sha="$2" url="$3" target="Vendor/$1.xcframework"
    # Не заменяем уже установленную библиотеку. При обновлении версии нужны
    # одновременно новый SHA из Package.swift и проверка совместимости API.
    if [[ ! -d "$target" ]]; then
        curl --fail --silent --show-error --location --proto '=https' "$url" -o "$scratch/$name.zip"
        echo "$sha  $scratch/$name.zip" | shasum -a 256 -c -
        ditto -x -k "$scratch/$name.zip" "$scratch"
        codesign --verify --strict "$scratch/$name.xcframework"
        mv "$scratch/$name.xcframework" "$target"
    fi
    codesign --verify --strict "$target"
    codesign -dv "$target" 2>&1 | grep '^TeamIdentifier=TRCKC8GFT7$' >/dev/null
}
# https://github.com/AktivCo/swift-rtpkcs11ecp-binary 2.23.0
fetch rtpkcs11ecp 57f51188419cb603c5f3a744b84cb1b7127e36829750564612a07ca9da0e8840 'https://repo.rutoken.ru/repository/xcframework/releases/pkcs11ecp/rtpkcs11ecp-d82e5bcd1d1737429e6bc8f77be13d02b527b272.zip'
# https://github.com/AktivCo/swift-rtpcsc-binary 6.0.1
fetch RtPcsc a614f09e5e99264915efeb618729f3000bd2788202be6682ad3f503a1bb11d5b 'https://repo.rutoken.ru/repository/xcframework/releases/pcsc-ios/pcsc-ios-6489fbb9c8139f2abbc1de8ed9346434c17a21fb.zip'
# https://github.com/AktivCo/swift-rtengine-binary 3.3.6
fetch rtengine f701902bc62b23788c4f2cb48aefe6ac062c5cd52c894c6ce9095d81c80b53d6 'https://repo.rutoken.ru/repository/xcframework/releases/rtengine-3/rtengine-b0652fc697b7c1f5780a37df167635800cd637e2.zip'
# https://github.com/AktivCo/swift-rtlibcrypto-binary 3.5.4
fetch libcrypto 9cc6df4f999d9514d427f17feb559bd3ebf2e5f4ed7871c49a44403b1bc129c1 'https://repo.rutoken.ru/repository/xcframework/releases/libcrypto-3-shared/libcrypto-3-shared-c1eeb9406b6142148f267594197d853403d10208-34d2228c2e7fbd4fa8ffef57191551677109a537.zip'

# В комплект поставки входит соглашение именно той редакции, которую
# проверили для выпуска. В полной папке проекта используем исходную копию.
# Для отдельной копии Podpis допускаем те же байты с сайта производителя.
# Изменение текста требует проверки, поэтому новая редакция не подставляется
# автоматически. В Vendor попадает только уже сверенный документ.
agreement=../../sources/License_Agreement.pdf
if [[ ! -f "$agreement" ]]; then
    agreement="$scratch/License_Agreement.pdf"
    curl -fsSL --proto '=https' https://download.rutoken.ru/License_Agreement.pdf -o "$agreement"
fi
echo "96052d42557e5595d7713124d883fd5ee31039b7d1cc5d2f043233cd5e244855  $agreement" | shasum -a 256 -c -
cp "$agreement" Vendor/License_Agreement.pdf

# Доверяем ровно двум известным DER, сверенным 22.12.2026 по реестру ФНС.
# Официальные точки распространения используют HTTP. Для сертификатов
# закреплён SHA-256, для сменных CRL приложение проверяет подпись и срок.
# Пользовательский документ, токен и сертификат для загрузки не нужны.
mkdir -p Vendor/Trust

authority() {
    local name="$1" sha="$2" url="$3"
    if ! echo "$sha  Vendor/Trust/$name.crt" | shasum -a 256 -c - >/dev/null 2>&1; then
        curl -fsS --max-time 45 "$url" -o "$scratch/$name.crt"
        echo "$sha  $scratch/$name.crt" | shasum -a 256 -c -
        mv "$scratch/$name.crt" "Vendor/Trust/$name.crt"
    fi
}
authority root 4bb37cc7c0ff4bf2aa893e95076ebb3565c69237ee1b61635beee4c1966495c7 http://crl.gosuslugi.ru/cdp/guc2022.crt
authority fns 597ed6fec2d2112d411f880b1355b2c6c924cc3470c1f52eed77205007714dee http://pki.tax.gov.ru/crt/ca_fns_russia_2025_01.crt

# Списки нужны для первой проверки без сети. Их отсутствие не препятствует
# проверке байтов PDF. Не заменяем имеющиеся данные страницей ошибки.
refresh_list() {
    local name="$1" url="$2"
    if curl -fsS --max-time 70 "$url" -o "$scratch/$name.crl" &&
       openssl crl -in "$scratch/$name.crl" -inform DER -noout -nextupdate; then
        mv "$scratch/$name.crl" "Vendor/Trust/$name.crl"
    else
        echo "Список $name не обновлён. Отзыв можно проверить после обновления в приложении." >&2
    fi
}
refresh_list root http://crl.gosuslugi.ru/cdp/guc2022.crl
refresh_list fns http://pki.tax.gov.ru/cdp/aeec619ebfcd5254b7ebb5c5b2842e161bb21f4c.crl
