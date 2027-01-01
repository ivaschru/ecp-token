#!/bin/bash
# Берём только две архитектуры из одного выпуска. Сравнение SHA-256 защищает
# от незаметной смены содержимого по неизменному адресу производителя.
set -euo pipefail
cd "$(dirname "$0")"
base='https://download.rutoken.ru/Rutoken/PKCS11Lib/2.23.0.0/Android'
fetch() {
    local target="vendor/$2/librtpkcs11ecp.so"
    mkdir -p "vendor/$2"
    if test ! -f "$target"; then
        curl --fail --location --show-error --silent --proto '=https' "$base/$1/librtpkcs11ecp.so" -o "$target.part"
        echo "$3  $target.part" | shasum -a 256 -c -
        mv "$target.part" "$target"
    else
        echo "$3  $target" | shasum -a 256 -c -
    fi
}
fetch arm64 arm64-v8a cdfd80f73047f2147b8bfc1282784720d61140ce7a46de4c80204736980a870d
fetch armv7a armeabi-v7a 1d4a67da8e384070634427cb66559fd8d50a2c3e6f48ae150438bf80fa860260
