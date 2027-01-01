#!/bin/bash
# Сборка консольной проверки с библиотеками тех же версий, что и на iOS.
set -euo pipefail
cd "$(dirname "$0")/.."
args=()
for name in rtpkcs11ecp libcrypto rtengine; do
    path="$PWD/Vendor/$name.xcframework/macos-arm64_x86_64"
    args+=(-F "$path" -I "$path/$name.framework/Headers" -framework "$name" -Wl,-rpath,"$path")
done
xcrun clang -fobjc-arc -framework Foundation "${args[@]}" "Tests/$1.m" -o "$2"
