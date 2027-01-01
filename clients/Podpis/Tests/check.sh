#!/bin/bash
# Тест подписи не вызывает библиотеку Рутокена для операций с устройствами.
# У OpenSSL из macOS (LibreSSL) нет нужного режима. Передайте путь к OpenSSL 3.
set -euo pipefail
cd "$(dirname "$0")/.."
openssl_bin=${OPENSSL:-openssl}
temp=$(mktemp -d)
trap 'rm -r "$temp"' EXIT
# Проверяем все комплекты строк и их подстановки до тестов с имитацией SDK.
xcrun swift Tests/Localization.swift
# Воспроизводим расхождение между поиском и повторным добавлением из сборки 23.
# В этой проверке операции SecItem заменены тестовой реализацией.
xcrun swiftc App/SavedPIN.swift Tests/SavedPINTests.swift -o "$temp/saved-pin"
"$temp/saved-pin"
# В этом тесте вместо iOS-библиотеки работает двойник SCardControl.
# Проверяем байты вызова на Mac без чтения личного токена.
xcrun clang -fobjc-arc -framework Foundation -F Vendor/RtPcsc.xcframework/ios-arm64 Tests/NFC.m -o "$temp/nfc"
"$temp/nfc"
xcrun swiftc App/FileSupport.swift App/CertificateReminders.swift Tests/ReminderTests.swift Tests/FileSupportTests.swift -o "$temp/files"
TMPDIR="$temp/" "$temp/files"
bash Tests/build-test.sh Envelope "$temp/test"
bash Tests/build-test.sh Gost "$temp/gost"
bash Tests/build-test.sh Access "$temp/access"
"$temp/access"
bash Tests/build-test.sh Batch "$temp/batch"
"$temp/batch"
bash Tests/build-test.sh Speed "$temp/speed"
"$temp/speed"
bash Tests/build-test.sh Settings "$temp/settings"
"$temp/settings"
bash Tests/build-test.sh Verify "$temp/verify"
"$temp/verify"
cd "$temp"
printf '%s\n' 'Podpis / Test' | /usr/sbin/cupsfilter -i text/plain -m application/pdf - > test.pdf 2>filter.log
./test test.pdf
verify() {
    "$openssl_bin" cms -verify -inform DER -binary -in test.pdf.sig -content "$1" \
        -CAfile cert.pem -cades -out /dev/null
}
verify test.pdf
# Сторонняя сборка OpenSSL сама извлекает документ из контейнера.
# Не подставляем -content, иначе тест опирался бы на исходный PDF.
"$openssl_bin" cms -verify -inform DER -binary -in attached.sig -CAfile cert.pem -cades -out recovered.pdf
cmp test.pdf recovered.pdf
cp test.pdf changed.pdf
printf ' ' >> changed.pdf
if verify changed.pdf 2>verify.log; then
    echo "ОШИБКА. Изменённый документ прошёл проверку."
    exit 1
fi
grep -i 'verification failure\|verification error' verify.log
echo "Исходный PDF проверен. Добавление одного байта обнаружено."
./gost test.pdf
# Один и тот же CAdES-код должен учитывать нулевые байты и пустое
# содержимое. Имя файла и возможность предпросмотра не входят в хеш.
printf '\000\377binary\000' > binary
printf '<data>Пример</data>' > test.xml
: > empty
# Размер из пользовательского сценария USB. Проверяем упаковку и
# извлечение в памяти, время физического обмена этот тест не измеряет.
dd if=/dev/zero of=large bs=1048576 count=15 2>/dev/null
for file in binary test.xml empty large; do ./gost "$file"; done
