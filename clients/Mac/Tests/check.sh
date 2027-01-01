#!/bin/bash
# Запуск из Mac: bash Tests/check.sh. Нужны зависимости из Podpis/prepare.sh.
# Собираем только модель настольного приложения. Интерфейс, автообновления,
# операции с реальными токенами и документами пользователя не запускаются.
set -euo pipefail
cd "$(dirname "$0")/.."
# Для Intel на Apple Silicon явно указываем цель обоим компиляторам.
# Rosetta запускает уже собранные x86_64-тесты, симулятор и ВМ не нужны.
cpu="${TEST_ARCH:-$(uname -m)}"
mac="$PWD"
src="$mac/../Podpis"
scratch=$(mktemp -d)
trap 'rm -r "$scratch"' EXIT
scratch=$(cd "$scratch" && pwd)

# Транспорт проверяется изолированно на назначенном ОС порту.
# Секрет из этой проверки никогда не используется в приложении.
xcrun swiftc -swift-version 5 -target "$cpu-apple-macosx14.0" -parse-as-library \
    MCPHTTP.swift Tests/MCPHTTPTests.swift -o "$scratch/http"
"$scratch/http"

# Временная запись с уникальным именем. Дочерний экземпляр читает её
# самостоятельно, затем родитель удаляет запись и проверяет её отсутствие.
xcrun swiftc -whole-module-optimization -swift-version 5 -target "$cpu-apple-macosx14.0" -parse-as-library \
    MCPHTTP.swift MCPAccess.swift LocalAgent.swift Tests/AgentAccessTests.swift -o "$scratch/access"
"$scratch/access"

# Своё временное хранилище и независимый именованный буфер AppKit.
xcrun swiftc -swift-version 5 -whole-module-optimization -target "$cpu-apple-macosx14.0" -parse-as-library \
    "$src/App/FileSupport.swift" SharedFiles.swift Tests/SharingTests.swift -o "$scratch/sharing"
TMPDIR="$scratch/" "$scratch/sharing"

args=()
link=()
paths=()
for name in rtpkcs11ecp libcrypto rtengine; do
    path="$src/Vendor/$name.xcframework/macos-arm64_x86_64"
    args+=(-F "$path" -I "$path/$name.framework/Headers")
    link+=(-framework "$name")
    paths+=(-Xlinker -rpath -Xlinker "$path")
done

# В отличие от проверки модели ниже, этот бинарник запускает настоящий
# мост Token.changePIN с синтетическим USB-устройством вместо драйвера.
xcrun clang -arch "$cpu" -fobjc-arc -framework Foundation Tests/USB.m \
    "${args[@]}" "${link[@]}" "${paths[@]}" -o "$scratch/usb"
"$scratch/usb"

# Штатный тест Gost.m уже создаёт разовый программный ключ и обе подписи.
# Сохраняем их из тестовой копии только после успешной проверки CMS.
# Отдельные запуски дают разные сертификаты для проверки привязки к ключу.
# В исходном дереве файлы не меняются, приватный ключ остаётся в памяти.
awk '
    /Verification \*single = / {
        print "    if (![sig writeToFile:[path stringByAppendingString:@\".sig\"] atomically:YES] ||"
        print "        ![attached writeToFile:[path stringByAppendingString:@\".attached.sig\"] atomically:YES]) return 29;"
        written++
    }
    { print }
    END { if (written != 1) exit 1 }
' "$src/Tests/Gost.m" > "$scratch/Fixture.m"
xcrun clang -arch "$cpu" -fobjc-arc -iquote "$src/Tests" -framework Foundation "$scratch/Fixture.m" \
    "${args[@]}" "${link[@]}" "${paths[@]}" -o "$scratch/generate"

# Аналогично build.sh компилируем общий мост и настоящие Work.check / Work.export.
# Флаг PODPIS_MAC нужен отдельно Objective-C и Swift. Sparkle нужен лишь окну.
for unit in Token Verification; do
    xcrun clang -arch "$cpu" -fobjc-arc -mmacosx-version-min=14.0 -DPODPIS_MAC=1 "${args[@]}" \
        -c "$src/App/$unit.m" -o "$scratch/$unit.o"
done
xcrun swiftc -whole-module-optimization -swift-version 5 -D PODPIS_MAC -target "$cpu-apple-macosx14.0" \
    -parse-as-library -import-objc-header "$src/App/Token.h" \
    "$src/App/FileSupport.swift" "$src/App/CertificateReminders.swift" \
    "$src/App/VerificationView.swift" Workflow.swift MCPAccess.swift LocalAgent.swift MCPHTTP.swift MCPService.swift MCPProtocol.swift TouchPIN.swift Sidebar.swift Tests/Menu.swift Tests/MCPFlow.swift Tests/Flow.swift \
    "$scratch/Token.o" "$scratch/Verification.o" "${args[@]}" "${link[@]}" "${paths[@]}" \
    -o "$scratch/flow"

# У теста собственные домашний каталог и временные файлы. Подписываем только
# эти синтетические данные. Одинаковые имена проверяют экспорт из двух папок.
cd "$scratch"
mkdir first second home
export HOME="$scratch/home" CFFIXED_USER_HOME="$scratch/home" TMPDIR="$scratch/"
printf '%s\n' 'Первый тестовый файл' > first/sample.txt
printf 'second\000binary\377\n' > second/sample.txt
for dir in first second; do ./generate "$dir/sample.txt"; done
./flow
