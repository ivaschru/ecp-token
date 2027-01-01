#!/bin/bash
# Отдельный тест запуска через Launch Services. Никаких окон, настроек или
# ключей основного приложения. У тестового процесса свой уникальный bundle ID.
# Для запуска нужен вход в macOS и доступная связка ключей.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
trap 'rm -r "$work"' EXIT
id="ru.ravelin-ai.test-local-$(uuidgen|tr 'A-Z' 'a-z')"
port=$(python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1])")
app="$work/$id.app"
exe="$app/Contents/MacOS/Probe"
mkdir -p "$app/Contents/MacOS"
python3 - "$id" "$app/Contents/Info.plist" <<'PY'
import sys,plistlib
plistlib.dump(dict(CFBundleIdentifier=sys.argv[1],CFBundleExecutable="Probe",CFBundlePackageType="APPL",LSUIElement=True,CFBundleVersion="10",CFBundleShortVersionString="0.2.7"),open(sys.argv[2],"wb"))
PY
sed -e "s/ru.ravelin-ai.ecptoken.mac.mcp.v1/$id/" -e "s/17843/$port/" MCPAccess.swift > "$work/MCPAccess.swift"
xcrun swiftc -O -swift-version 5 -target "$(uname -m)-apple-macosx14.0" -parse-as-library LocalAgent.swift MCPHTTP.swift MCPProtocol.swift "$work/MCPAccess.swift" Tests/LaunchTest.swift -o "$exe"
codesign --force --options runtime --timestamp=none --sign "${SIGN_IDENTITY:--}" "$app"
# При ошибке удаления тестовой записи не теряем утилиту очистки.
cleanup() {
    if "$exe" clean; then
        rm -r "$work"
    else
        echo "Повторите очистку тестовой записи с помощью $exe clean." >&2
        return 1
    fi
}
trap cleanup EXIT
"$exe" setup
echo 'Only local synthetic test' > "$work/test-only.txt"

# Для обоих запусков используем одно и то же хранилище. Программа теста
# автоматически отклоняет единственную заявку и завершается через 13 секунд.
# Пауза между циклами нужна именно для проверки холодного запуска.
closed() {
    "$exe" --agent doctor | python3 -c "import json, sys; d=json.load(sys.stdin); assert d['ok'] and d['running'] is False"
}
closed
for cycle in 1 2; do
    uuid="$(uuidgen)"
    "$exe" --agent submit --id "$uuid" --format detached -- "$work/test-only.txt" |
        python3 -c "import json, sys; d=json.load(sys.stdin); assert d['ok'] and d['requestId']==sys.argv[1].lower() and d['status']=='declined'" "$uuid"
    "$exe" --agent doctor | python3 -c "import json, sys; d=json.load(sys.stdin); assert d['ok'] and d['running'] is True"
    sleep 15
    closed
    echo "Запуск $cycle подтверждён, тестовое приложение завершилось."
done
