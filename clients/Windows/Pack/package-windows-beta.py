#!/usr/bin/env python3
"""ЭЦП Токен 0.1.7. Python 3.9+, curl, ImageMagick 7, .NET SDK 10.0.405 и vpk 1.2.161.

    dotnet tool install vpk --version 1.2.161 --tool-path "$DOTNET_ROOT/../tools"
    python3 package-windows-beta.py /path/to/artifacts /path/to/Trust /path/to/output

В output помещает установщик Windows x64, полный пакет и исходный releases.win.json.
Подпись манифеста Ed25519 и публикация выполняются отдельно. Сборка идёт в одноразовой
папке. Скрипт не запускает приложение или ВМ и не читает токен.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
from xml.etree import ElementTree
from zipfile import ZipFile

PACKAGE_ID = "Ravelin.EcpToken"
VERSION = "0.1.7"
VELOPACK = "1.2.161"
TRUST = ("fns.crt", "root.crt", "fns.crl", "root.crl")
README = """ЭЦП Токен для Windows x64 · 0.1.7 · Бета-версия
© 2026 ООО «Равелин ИИ»
https://ravelin-ai.ru/digital-signature/

Выпуск для предварительного тестирования. Эту версию собрали на Mac
и проверили автоматическими тестами. На Windows с физическим Рутокеном
её пока не испытывали. Для первого запуска выберите тестовый документ.
Статус квалифицированной электронной подписи приложение не устанавливает.

Как запустить

1. Понадобится Windows 10 x64 (сборка 19041 или новее) или Windows 11 x64.
   Для подписи установите драйвер Рутокена для Windows x64 с сайта производителя
   https://www.rutoken.ru/support/download/windows/
   Драйвер устанавливается отдельно. Чтобы проверить готовую подпись,
   драйвер и Рутокен не нужны.
2. Запустите установщик с сайта и откройте «ЭЦП Токен» из меню «Пуск».
   Среда .NET уже в комплекте.
   У этой бета-версии нет цифровой подписи издателя. Windows может показать
   предупреждение о неизвестном издателе. Не отключайте защиту Windows.
3. Для проверки отзыва откройте «Настройки» → «Обновить списки отзыва».
   Приложение использует открытые списки ФНС и Минцифры.
4. Подключите Рутокен ЭЦП по USB. Нужны ключ ГОСТ 2012/256 и сертификат,
   доступные через PKCS#11. Выберите файлы, нажмите «Далее», выберите
   сертификат, нажмите «Далее» и введите PIN в приложении.
   Нажмите «Подписать» и сохраните результат.
5. Для проверки отсоединённой подписи выберите исходник и файл .sig.
   Для присоединённой достаточно одного контейнера .sig с оригиналом внутри.

Если вы включили сохранение PIN, каждый пакет подтверждается через Windows Hello.
Доступ к подтверждению получит любой, кто может пройти Windows Hello в этой
учётной записи. В разделе «Мой Рутокен» можно прочитать сведения об устройстве
и выбрать «Забыть PIN на этом компьютере».

Обновление

Раз в сутки приложение проверяет обновления на ravelin-ai.ru.
Если сервер недоступен, используется GitHub. В разделе «Настройки»
можно запустить проверку вручную, отключить её или включить загрузку
и установку при выходе. Приложение проверит подпись списка обновлений
и контрольную сумму пакета.
При переходе с портативной версии 0.1.6 закройте её и запустите установщик.
Чтобы напоминания открывали установленное приложение, выберите
«Мой Рутокен» → «Обновить напоминания».

В папке Licenses находятся условия и уведомления сторонних компонентов.
Используя программу, вы принимаете условия для включённых в неё компонентов
Microsoft Windows SDK из Licenses/Microsoft.Windows.SDK.NET.Ref-10.0.19041.57.
"""
def run(*args, cwd=None):
    subprocess.run(args, cwd=cwd, check=True)

def download(url, path, digest):
    # Фиксируем байты внешних уведомлений, как фиксируем пакеты через lock-файлы.
    # Если издатель изменит документ, перед включением нужно проверить новую редакцию.
    run("curl", "-fsSL", "--max-time", "90", "--retry", "2", "-o", path, url)
    if sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Изменился источник уведомлений {url}")

def notices(temp, output, cache):
    # У каждого пакета свой набор лицензий. Берём оригиналы из тех же NuGet,
    # которые выбрал publish, и не копируем постороннее содержимое кэша.
    target = output / "Licenses"
    for pkg, version, files in [
        ("BouncyCastle.Cryptography", "2.7.0", ["LICENSE.md"]),
        ("Pkcs11Interop", "5.3.0", ["LICENSE.txt", "NOTICE.txt"]),
        ("Microsoft.NETCore.App.Runtime.win-x64", "10.0.16", ["LICENSE.TXT", "THIRD-PARTY-NOTICES.TXT"]),
        ("Microsoft.NETCore.App.Host.win-x64", "10.0.16", ["LICENSE.TXT", "THIRD-PARTY-NOTICES.TXT"]),
        ("Microsoft.AspNetCore.App.Runtime.win-x64", "10.0.16", ["LICENSE.txt", "THIRD-PARTY-NOTICES.TXT"]),
        ("Microsoft.WindowsDesktop.App.Runtime.win-x64", "10.0.16", ["LICENSE"]),
    ]:
        dest = target / (pkg + "-" + version)
        dest.mkdir(parents=True)
        for item in files:
            shutil.copyfile(cache / pkg.lower() / version / item, dest / item)

    # Пакет Windows SDK ссылается на внешний RTF, а свою копию WinRT.Runtime
    # получаем сразу с проекцией SDK. Находим уведомления по совпадению DLL.
    sdk = target / "Microsoft.Windows.SDK.NET.Ref-10.0.19041.57"
    sdk.mkdir()
    download("https://download.microsoft.com/download/0/F/F/0FF2B061-47DD-4F55-89B6-FD1D8C44F14D/sdk_license.rtf",
             sdk / "sdk_license.rtf", "dd07eb178e00c6bba4148457fc00ff77cd4887eb521d504186fe59c9ec8bbe62")
    cswinrt = temp / "cswinrt.nupkg"
    download("https://api.nuget.org/v3-flatcontainer/microsoft.windows.cswinrt/2.2.0/microsoft.windows.cswinrt.2.2.0.nupkg",
             cswinrt, "a89df04f86c1671fcf30ccd6f5cc78eb189a29daa19f3d92d00987d4b3fc3b63")
    dest = target / "Microsoft.Windows.CsWinRT-2.2.0"
    dest.mkdir()
    with ZipFile(cswinrt) as package:
        if package.read("lib/net8.0/WinRT.Runtime.dll") != (output / "WinRT.Runtime.dll").read_bytes():
            raise ValueError("Версия WinRT.Runtime отличается от комплекта уведомлений")
        for name in ("LICENSE", "NOTICE.txt"):
            (dest / name).write_bytes(package.read(name))

def velopack_notices(output, tool):
    # В NuGet Velopack опубликовано обозначение MIT. Полный текст берём из
    # той же ревизии проекта, которая указана в метаданных SDK и vpk 1.2.161.
    dest = output / "Licenses" / ("Velopack-" + VELOPACK)
    dest.mkdir()
    download("https://raw.githubusercontent.com/velopack/velopack/92d6a1c91716729d449034df5c50307dcce39493/LICENSE",
             dest / "LICENSE.txt", "91845db83551c877ebbb1118e0fb92e4e527290d23b995c55dcd438b3293943f")
    # Используем установленную локально версию CLI. У неё нет ключа --version.
    # Путь к поставляемым уведомлениям содержит точную версию пакета.
    vendor = tool.parent / ".store" / "vpk" / VELOPACK / "vpk" / VELOPACK / "vendor"
    shutil.copyfile(vendor / "THIRD_PARTY_NOTICES.md", dest / "THIRD_PARTY_NOTICES.md")


def export_release(temp, output, directory, tool, icon):
    # vpk работает в новом каталоге, куда не подмешиваются старые релизы.
    # Поставляем только полное обновление. --noDefaultExclude сохраняет все
    # компоненты self-contained publish, в том числе системный createdump.exe.
    releases = temp / "Releases"
    run(tool, "[win]", "pack", "--skip-updates", "--legacyConsole",
        "--packId", PACKAGE_ID, "--packVersion", VERSION, "--channel", "win",
        "--packTitle", "ЭЦП Токен", "--packAuthors", "ООО «Равелин ИИ»",
        "--mainExe", "EcpToken.exe", "--runtime", "win-x64", "--icon", icon,
        "--packDir", output, "--outputDir", releases,
        "--noPortable", "--delta", "None", "--noDefaultExclude", cwd=temp)

    # На подпись уйдут именно эти байты индекса. Не пересериализуем JSON.
    index = releases / "releases.win.json"
    setup = releases / f"{PACKAGE_ID}-win-Setup.exe"
    full = releases / f"{PACKAGE_ID}-{VERSION}-full.nupkg"
    assets = json.loads(index.read_bytes())["Assets"]
    payload = full.read_bytes()
    if (len(assets) != 1 or assets[0]["PackageId"] != PACKAGE_ID
            or assets[0]["Version"] != VERSION or assets[0]["Type"] != "Full"
            or assets[0]["FileName"] != full.name or assets[0]["Size"] != len(payload)
            or assets[0]["SHA256"].lower() != sha256(payload).hexdigest()):
        raise ValueError("Индекс канала win не соответствует полному пакету")
    # Установщик Velopack этой версии содержит полный nupkg без преобразования.
    # Сравнение исключает расхождения начальной установки и автообновления.
    if payload not in setup.read_bytes():
        raise ValueError("Установщик не содержит опубликованный полный пакет")
    del payload
    with ZipFile(full) as archive:
        bad = archive.testzip()
        if bad:
            raise ValueError(f"Повреждён файл пакета {bad}")
        meta = ElementTree.fromstring(archive.read(f"{PACKAGE_ID}.nuspec")).find("{*}metadata")
        for field, expected in (("id", PACKAGE_ID), ("version", VERSION), ("channel", "win"),
                                ("mainExe", "EcpToken.exe"), ("rid", "win-x64")):
            if meta.findtext("{*}" + field) != expected:
                raise ValueError(f"Неожиданное значение {field} в nuspec")
        # Сверяем каждую опубликованную зависимость, включая локализации,
        # сертификаты и лицензии, по содержимому внутри полного обновления.
        for path in output.rglob("*"):
            if path.is_file():
                name = "lib/app/" + path.relative_to(output).as_posix()
                if archive.read(name) != path.read_bytes():
                    raise ValueError(f"В составе установщика изменился {name}")

    # Вспомогательные RELEASES и assets.win.json нужны только самому vpk.
    # Подписывающий процесс получает исходный индекс и проверенные бинарники.
    directory.mkdir(parents=True, exist_ok=True)
    for path in (setup, full, index):
        dest = directory / path.name
        shutil.copyfile(path, dest)
        print(dest, dest.stat().st_size, "SHA-256", sha256(dest.read_bytes()).hexdigest())


def package(temp, source, trust, directory, tool):
    # Изолируем и промежуточные obj/bin, и тестовые серверы. На компьютере
    # разработчика основной порт 17843 может принадлежать установленной версии.
    import socket
    win = temp / "Windows"
    shutil.copytree(source / "Windows", win, ignore=shutil.ignore_patterns("bin", "obj"))
    icon = Path("Podpis/App/Assets.xcassets/AppIcon.appiconset/Token.png")
    (temp / icon).parent.mkdir(parents=True)
    shutil.copyfile(source / icon, temp / icon)
    bundle = temp / "Podpis/Vendor/Trust"
    bundle.mkdir(parents=True)
    for name in TRUST:
        shutil.copyfile(trust / name, bundle / name)
    tests = temp / "Verify"
    shutil.copytree(win, tests)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = str(listener.getsockname()[1])
    for rel in ("Core/McpServer.cs", "Tests/McpChecks.cs"):
        path = tests / rel
        path.write_text(path.read_text(encoding="utf-8").replace("17843", port), encoding="utf-8")
    run("dotnet", "restore", "Tests", "--locked-mode", cwd=tests)
    run("dotnet", "build", "Tests", "-c", "Release", "--no-restore", "--disable-build-servers", cwd=tests)
    for suite in ("--hello", "--agent", "--mcp", "--updates", bundle):
        run("dotnet", "Tests/bin/Release/net10.0/Tests.dll", suite, cwd=tests)

    # Windows использует ICO в EXE, установщике и ярлыках. Конвертируем
    # оригинальную иконку в нужные размеры внутри временного каталога.
    windows_icon = temp / "Token.ico"
    run("magick", temp / icon, "-define", "icon:auto-resize=256,128,64,48,32,24,16", windows_icon)
    output = temp / "publish"
    run("dotnet", "restore", "EcpToken.csproj", "--locked-mode", "-r", "win-x64",
        "-p:SelfContained=true", cwd=win)
    run("dotnet", "publish", "EcpToken.csproj", "-c", "Release", "-r", "win-x64",
        "--self-contained", "true", "--no-restore", "--disable-build-servers",
        "-p:DebugType=None", "-p:DebugSymbols=false", f"-p:PathMap={win}=/_/Windows",
        f"-p:ApplicationIcon={windows_icon}", "-p:Copyright=© 2026 ООО «Равелин ИИ»", "-o", output, cwd=win)
    # deps.json хранит пути зависимостей из исходных пакетов, а publish
    # размещает их непосредственно рядом с EXE. Проверяем весь граф.
    deps = json.loads((output / "EcpToken.deps.json").read_bytes())
    graph = deps["targets"][deps["runtimeTarget"]["name"]]
    if f"EcpToken/{VERSION}" not in graph or f"Velopack/{VELOPACK}" not in graph:
        raise ValueError("Изменилась версия проекта. Обновите параметры релиза.")
    for component in graph.values():
        for kind in ("runtime", "native"):
            for name in component.get(kind, {}):
                if not (output / Path(name).name).is_file():
                    raise FileNotFoundError(name)
    for name in TRUST:
        if (output / "Trust" / name).read_bytes() != (trust / name).read_bytes():
            raise ValueError(name)
    binary = (output / "EcpToken.exe").read_bytes()
    pe = struct.unpack_from("<I", binary, 60)[0]
    if binary[pe:pe + 6] != b"PE\0\0\x64\x86":
        raise ValueError("Ожидается PE для AMD64")
    config = json.loads((output / "EcpToken.runtimeconfig.json").read_bytes())
    frameworks = {x["name"]: x["version"] for x in config["runtimeOptions"]["includedFrameworks"]}
    if frameworks != {name: "10.0.16" for name in
                      ("Microsoft.NETCore.App", "Microsoft.WindowsDesktop.App", "Microsoft.AspNetCore.App")}:
        raise ValueError("Изменился состав .NET. Сверьте версии и лицензии.")
    notices(temp, output, Path(os.environ["NUGET_PACKAGES"]))
    (output / "README.txt").write_bytes(README.replace("\n", "\r\n").encode("utf-8-sig"))

    velopack_notices(output, tool)
    export_release(temp, output, directory, tool, windows_icon)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("artifacts", "trust", "output"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ecp-beta-") as staging:
        temp = Path(staging).resolve()
        os.environ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
        os.environ["DOTNET_NOLOGO"] = "1"
        os.environ["DOTNET_CLI_HOME"] = str(temp / "cli")
        os.environ["NUGET_PACKAGES"] = str(Path(os.environ.get("NUGET_PACKAGES", temp / "packages")).resolve())
        if subprocess.check_output(["dotnet", "--version"], cwd=temp, text=True).strip() != "10.0.405":
            raise RuntimeError("Для этого выпуска нужен SDK 10.0.405")
        tool = Path(os.environ["DOTNET_ROOT"]).resolve().parent / "tools" / "vpk"
        package(temp, args.artifacts.resolve(), args.trust.resolve(), args.output.resolve(), tool)
