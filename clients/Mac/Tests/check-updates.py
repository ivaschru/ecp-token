"""Локальный интеграционный тест Sparkle для macOS 14+. Нужен пакет cryptography.
Запуск из artifacts: python3 Mac/Tests/check-updates.py /путь/к/out/Sparkle
"""
from base64 import b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import os
from pathlib import Path
import plistlib
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

mac = Path(__file__).resolve().parent.parent
cli = argparse.ArgumentParser(description=__doc__)
cli.add_argument("sparkle", type=Path)
cli.add_argument("--published", choices=["live", "mirror"], help="Проверить опубликованный выпуск")
args = cli.parse_args()
framework = args.sparkle.resolve() / "Sparkle.xcframework/macos-arm64_x86_64"
key = Ed25519PrivateKey.generate()


def signed(data):
    return b64encode(key.sign(data)).decode("ascii")


class Server(BaseHTTPRequestHandler):
    # Сравнение порядка запросов доказывает отсутствие обращения к GitHub
    # в успешном случае, повторов после отмены и зацикливания при двух сбоях.
    def log_message(self, *args):
        pass

    def do_GET(self):
        name = self.path.split("?")[0].lstrip("/")
        self.server.requests.append(name)
        mirror = name.startswith("mirror")
        scenario = self.server.scenario
        if (scenario == "both" or (scenario == "packages" and name.endswith(".dmg")) or
                (name == "main.xml" and scenario in ("feed", "background", "mirror")) or
                (name == "main.dmg" and scenario in ("package", "different", "auto"))):
            self.send_error(503)
            return
        data = b"fixture" if not mirror or scenario != "different" else b"other"
        if name.endswith(".xml"):
            # У разных серверов разные URL и подписи XML. Содержимое пакета
            # и его подпись совпадают, кроме проверки повторного согласия.
            version = 1 if scenario == "current" else 2
            url = self.server.base + "/" + name.replace(".xml", ".dmg")
            body = f'''<?xml version="1.0" encoding="utf-8"?>
<rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle" version="2.0">
<channel><title>Probe</title><item><title>Test</title>
<sparkle:version>{version}</sparkle:version>
<enclosure url="{url}" sparkle:edSignature="{signed(data)}" length="{len(data)}" type="application/octet-stream"/>
</item></channel></rss>'''.encode()
            data = body + f"<!-- sparkle-signatures:\nedSignature: {signed(body)}\nlength: {len(body)}\n-->".encode()
            if scenario == "damaged" and not mirror:
                data = data.replace(b"Probe", b"Wrong")
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/xml" if name.endswith(".xml") else "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if scenario == "truncated" and name == "main.dmg":
            # Content-Length больше переданных данных, соединение оборвалось.
            self.wfile.write(data[:2])
            self.close_connection = True
        else:
            self.wfile.write(data)


def check(folder, server):
    app = folder / "Probe.app/Contents"
    exe = app / "MacOS/Probe"
    exe.parent.mkdir(parents=True)
    subprocess.run(["xcrun", "swiftc", "-swift-version", "5", "-parse-as-library",
                    "-target", os.environ.get("TEST_ARCH", os.uname().machine) + "-apple-macosx14.0",
                    "-F", framework, "-framework", "Sparkle", "-Xlinker", "-rpath", "-Xlinker", framework,
                    mac / "UpdateDriver.swift", mac / "Tests/UpdateDriverTests.swift", "-o", exe], check=True)
    # Берём правила проверки из выпускаемого приложения. Ключ живёт в памяти
    # только до конца теста. Не обращаемся к Связке ключей разработчика.
    config = plistlib.loads((mac / "Info.plist").read_bytes())
    assert config["SURequireSignedFeed"] and config["SUVerifyUpdateBeforeExtraction"]
    build = config["CFBundleVersion"]
    if not args.published:
        config["SUPublicEDKey"] = b64encode(key.public_key().public_bytes_raw()).decode()
    config.update(CFBundleName="Probe", CFBundleExecutable="Probe", CFBundleVersion="1",
                  CFBundleShortVersionString="1.0", SUEnableAutomaticChecks=False)
    cases = (
        ("healthy", "download 1 0 0", "main.xml main.dmg"),
        ("feed", "download 1 0 1", "main.xml mirror.xml mirror.dmg"),
        ("damaged", "download 1 0 1", "main.xml mirror.xml mirror.dmg"),
        ("package", "download 1 0 1", "main.xml main.dmg mirror.xml mirror.dmg"),
        ("truncated", "download 1 0 1", "main.xml main.dmg mirror.xml mirror.dmg"),
        ("packages", "end 1 1 2", "main.xml main.dmg mirror.xml mirror.dmg"),
        ("different", "download 2 0 1", "main.xml main.dmg mirror.xml mirror.dmg"),
        ("both", "end 0 1 2", "main.xml mirror.xml"),
        ("decline", "end 1 0 1", "main.xml"),
        ("current", "end 0 0 1", "main.xml"),
        ("cancel", "end 1 0 1", "main.xml"),
        ("background", "download 1 0 1", "main.xml mirror.xml mirror.dmg"),
        ("auto", "download 0 0 1", "main.xml main.dmg mirror.xml mirror.dmg"),
    )
    if args.published == "live":
        cases = [("live", "download 1 0 0", "")]
    if args.published == "mirror":
        cases = [("mirror", "download 1 0 1", "main.xml")]
    for scenario, outcome, requests in cases:
        config.update(CFBundleIdentifier="ru.ravelin-ai.ecptoken.test." + uuid4().hex,
                      SUAutomaticallyUpdate=scenario == "auto")
        (app / "Info.plist").write_bytes(plistlib.dumps(config))
        server.scenario, server.requests = scenario, []
        # cfprefsd сохраняет параметры по идентификатору приложения даже
        # с отдельным HOME. Удаляем только домен этого запуска после выхода
        # дочернего процесса, в том числе после тайм-аута теста.
        try:
            run = subprocess.run(
                [exe, scenario, server.base, build], text=True, stdout=subprocess.PIPE,
                timeout=1200 if args.published else 20, check=True,
                env=dict(os.environ, HOME=str(folder), CFFIXED_USER_HOME=str(folder), TMPDIR=str(folder) + "/"),
            )
        finally:
            domain = config["CFBundleIdentifier"]
            subprocess.run(["defaults", "delete", domain], stderr=subprocess.DEVNULL)
            # Некоторые версии macOS оставляют на диске пустой plist.
            preferences = Path.home() / "Library/Preferences" / (domain + ".plist")
            if preferences.is_file() and plistlib.loads(preferences.read_bytes()) == {}:
                preferences.unlink()
        got = " ".join(server.requests)
        # При отмене из showDownloadInitiated первый GET уже мог уйти.
        if scenario == "cancel" and got == "main.xml main.dmg":
            got = "main.xml"
        print(scenario, run.stdout.strip(), got, flush=True)
        assert run.stdout.strip() == outcome and got == requests, (scenario, outcome, requests)


with ThreadingHTTPServer(("127.0.0.1", 0), Server) as http:
    http.base = "http://127.0.0.1:" + str(http.server_port)
    Thread(target=http.serve_forever, daemon=True).start()
    try:
        with TemporaryDirectory(prefix="ecp-update-") as scratch:
            check(Path(scratch), http)
    finally:
        http.shutdown()
