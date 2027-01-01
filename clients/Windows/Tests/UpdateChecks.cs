using EcpToken;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc8032;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Velopack;
using Velopack.Locators;

internal static class UpdateChecks
{
    private static int total;
    private static void Check(bool condition, string title)
    {
        if (!condition) throw new Exception(title);
        total++;
    }

    private static async Task Reject<T>(Func<Task> operation, string title) where T : Exception
    {
        try { await operation(); }
        catch (T) { total++; return; }
        throw new Exception(title);
    }

    // Один и тот же клиент обслуживает имитацию двух независимых серверов и
    // проверку настоящей поставки. Последняя запускается только явной командой.
    private sealed class Transport(Func<string, HttpContent> response) : HttpMessageHandler
    {
        internal List<string> Calls { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
        {
            cancel.ThrowIfCancellationRequested();
            var url = request.RequestUri!.AbsoluteUri;
            Calls.Add(url);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = response(url) });
        }
    }

    private static WindowsUpdates Manager(WindowsFeed source, string folder, string version) =>
        new(source, new TestVelopackLocator("Ravelin.EcpToken", version, folder, folder, folder,
            Path.Combine(folder,"Update.exe"), "win"));

    internal static async Task Run(string[] args)
    {
        string folder = Directory.CreateTempSubdirectory("ecp-update-").FullName;
        try
        {
            if (args is [var feedPath, var packagePath])
            {
                var local = new Transport(url => new StreamContent(File.OpenRead(url switch
                {
                    WindowsFeed.Feed => feedPath, WindowsFeed.Package => packagePath,
                    _ => throw new Exception("Локальная проверка не должна обращаться к зеркалу.")
                })));
                using var client = new HttpClient(local);
                await VerifyRelease(client, folder);
            }
            else if (args is ["live" or "mirror"])
            {
                using var route = new LiveRoute(args[0] == "mirror");
                using var client = new HttpClient(route) { Timeout = Timeout.InfiniteTimeSpan };
                await VerifyRelease(client, folder);
                Check(route.Downloaded, "Пакет не скачан");
            }
            else if (args.Length == 0) await Offline(folder);
            else throw new ArgumentException("--updates [win-x64.json пакет.nupkg | live | mirror]");
            Console.WriteLine($"Windows updates OK: {total}");
        }
        finally { Directory.Delete(folder, true); }
    }

    // На Mac имитируем прежнюю установленную версию. Копирование и проверка
    // пакета происходят в одноразовом каталоге. Ничего из него не запускаем.
    private static async Task VerifyRelease(HttpClient client, string folder)
    {
        var source = new WindowsFeed(client);
        var old = Manager(source, folder, "0.1.6");
        var info = await old.CheckForUpdatesAsync() ?? throw new Exception("Новая версия не найдена");
        using var file = await old.Stage(info, _ => {}, default);
        var asset = VelopackAsset.FromNupkgNoChecksum(file.Name);
        Check(asset.Version == info.TargetFullRelease.Version && asset.PackageId == "Ravelin.EcpToken", "nuspec");
        Check(await Manager(source, folder, asset.Version.ToString()).CheckForUpdatesAsync() == null, "Повторная установка");
        Console.WriteLine($"Проверен пакет {asset.Version}, {file.Length} байт");
    }

    private sealed class LiveRoute(bool mirror) : DelegatingHandler(new HttpClientHandler { AllowAutoRedirect = mirror })
    {
        internal bool Downloaded;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
        {
            bool primary = request.RequestUri!.Host == "ravelin-ai.ru";
            if (primary && mirror) throw new HttpRequestException("Имитируем недоступность основного сервера");
            if (!primary && !mirror) throw new Exception("Штатной загрузке понадобился GitHub");
            // GitHub перенаправляет на CDN и меняет RequestUri исходного
            // запроса. Проверяем имя до отправки, результат после получения.
            bool package = request.RequestUri.AbsolutePath.EndsWith(".nupkg");
            var response = await base.SendAsync(request, cancel);
            if (package && response.IsSuccessStatusCode) Downloaded = true;
            return response;
        }
    }

    private static async Task Offline(string folder)
    {
        var now = DateTimeOffset.UtcNow;
        var defaults = UpdateSettings.Load(folder);
        Check(defaults.Due(now) && !defaults.AutoInstall, "Настройки по умолчанию");
        var automatic = new UpdateSettings(true, true, now);
        automatic.Save(folder);
        Check(UpdateSettings.Load(folder) == automatic, "Перезапуск");
        Check(!automatic.Due(now.AddHours(23)) && automatic.Due(now.AddDays(1)), "Интервал проверки");
        Check(!new UpdateSettings(false).Due(now), "Отключение автопроверки");
        Check(automatic.Due(now.AddDays(-1)), "Перевод часов");

        byte[] data = "Условное содержимое пакета"u8.ToArray();
        var privateKey = RandomNumberGenerator.GetBytes(Ed25519.SecretKeySize);
        byte[] key = new Ed25519PrivateKeyParameters(privateKey,0).GeneratePublicKey().GetEncoded();
        byte[] Make(string id = "Ravelin.EcpToken", string name = "Ravelin.EcpToken-0.1.7-full.nupkg",
            string type = "Full", bool damage = false, long? length = null)
        {
            byte[] payload = JsonSerializer.SerializeToUtf8Bytes(new { Assets = new[] { new
            {
                PackageId = id, Type = type, Version = "0.1.7", FileName = name,
                SHA256 = Convert.ToHexString(SHA256.HashData(data)), Size = length ?? data.Length
            } } });
            byte[] signature = new byte[Ed25519.SignatureSize];
            Ed25519.Sign(privateKey,0,payload,0,payload.Length,signature,0);
            if (damage) payload[10] ^= 1;
            return JsonSerializer.SerializeToUtf8Bytes(new { payload, signature });
        }
        var good = Make();
        using var offline = new HttpClient(new Transport(_ => throw new Exception("Не должно быть сети")));
        var parser = new WindowsFeed(offline, key);
        Check(parser.Parse(good).Assets.Single().Size == data.Length, "Разбор подписанной ленты");
        foreach (byte[] bad in new[] { Make(damage:true), Make(id:"Another"), Make(name:"../File.nupkg"),
                     Make(type:"Delta"), Make(length:0), "{}"u8.ToArray(), "broken"u8.ToArray() })
            await Reject<InvalidDataException>(() => Task.FromResult(parser.Parse(bad)), "Неверный манифест");
        await Reject<InvalidDataException>(() => Task.FromResult(new WindowsFeed(offline).Parse(good)), "Другой издатель");

        const string mirrorPackage = "https://github.com/ivaschru/ecp-token/releases/download/windows-v0.1.7-beta/Ravelin.EcpToken-0.1.7-full.nupkg";
        static HttpContent Bytes(byte[] bytes) => new ByteArrayContent(bytes);
        var damaged = (byte[])data.Clone();
        damaged[0] ^= 1;
        // Сеть полностью искусственная. Первая строка дополнительно доказывает,
        // что штатная проверка и скачивание ни разу не обращаются к GitHub.
        foreach (var mode in new[] { "normal", "offline", "index", "package", "truncated", "timeout" })
        {
            var transport = new Transport(url => url switch
            {
                WindowsFeed.Feed or WindowsFeed.Package when mode == "offline" => throw new HttpRequestException(),
                WindowsFeed.Feed when mode == "index" => Bytes(Make(damage:true)),
                WindowsFeed.Feed or WindowsFeed.Mirror => Bytes(good),
                WindowsFeed.Package when mode == "package" => Bytes(damaged),
                WindowsFeed.Package when mode == "truncated" => Bytes(data[1..]),
                WindowsFeed.Package when mode == "timeout" => throw new TaskCanceledException(),
                WindowsFeed.Package or mirrorPackage => Bytes(data),
                _ => throw new Exception("Неизвестный запрос")
            });
            using var client = new HttpClient(transport);
            var source = new WindowsFeed(client,key);
            string dir = Directory.CreateDirectory(Path.Combine(folder,mode)).FullName;
            var manager = Manager(source, dir, "0.1.6");
            var update = await manager.CheckForUpdatesAsync() ?? throw new Exception("Не найдено обновление");
            string path;
            using (var package = await manager.Stage(update, _ => {}, default))
            {
                path = package.Name;
                Check(File.ReadAllBytes(path).SequenceEqual(data), mode);
            }
            var expected = new List<string> { WindowsFeed.Feed };
            if (mode is "offline" or "index") expected.Add(WindowsFeed.Mirror);
            expected.Add(WindowsFeed.Package);
            if (mode is not ("normal" or "index")) expected.Add(mirrorPackage);
            Check(transport.Calls.SequenceEqual(expected), $"Порядок серверов {mode}");
            File.WriteAllBytes(path,damaged);
            await Reject<InvalidDataException>(() => manager.Stage(update,_=>{},default), "Подмена кеша");
            Check(!File.Exists(path), "Удаление повреждённого кеша");
            Check(await Manager(source,dir,"0.1.7").CheckForUpdatesAsync() == null, "Равная версия");
            Check(await Manager(source,dir,"0.2.0").CheckForUpdatesAsync() == null, "Отказ от отката");
        }
        var broken = new Transport(url => Bytes(url == WindowsFeed.Feed ? good : damaged));
        using var corrupt = new HttpClient(broken);
        var invalid = Manager(new WindowsFeed(corrupt,key),folder,"0.1.6");
        var offer = await invalid.CheckForUpdatesAsync() ?? throw new Exception();
        await Reject<InvalidDataException>(() => invalid.Stage(offer, _=>{}, default), "Два повреждённых пакета");
        int attempted = broken.Calls.Count;
        await Reject<OperationCanceledException>(() => invalid.Stage(offer, _=>{}, new CancellationToken(true)), "Отмена");
        Check(attempted == broken.Calls.Count, "Повтор после отмены");
    }
}
