using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Velopack;
using Velopack.Locators;
using Velopack.Logging;
using Velopack.Sources;

namespace EcpToken;

// Никаких данных о документах или токене здесь нет. Не смешиваем частоту
// проверки самой программы и время обновления списков отзыва сертификатов.
internal sealed record UpdateSettings(bool AutoCheck = true, bool AutoInstall = false,
    DateTimeOffset? LastCheck = null)
{
    internal bool Due(DateTimeOffset now) => AutoCheck &&
        (LastCheck is not { } last || last > now || now - last >= TimeSpan.FromDays(1));

    internal static UpdateSettings Load(string folder)
    {
        try
        {
            return JsonSerializer.Deserialize<UpdateSettings>(
                File.ReadAllBytes(Path.Combine(folder, "updates.json"))) ?? new();
        }
        catch (FileNotFoundException) { return new(); }
        catch (DirectoryNotFoundException) { return new(); }
        // Не включаем фоновую загрузку при недоступных настройках.
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        { return new(false, false); }
    }

    internal void Save(string folder)
    {
        Directory.CreateDirectory(folder);
        var temp = Path.Combine(folder, $"updates-{Guid.NewGuid():N}.tmp");
        try
        {
            File.WriteAllBytes(temp, JsonSerializer.SerializeToUtf8Bytes(this));
            File.Move(temp, Path.Combine(folder, "updates.json"), true);
        }
        finally { File.Delete(temp); }
    }
}

// Сервер и зеркало могут отдать один и тот же подписанный индекс. Адрес
// скачивания определяет программа, а имя, размер и SHA-256 подтверждает
// отдельный ключ издателя Windows. Закрытый ключ остаётся на сборочном Mac.
internal sealed class WindowsFeed(HttpClient http, byte[]? verificationKey = null) : IUpdateSource
{
    internal const string PublicKey = "0wEoDvIyfh93WakV3WkhnSutDVadno91cnbwr6lG0M4=";
    internal const string Feed = "https://ravelin-ai.ru/digital-signature/windows/win-x64.json";
    internal const string Mirror = "https://raw.githubusercontent.com/ivaschru/ecp-token/main/windows/win-x64.json";
    // Постоянное имя заменяется при выпуске. Версия файла на диске и в
    // GitHub берётся из подписи. Старая копия из кеша не пройдёт сверку.
    internal const string Package = "https://ravelin-ai.ru/digital-signature/windows/Ravelin.EcpToken-full.nupkg";
    private readonly byte[] _key = verificationKey ?? Convert.FromBase64String(PublicKey);
    private sealed record Envelope(byte[] payload, byte[] signature);

    internal VelopackAssetFeed Parse(byte[] data)
    {
        try
        {
            var envelope = JsonSerializer.Deserialize<Envelope>(data);
            if (envelope is not { signature: not null, payload.Length: > 0 } || envelope.signature.Length != Ed25519.SignatureSize ||
                !Ed25519.Verify(envelope.signature, 0, _key, 0, envelope.payload, 0, envelope.payload.Length))
                throw new InvalidDataException("Не удалось подтвердить подпись обновления.");
            // Десериализуем именно подписанные исходные байты vpk. В канал
            // Windows x64 выкладываем только один полный пакет, без дельт.
            var feed = VelopackAssetFeed.FromJson(Encoding.UTF8.GetString(envelope.payload));
            if (feed.Assets is not [{ PackageId: "Ravelin.EcpToken", Type: VelopackAssetType.Full,
                    Version: not null, Size: > 0, SHA256.Length: 64 } asset] ||
                !asset.SHA256.All(Uri.IsHexDigit) ||
                !Version.TryParse(asset.Version.ToString(), out var version) ||
                version.Build < 0 || version.Revision != -1 ||
                asset.FileName != $"Ravelin.EcpToken-{version}-full.nupkg")
                throw new InvalidDataException("Пакет обновления не подходит для ЭЦП Токен.");
            return feed;
        }
        catch (Exception e) when (e is JsonException or FormatException or ArgumentException)
        { throw new InvalidDataException("Повреждено описание обновления.", e); }
    }

    // Проверка и загрузка переключаются независимо. При штатной работе
    // второй адрес вообще не открывается. Прерванную пользователем загрузку
    // не возобновляем на другом сервере. Обе копии проходят те же проверки.
    private static bool TryMirror(Exception e, CancellationToken cancel) =>
        !cancel.IsCancellationRequested && e is HttpRequestException or OperationCanceledException
            or InvalidDataException or HttpIOException;

    public async Task<VelopackAssetFeed> GetReleaseFeed(IVelopackLogger logger, string? appId,
        string channel, Guid? stagingId = null, VelopackAsset? latestLocalRelease = null)
    {
        // Не добавляем параметры Velopack (включая идентификатор клиента).
        async Task<VelopackAssetFeed> Read(string url)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
            using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, timeout.Token);
            response.EnsureSuccessStatusCode();
            // Индекс одного пакета занимает менее килобайта. Ограничение
            // предотвращает загрузку целого дистрибутива вместо метаданных.
            await response.Content.LoadIntoBufferAsync(64 * 1024, timeout.Token);
            return Parse(await response.Content.ReadAsByteArrayAsync(timeout.Token));
        }
        try { return await Read(Feed); }
        catch (Exception e) when (TryMirror(e, default)) { return await Read(Mirror); }
    }

    public async Task DownloadReleaseEntry(IVelopackLogger logger, VelopackAsset releaseEntry,
        string localFile, Action<int> progress, CancellationToken cancelToken = default)
    {
        var item = releaseEntry;
        var backup = $"https://github.com/ivaschru/ecp-token/releases/download/windows-v{item.Version}-beta/{item.FileName}";
        try { await Download(Package); }
        catch (Exception e) when (TryMirror(e, cancelToken)) { await Download(backup); }

        async Task Download(string url)
        {
            cancelToken.ThrowIfCancellationRequested();
            // Считаем зависанием отсутствие новых байтов, а не общую длительность
            // передачи. Медленный интернет не должен срывать большую загрузку.
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(cancelToken);
            var limit = TimeSpan.FromSeconds(30);
            idle.CancelAfter(limit);
            using var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, idle.Token);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is long size && size != item.Size)
                throw new InvalidDataException("Размер обновления не совпадает с указанным в подписи.");

            await using var input = await response.Content.ReadAsStreamAsync(idle.Token);
            await using var output = new FileStream(localFile, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[81920];
            long written = 0;
            int previous = -1;
            while (true)
            {
                idle.CancelAfter(limit);
                int count;
                try { count = await input.ReadAsync(buffer, idle.Token); }
                // Разрыв на стороне сервера допускает повтор с зеркала. Ошибку
                // локальной записи (например, полный диск) повтор не исправит.
                catch (IOException e) { throw new HttpRequestException("Загрузка прервана.", e); }
                if (count == 0) break;
                written += count;
                if (written > item.Size) throw new InvalidDataException("Превышен размер обновления.");
                hash.AppendData(buffer, 0, count);
                await output.WriteAsync(buffer.AsMemory(0, count), cancelToken);
                int percent = (int)(written * 100 / item.Size);
                if (percent != previous) progress(previous = percent);
            }
            Verify(item, written, hash.GetHashAndReset());
        }
    }

    internal static void Verify(VelopackAsset item, long size, byte[] digest)
    {
        if (size != item.Size || !item.SHA256.Equals(Convert.ToHexString(digest), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Контрольная сумма обновления не совпадает.");
    }
}

internal sealed class WindowsUpdates : UpdateManager
{
    private static readonly HttpClient Client = new(new SocketsHttpHandler
    {
        UseCookies = false,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        PooledConnectionLifetime = TimeSpan.FromMinutes(5)
    }) { Timeout = Timeout.InfiniteTimeSpan };

    internal WindowsUpdates() : this(new WindowsFeed(Client), null) { }
    internal WindowsUpdates(WindowsFeed source, IVelopackLocator? locator)
        : base(source, new UpdateOptions { ExplicitChannel = "win" }, locator) { }

    internal async Task<FileStream> Stage(UpdateInfo info, Action<int> progress, CancellationToken cancel)
    {
        var item = info.TargetFullRelease;
        // Velopack повторно использует уже готовый файл без проверки.
        // Сверяем кеш и новую загрузку с подписанным индексом перед установкой.
        await DownloadUpdatesAsync(info, progress, cancel).ConfigureAwait(false);
        var path = Path.Combine(Locator.PackagesDir!, item.FileName);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, true);
        try
        {
            WindowsFeed.Verify(item, file.Length, await SHA256.HashDataAsync(file, cancel).ConfigureAwait(false));
            // Windows запрещает подменить файл до передачи команды установщику.
            return file;
        }
        catch (Exception e)
        {
            file.Dispose();
            if (e is InvalidDataException) File.Delete(path);
            throw;
        }
    }
}
