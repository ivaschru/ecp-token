using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace EcpToken;

// Выбор файлов фиксирует ровно те байты, которые попадут в подпись. До экспорта
// храним их в памяти, чтобы новая версия с тем же путём не попала в готовую пару.
internal sealed record SourceFile(string Path, string Name, byte[] Bytes)
{
    internal static SourceFile[] Load(IEnumerable<string> paths)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return paths.Select(path =>
        {
            if (path.EndsWith(".sig", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Для .sig выберите «Проверить подпись». Можно подписать остальные файлы.");
            var name = System.IO.Path.GetFileName(path);
            for (int n = 2; !names.Add(name); n++)
                name = $"{System.IO.Path.GetFileNameWithoutExtension(path)} ({n}){System.IO.Path.GetExtension(path)}";
            return new SourceFile(path, name, File.ReadAllBytes(path));
        }).ToArray();
    }
}

internal sealed record Result(SourceFile File, byte[] Signature, DateTimeOffset When);
internal sealed record Batch(List<Result> Success, string? Error);

internal static class Outputs
{
    // Пишем в отдельную папку, не затирая ни исходники, ни существующие подписи.
    // Данные становятся видны под итоговым именем только после записи всего набора.
    public static string Write(string parent, IEnumerable<Result> results, bool originals)
    {
        var temp = Path.Combine(parent, "." + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(temp);
        try
        {
            foreach (var item in results)
            {
                string to = Path.Combine(temp, item.File.Name);
                if (originals) File.WriteAllBytes(to, item.File.Bytes);
                File.WriteAllBytes(to + ".sig", item.Signature);
            }
            var date = DateTime.Now.ToString("yyyy-MM-dd HH-mm-ss");
            string dest = Path.Combine(parent, "Подписи " + date);
            for (int i = 2; Directory.Exists(dest) || File.Exists(dest); i++)
                dest = Path.Combine(parent, $"Подписи {date} ({i})");
            Directory.Move(temp, dest);
            return dest;
        }
        catch
        {
            Directory.Delete(temp, true);
            throw;
        }
    }
}

// Отдельный локальный журнал содержит только имя, адрес, время и контрольную сумму.
// SHA-256 нужен для сравнения по старому адресу, не для электронной подписи ГОСТ.
internal sealed record HistoryItem(string FileName, string Location, DateTimeOffset Signed, string Hash)
{
    public static HistoryItem Create(Result result) =>
        new(Path.GetFileName(result.File.Path), result.File.Path, result.When,
            Convert.ToHexString(SHA256.HashData(result.File.Bytes)));
    public bool Matches(byte[] bytes) => Convert.ToHexString(SHA256.HashData(bytes)) == Hash;
    public override string ToString() => $"{Signed.LocalDateTime:dd.MM.yyyy HH:mm}     {FileName}";
}

internal sealed class History(string directory)
{
    private readonly string _file = Path.Combine(directory, "history.json");
    public HistoryItem[] Read() => File.Exists(_file)
        ? JsonSerializer.Deserialize<HistoryItem[]>(File.ReadAllBytes(_file))
            ?? throw new InvalidDataException("Не удалось прочитать историю.")
        : [];
    public void Add(List<Result> results) => Save(results.Select(HistoryItem.Create).Concat(Read()));
    public void Remove(HistoryItem item)
    {
        var list = Read().ToList();
        if (list.Remove(item)) Save(list);
    }
    private void Save(IEnumerable<HistoryItem> source)
    {
        Directory.CreateDirectory(directory);
        var tmp = Path.Combine(directory, Path.GetRandomFileName());
        try
        {
            // Отдельный файл не даёт прерыванию записи испортить предыдущие данные.
            var entries = source.ToList();
            File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(entries));
            File.Move(tmp, _file, true);
        }
        finally { File.Delete(tmp); }
    }
    public void Clear() => File.Delete(_file);
}
