using System.IO;
using System.Security.Cryptography;
using System.Text.Json;
using Org.BouncyCastle.X509;

namespace EcpToken;

internal sealed record Used(string Id, string Owner, string Ending, DateTimeOffset Expires)
{
    internal static Used From(X509Certificate certificate) =>
        new(Convert.ToHexString(SHA256.HashData(certificate.GetEncoded())), Cades.Owner(certificate),
            certificate.SerialNumber.ToString(16).ToUpperInvariant().TakeLastText(4),
            new DateTimeOffset(certificate.NotAfter.ToUniversalTime()));
    public override string ToString() => $"{Owner}   ·   …{Ending}   ·   до {Expires.LocalDateTime:dd.MM.yyyy HH:mm}";

    // Локальные календарные даты. При истечении ровно в полночь последним
    // доступным днём считается предыдущий. Не догоняем прошедшие пороги.
    internal static DateTime[] Plan(DateTime end, DateTime now)
    {
        var day = end.Date;
        var last = day == end ? day.AddDays(-1) : day;
        var early = end.AddHours(-1);
        var final = early < last ? last : early < last.AddHours(10) ? early : last.AddHours(10);
        DateTime[] dates = [day.AddMonths(-1).AddHours(10),day.AddDays(-14).AddHours(10),
            day.AddDays(-7).AddHours(10),day.AddDays(-3).AddHours(10),final];
        return dates.Where(d => d > now && d < end).ToArray();
    }
}

internal sealed class Certificates(string directory)
{
    private readonly string _file = Path.Combine(directory,"certificates.json");
    internal Used[] Read() => File.Exists(_file)
        ? JsonSerializer.Deserialize<Used[]>(File.ReadAllBytes(_file))
            ?? throw new InvalidDataException("Список сертификатов недоступен.")
        : [];
    internal void Update(Used item, bool add)
    {
        // Удаление отключает только локальное напоминание. Сертификат на
        // Рутокене и записи истории не изменяются. Повторный выпуск на того же
        // владельца получит отдельный отпечаток и независимое расписание.
        var list = Read().Where(c => c.Id != item.Id).ToList();
        if (add) list.Add(item);
        Directory.CreateDirectory(directory);
        var tmp = Path.Combine(directory,Path.GetRandomFileName());
        try
        {
            File.WriteAllBytes(tmp,JsonSerializer.SerializeToUtf8Bytes(list.OrderBy(c => c.Expires)));
            File.Move(tmp,_file,true);
        }
        finally { File.Delete(tmp); }
    }
}
