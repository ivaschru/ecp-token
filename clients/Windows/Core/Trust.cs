using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Pkix;
using Org.BouncyCastle.X509;

namespace EcpToken;

// Единственная локальная цепочка этой версии повторяет проект Apple.
// Доверие не импортируется из CMS. Только при явном обновлении загружаются
// четыре общедоступных файла по фиксированным адресам без данных документа.
internal sealed record TrustReport(string Message, bool Revoked = false)
{
    // Весь пакет подписан одним и тем же сертификатом. После подтверждения
    // отзыва исключаем весь пакет до выдачи результатов, истории и экспорта.
    // Недоступный список и неподтверждённая цепочка не означают отзыв.
    internal Batch Deliver(Batch batch) => !Revoked ? batch : new Batch([],
        "Сертификат в цепочке отозван. Подписи недоступны для сохранения.");
}

internal sealed class Trust(string directory, string? bundled = null)
{
    internal static readonly Dictionary<string,(string Url,string Hash,string Crl)> Sources = new()
    {
        ["root"] = ("http://crl.gosuslugi.ru/cdp/guc2022.crt",
            "4BB37CC7C0FF4BF2AA893E95076EBB3565C69237EE1B61635BEEE4C1966495C7",
            "http://crl.gosuslugi.ru/cdp/guc2022.crl"),
        ["fns"] = ("http://pki.tax.gov.ru/crt/ca_fns_russia_2025_01.crt",
            "597ED6FEC2D2112D411F880B1355B2C6C924CC3470C1F52EED77205007714DEE",
            "http://pki.tax.gov.ru/cdp/aeec619ebfcd5254b7ebb5c5b2842e161bb21f4c.crl")
    };
    private static X509Certificate Issuer(string name,byte[] bytes)
    {
        if (Convert.ToHexString(SHA256.HashData(bytes)) != Sources[name].Hash)
            throw new InvalidDataException("Сертификат центра отличается от ожидаемого.");
        var cert = new X509CertificateParser().ReadCertificate(bytes);
        cert.CheckValidity();
        return cert;
    }
    private static X509Crl List(byte[] bytes,X509Certificate cert)
    {
        var list = new X509Crl(CertificateList.GetInstance(Asn1Object.FromByteArray(bytes)));
        if (!cert.SubjectDN.Equivalent(list.IssuerDN) ||
            list.GetExtensionValue(X509Extensions.DeltaCrlIndicator) != null ||
            list.GetExtensionValue(X509Extensions.IssuingDistributionPoint) != null ||
            list.ThisUpdate > DateTime.UtcNow || list.NextUpdate == null || list.NextUpdate <= DateTime.UtcNow)
            throw new InvalidDataException("Список отзыва недействителен или устарел.");
        list.Verify(cert.GetPublicKey());
        return list;
    }
    private string Stored(string name) => Path.Combine(directory,name);
    private string BuiltIn(string name) => Path.Combine(bundled ?? Path.Combine(AppContext.BaseDirectory,"Trust"),name);

    // УЦ фиксированы хешами приложения. Их копии из комплекта работают
    // при первом запуске без сети. Обновления пишутся в локальный кэш.
    private X509Certificate Authority(string id)
    {
        var path = BuiltIn(id+".crt");
        if (File.Exists(path))
        {
            try { return Issuer(id,File.ReadAllBytes(path)); }
            catch (Exception) when (File.Exists(Stored(id+".crt"))) { /* Проверяем резервную копию ниже. */ }
        }
        return Issuer(id,File.ReadAllBytes(Stored(id+".crt")));
    }

    private X509Crl SignedList(string id,X509Certificate issuer)
    {
        // Не позволяем относительно старому кэшу перекрыть свежий список
        // из обновлённого пакета. Сравниваем только валидные полные списки.
        X509Crl? newest = null;
        foreach (var path in new[] {BuiltIn(id+".crl"),Stored(id+".crl")})
        {
            if (!File.Exists(path)) continue;
            try
            {
                var list = List(File.ReadAllBytes(path),issuer);
                if (newest == null || list.ThisUpdate > newest.ThisUpdate) newest = list;
            }
            catch (Exception) { /* Просроченный или повреждённый список не участвует в сравнении. */ }
        }
        return newest ?? throw new InvalidDataException("Нет действующего списка отзыва.");
    }

    // PKIX проверяет подписанта, ограничения УЦ и срок. Отзыв показываем
    // отдельно, чтобы отсутствие свежего списка не выдать за отзыв.
    internal TrustReport Report(X509Certificate leaf)
    {
        if (!leaf.IsValidNow) return new("Сейчас сертификат вне срока действия.");
        if (Sources.Keys.Any(id => !File.Exists(Stored(id+".crt")) && !File.Exists(BuiltIn(id+".crt"))))
            return new("Для проверки цепочки ФНС обновите списки отзыва.");
        X509Certificate root, fns;
        try
        {
            root = Authority("root");
            fns = Authority("fns");
            var path = new PkixCertPath(new List<X509Certificate>{leaf,fns});
            var config = new PkixParameters(new HashSet<TrustAnchor>{new(root,null)}){ IsRevocationEnabled=false };
            new PkixCertPathValidator().Validate(path,config);
        }
        catch (Exception) { return new("Цепочка ФНС 2025 – Минцифры 2022 не подтверждена."); }
        try
        {
            var a = SignedList("fns",fns);
            var b = SignedList("root",root);
            if (a.IsRevoked(leaf) || b.IsRevoked(fns)) return new("Обнаружен отзыв сертификата в цепочке.",Revoked:true);
            return new("Цепочка ФНС подтверждена. Отзыв не найден. " + Dates(a,b));
        }
        catch (Exception) { return new("Цепочка ФНС подтверждена. Для проверки отзыва обновите списки."); }
    }
    private static string Dates(X509Crl fns,X509Crl root) =>
        $"Списки действуют до {fns.NextUpdate!.Value.ToLocalTime():dd.MM.yyyy HH:mm} (ФНС) и {root.NextUpdate!.Value.ToLocalTime():dd.MM.yyyy HH:mm} (Минцифры).";
    internal string Status() => Dates(SignedList("fns",Authority("fns")),SignedList("root",Authority("root")));

    internal async Task<string> Refresh()
    {
        Directory.CreateDirectory(directory);
        using var http = new HttpClient(new HttpClientHandler { UseCookies=false });
        var updated = new Dictionary<string,X509Crl>();
        foreach (var (id,source) in Sources)
        {
            var certificate = await http.GetByteArrayAsync(source.Url);
            var issuer = Issuer(id,certificate);
            var bytes = await http.GetByteArrayAsync(source.Crl);
            var candidate = List(bytes,issuer);
            var path = Stored(id+".crl");
            if (File.Exists(path) || File.Exists(BuiltIn(id+".crl")))
            {
                X509Crl? previous = null;
                try { previous = SignedList(id,issuer); }
                catch (Exception) { /* Просроченный кэш можно заменить новым подписанным списком. */ }
                if (previous != null && previous.ThisUpdate > candidate.ThisUpdate)
                    throw new InvalidDataException("В кэше более свежий список. Он сохранён.");
            }
            // Проверенный кэш заменяется без промежуточного неполного файла.
            foreach (var (target,content) in new[]{(Stored(id+".crt"),certificate),(path,bytes)})
            {
                var tmp = Stored(Path.GetRandomFileName());
                try { File.WriteAllBytes(tmp,content); File.Move(tmp,target,true); }
                finally { File.Delete(tmp); }
            }
            updated[id] = candidate;
        }
        return Dates(updated["fns"],updated["root"]);
    }
}
