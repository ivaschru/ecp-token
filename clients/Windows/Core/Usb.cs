using System.IO;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.X509;

namespace EcpToken;

internal sealed record Identity(string Serial, string Model, byte[] Identifier, X509Certificate Cert, string PinStatus, bool Locked, bool LastTry)
{
    public override string ToString() =>
        $"{Cades.Owner(Cert)}   ·   до {Cert.NotAfter.ToLocalTime():dd.MM.yyyy}   ·   …{Cert.SerialNumber.ToString(16).ToUpperInvariant().TakeLastText(6)}";
}

internal static class Labels
{
    internal static string TakeLastText(this string value, int count) =>
        value.Length > count ? value[^count..] : value;

    internal static string Error(Exception e) => e switch
    {
        Pkcs11Exception { RV: CKR.CKR_PIN_INCORRECT or CKR.CKR_PIN_INVALID or CKR.CKR_PIN_LEN_RANGE }
            => "Неверный PIN. Число попыток ограничено.",
        Pkcs11Exception { RV: CKR.CKR_PIN_LOCKED } => "PIN заблокирован. Обратитесь к администратору Рутокена.",
        Pkcs11Exception p => $"Ошибка Рутокена в {p.Method} ({p.RV}). Проверьте подключение по USB.",
        Org.BouncyCastle.Cms.CmsException => "Подпись не прошла проверку. Убедитесь, что выбран нужный оригинал.",
        DllNotFoundException or BadImageFormatException => "Установите 64-разрядный драйвер Рутокена для Windows.",
        _ => e.Message
    };
}

internal static partial class Usb
{
    // Константы из rtpkcs11t.h и pkcs11tc26_12.h. Активный интерфейс отличает
    // прямое подключение по USB от бесконтактного ридера на том же компьютере.
    private const ulong CurrentInterface = 0x80003003, TokenInfo = 0x80000001;
    private const CKM GostDigest = (CKM)0xD4321012;
    private const CKM GostSign = (CKM)0x1201;
    private static IPkcs11Library Open()
    {
        // Полный путь нужен, чтобы не загружать DLL из каталога документа.
        var path = Path.Combine(Environment.SystemDirectory, "rtPKCS11ECP.dll");
        if (!File.Exists(path)) throw new DllNotFoundException();
        var factory = new Pkcs11InteropFactories();
        return factory.Pkcs11LibraryFactory.LoadPkcs11Library(factory, path, AppType.MultiThreaded);
    }

    private static byte[] Read(ISession session, IObjectHandle obj, ulong attr)
    {
        using var a = session.GetAttributeValue(obj, new List<ulong> { attr })[0];
        return a.CannotBeRead ? [] : a.GetValueAsByteArray();
    }

    private static bool IsUsb(ISession session)
    {
        var attributes = session.Factories.ObjectAttributeFactory;
        using var hardware = attributes.Create(CKA.CKA_CLASS, CKO.CKO_HW_FEATURE);
        using var type = attributes.Create(CKA.CKA_HW_FEATURE_TYPE, TokenInfo);
        var obj = session.FindAllObjects([hardware, type]).FirstOrDefault();
        if (obj == null) return false;
        var mask = Read(session, obj, CurrentInterface);
        return mask.Length > 0 && (mask[0] & 0xA1) == 1;
    }

    private static List<IObjectHandle> Objects(ISession session, CKO kind, byte[]? id = null)
    {
        var attributes = session.Factories.ObjectAttributeFactory;
        using var type = attributes.Create(CKA.CKA_CLASS, kind);
        if (id == null) return session.FindAllObjects([type]);
        using var key = attributes.Create(CKA.CKA_ID, id);
        return session.FindAllObjects([type, key]);
    }

    private static IEnumerable<Identity> Identities(ISession session, ITokenInfo info)
    {
        foreach (var obj in Objects(session, CKO.CKO_CERTIFICATE))
        {
            var id = Read(session, obj, (ulong)CKA.CKA_ID);
            if (id.Length == 0) continue;
            X509Certificate cert;
            try { cert = new X509CertificateParser().ReadCertificate(Read(session, obj, (ulong)CKA.CKA_VALUE)); }
            catch (Org.BouncyCastle.Security.Certificates.CertificateException) { continue; }
            if (cert == null || !Cades.Supports(cert)) continue;
            var publicKeys = Objects(session, CKO.CKO_PUBLIC_KEY, id);
            if (publicKeys.Count != 1) continue;
            // У ГОСТ 2012/256 внутри BIT STRING сертификата находится OCTET STRING
            // с теми же двумя координатами, что и в CKA_VALUE открытого ключа.
            var encoded = Asn1OctetString.GetInstance(cert.SubjectPublicKeyInfo.ParsePublicKey()).GetOctets();
            if (!Read(session, publicKeys[0], (ulong)CKA.CKA_VALUE).AsSpan().SequenceEqual(encoded)) continue;
            // Стандартные флаги PKCS#11 различают последнюю попытку и
            // блокировку, но не дают точного числа оставшихся попыток.
            var flags = info.TokenFlags;
            string pinStatus = flags.UserPinLocked ? "PIN заблокирован."
                : flags.UserPinFinalTry ? "Осталась одна попытка ввода PIN."
                : flags.UserPinCountLow ? "Число попыток ввода PIN уменьшилось." : "";
            yield return new Identity(info.SerialNumber, info.Model, id, cert, pinStatus, flags.UserPinLocked, flags.UserPinFinalTry);
        }
    }

    internal static Identity[] Scan()
    {
        using var library = Open();
        var choices = new List<Identity>();
        foreach (var slot in library.GetSlotList(SlotsType.WithTokenPresent))
        {
            using var session = slot.OpenSession(SessionType.ReadOnly);
            if (IsUsb(session)) choices.AddRange(Identities(session, slot.GetTokenInfo()));
        }
        if (choices.Count == 0)
            throw new InvalidOperationException("Подключите Рутокен по USB с ключом ГОСТ 2012/256 и сертификатом PKCS#11.");
        return choices.ToArray();
    }

    // Дозируем обработку на устройстве и показываем долю прочитанных байтов.
    // Драйвер завершает текущий вызов. Следующий блок при отмене не отправляется.
    private sealed class Meter(byte[] bytes, Action<int> progress, CancellationToken stop)
        : MemoryStream(bytes, writable: false)
    {
        public override int Read(byte[] buffer, int offset, int count)
        {
            stop.ThrowIfCancellationRequested();
            int n = base.Read(buffer, offset, count);
            if (Length > 0) progress((int)(Position * 100 / Length));
            return n;
        }
    }

    internal static Batch Sign(Identity selected, SourceFile[] docs, bool attached, bool fast,
                               PinAttempt pin, IProgress<string> progress, CancellationToken stop, Action commit)
    {
        var completed = new List<Result>();
        try
        {
            using var library = Open();
            var slot = library.GetSlotList(SlotsType.WithTokenPresent)
                .SingleOrDefault(x => x.GetTokenInfo().SerialNumber == selected.Serial)
                ?? throw new InvalidOperationException("Подключите выбранный Рутокен по USB.");
            // Для программного хеширования драйверу требуется RW-сеанс.
            using var session = slot.OpenSession(fast ? SessionType.ReadWrite : SessionType.ReadOnly);
            var info = slot.GetTokenInfo();
            if (!IsUsb(session) || !Identities(session, info).Any(i => i.Serial == selected.Serial &&
                i.Cert.Equals(selected.Cert) && i.Identifier.AsSpan().SequenceEqual(selected.Identifier)))
                throw new InvalidOperationException("Сертификат или подключение изменились. PIN не передан.");
            if (info.TokenFlags.UserPinLocked)
                throw new InvalidOperationException("PIN заблокирован. Обратитесь к администратору.");
            var capability = slot.GetMechanismInfo(GostDigest).MechanismFlags;
            if (!capability.Digest || (!fast && !capability.Hw))
                throw new InvalidOperationException("Выбранный способ хеширования недоступен. PIN не передан.");
            var factory = session.Factories.MechanismFactory;
            using var hash = fast ? factory.Create(GostDigest, Cades.Hash.GetDerEncoded()) : factory.Create(GostDigest);
            var digests = new List<byte[]>();
            foreach (var doc in docs)
            {
                stop.ThrowIfCancellationRequested();
                int index = digests.Count + 1;
                int previous = -1;
                progress.Report($"Обработка файла {index} из {docs.Length}");
                using var input = new Meter(doc.Bytes, pct =>
                {
                    if (pct != previous) progress.Report($"Обработка файла {index} из {docs.Length}   ·   {pct} %");
                    previous = pct;
                }, stop);
                var digest = session.Digest(hash, input, fast ? 262144 : 4096);
                if (digest.Length != 32) throw new InvalidDataException("Ошибка расчёта хеша.");
                digests.Add(digest);
            }

            // При отмене на этапе вычисления ни один вход не выполнен. Не сохраняем
            // PIN на следующий файл и не повторяем попытку даже после обрыва USB.
            stop.ThrowIfCancellationRequested();
            if (!selected.Cert.IsValidNow) throw new InvalidOperationException("Срок сертификата не подходит.");
            // После долгого хеширования повторно сверяем устройство и последнюю
            // попытку. Восстановленный PIN не должен заблокировать токен, если
            // владелец успел поменять его в другой программе.
            var current = slot.GetTokenInfo();
            if (current.TokenFlags.UserPinLocked)
                throw new InvalidOperationException("PIN заблокирован. Обратитесь к администратору.");
            commit();
            pin.LoginOnce(current.SerialNumber,current.TokenFlags.UserPinFinalTry,
                bytes => session.Login(CKU.CKU_USER,bytes));
            try
            {
                var keys = Objects(session, CKO.CKO_PRIVATE_KEY, selected.Identifier);
                if (keys.Count != 1) throw new InvalidOperationException("Не удалось однозначно выбрать ключ.");
                using var sign = factory.Create(GostSign);
                for (int i = 0; i < docs.Length; i++)
                {
                    stop.ThrowIfCancellationRequested();
                    if (!selected.Cert.IsValidNow) throw new InvalidOperationException("Срок сертификата истёк.");
                    progress.Report($"Подписываем и проверяем файл {i + 1} из {docs.Length}");
                    var sig = Cades.Create(selected.Cert, docs[i].Bytes, digests[i], attached,
                        attrs => session.Sign(sign, keys[0], session.Digest(hash, attrs)));
                    // Сначала проверяем DER, исходный файл и сертификат независимо
                    // от токена, только затем разрешаем эту конкретную пару к экспорту.
                    Cades.Verify(sig, docs[i].Bytes, selected.Cert);
                    completed.Add(new Result(docs[i], sig, DateTimeOffset.Now));
                }
            }
            finally { session.Logout(); }
            return new Batch(completed, null);
        }
        catch (OperationCanceledException) { return new Batch(completed, "Операция отменена."); }
        catch (Exception e) { return new Batch(completed, Labels.Error(e)); }
        finally { pin.Dispose(); }
    }
}
