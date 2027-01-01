using System.IO;
using System.Security.Cryptography;
using System.Text;
using Net.Pkcs11Interop.Common;

namespace EcpToken;

// В тестах этот узкий интерфейс заменяет системный диалог. Приложение
// использует только WindowsHello. В метод не уходит ни PIN, ни документ.
internal interface IHelloKey
{
    Task<byte[]> Answer(string name,byte[] challenge,bool create);
    Task Delete(string name);
}

// Один экземпляр на один пакет. Не используем record — диагностическое
// представление и сравнение не должны включать секретные буферы.
internal sealed class PinAttempt(string serial,byte[] value,byte[]? envelope=null,bool restored=false) : IDisposable
{
    internal string Serial {get;} = serial;
    internal byte[]? Envelope {get;} = envelope;
    internal bool Restored {get;} = restored;
    internal bool Accepted {get; private set;}
    internal bool Rejected {get; private set;}
    private bool _consumed;

    // Решение о сохранении принимается по результату единственного C_Login.
    // Ни ошибка чтения сертификата, ни сбой USB не означают неверный PIN.
    internal void LoginOnce(string actualSerial,bool lastTry,Action<byte[]> login)
    {
        if (_consumed) throw new InvalidOperationException("Вход уже завершён.");
        try
        {
            if (actualSerial != Serial)
                throw new InvalidOperationException("Рутокен изменился. PIN не отправлен.");
            if (Restored && lastTry)
                throw new InvalidOperationException("Осталась одна попытка. Сохранённый PIN не отправлен. Проверьте PIN и введите вручную.");
            login(value);
            Accepted = true;
        }
        catch (Pkcs11Exception e) when (e.RV is CKR.CKR_PIN_INCORRECT or CKR.CKR_PIN_INVALID or CKR.CKR_PIN_LEN_RANGE or CKR.CKR_PIN_LOCKED)
        {
            Rejected = true;
            throw;
        }
        finally { Dispose(); }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(value);
        _consumed = true;
    }
}

// Запись привязана к серийному номеру, а не к сертификату. В файле только
// случайные соль и nonce, тег AES-GCM и зашифрованный PIN. Для воспроизведения
// ключа нужен ответ выделенного ключа Windows Hello с новым подтверждением.
// Эти ответы никогда не используются как подписи документов и не покидают
// приложение. Подпись CAdES по-прежнему выполняет только Рутокен.
internal sealed class HelloStore(string directory,IHelloKey hello)
{
    private const string Domain = "ru.ravelin-ai.ecptoken.hello.v1.";
    private const int Salt = 32, Nonce = 12, Tag = 16, Header = Salt+Nonce+Tag;
    private readonly HashSet<string> _stale = [];

    internal static bool Identified(string? serial) =>
        !string.IsNullOrWhiteSpace(serial) && serial.Trim(' ','0').Length != 0;

    private static byte[] Binding(string serial)
    {
        if (!Identified(serial)) throw new InvalidOperationException("Не удалось прочитать серийный номер.");
        return SHA256.HashData(Encoding.UTF8.GetBytes(Domain+serial));
    }

    internal string Location(string serial) => Path.Combine(directory,Convert.ToHexString(Binding(serial))+".bin");
    internal bool Exists(string? serial) => Identified(serial) && File.Exists(Location(serial!));
    internal bool CanRead(string serial) => Exists(serial) && !_stale.Contains(serial);

    private static byte[] Challenge(string serial,byte[] record)
    {
        if (record.Length <= Header) throw new InvalidDataException("Запись Windows Hello повреждена.");
        return [..Binding(serial),..record.AsSpan(0,Salt)];
    }

    // Новый системный ключ при каждом явном сохранении. Не меняем предыдущий
    // до успешного входа и атомарной записи нового конверта. Даже повреждённое
    // содержимое файла не может указать произвольное имя учётных данных.
    private static string Name(byte[] challenge) => Domain + Convert.ToHexString(SHA256.HashData(challenge));

    private async Task<byte[]> Protect(string serial,byte[] record,byte[]? plain)
    {
        var challenge = Challenge(serial,record);
        bool create = plain != null;
        var answer = await hello.Answer(Name(challenge),challenge,create);
        try
        {
            // Windows Hello KeyCredential подписывает запрос RSA/SHA-256 с
            // PKCS#1 v1.5. Одинаковый запрос даёт один и тот же ответ. Новый
            // nonce относится только к этой записи. Серийный номер входит и в
            // подписанный контекст, и в аутентифицируемые данные контейнера.
            byte[] key = HKDF.DeriveKey(HashAlgorithmName.SHA256,answer,32,record[..Salt],Binding(serial));
            try
            {
                using var cipher = new AesGcm(key,Tag);
                var nonce = record.AsSpan(Salt,Nonce);
                var tag = record.AsSpan(Salt+Nonce,Tag);
                var bytes = record.AsSpan(Header);
                if (plain != null)
                {
                    cipher.Encrypt(nonce,plain,bytes,tag,challenge);
                    return record;
                }
                var pin = new byte[bytes.Length];
                try { cipher.Decrypt(nonce,bytes,tag,pin,challenge); }
                catch { CryptographicOperations.ZeroMemory(pin); throw; }
                return pin;
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        catch
        {
            if (create) await hello.Delete(Name(challenge));
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(answer); }
    }

    internal async Task<PinAttempt> Prepare(string serial,byte[] pin)
    {
        try
        {
            var record = new byte[Header+pin.Length];
            RandomNumberGenerator.Fill(record.AsSpan(0,Salt+Nonce));
            await Protect(serial,record,pin);
            return new PinAttempt(serial,pin,record);
        }
        catch { CryptographicOperations.ZeroMemory(pin); throw; }
    }

    internal async Task<PinAttempt> Read(string serial)
    {
        if (!CanRead(serial)) throw new InvalidOperationException("Введите PIN вручную.");
        var record = await File.ReadAllBytesAsync(Location(serial));
        var pin = await Protect(serial,record,null);
        return new PinAttempt(serial,pin,restored:true);
    }

    internal async Task Forget(string serial)
    {
        if (!Exists(serial)) return;
        _stale.Add(serial);
        string path = Location(serial);
        var old = await File.ReadAllBytesAsync(path);
        // При отказе ОС удалить ключ всё равно убираем шифротекст. При
        // ошибке удаления файла сам ключ уже удалён либо заблокирован в сеансе.
        try
        {
            if (old.Length > Header) await hello.Delete(Name(Challenge(serial,old)));
        }
        finally { File.Delete(path); }
    }

    internal async Task<string?> Complete(PinAttempt attempt)
    {
        attempt.Dispose();
        string serial = attempt.Serial;
        if (attempt.Restored && attempt.Rejected)
        {
            try { await Forget(serial); }
            catch { return "Не удалось полностью удалить старый PIN. Забудьте его в «Мой Рутокен». Повторного входа не было."; }
            return "Старый PIN удалён с компьютера. Повторного входа не было.";
        }
        if (attempt.Envelope is not { } record) return null;
        string name = Name(Challenge(serial,record));
        if (!attempt.Accepted)
        {
            try { await hello.Delete(name); return null; }
            catch { return "PIN не сохранён. Не удалось удалить временный ключ Windows Hello."; }
        }

        string path = Location(serial);
        string temp = path+"."+Guid.NewGuid().ToString("N")+".tmp";
        byte[]? old = null;
        try
        {
            Directory.CreateDirectory(directory);
            if (File.Exists(path)) old = await File.ReadAllBytesAsync(path);
            await File.WriteAllBytesAsync(temp,record);
            File.Move(temp,path,true);
            _stale.Remove(serial);
        }
        catch
        {
            try { await hello.Delete(name); }
            catch { /* При неудаче записи на диске нет опубликованной пары. */ }
            return "Не удалось сохранить PIN для Windows Hello. При следующей подписи введите его вручную.";
        }
        finally
        {
            try { File.Delete(temp); }
            catch (IOException) { /* Удалённый ключ делает остаток записи бесполезным. */ }
            catch (UnauthorizedAccessException) { /* Не скрываем результат входа на токен. */ }
        }
        if (old is { Length: > Header })
        {
            try { await hello.Delete(Name(Challenge(serial,old))); }
            catch { return "PIN сохранён. Windows не смогла удалить прежний ключ Hello."; }
        }
        return "PIN для этого Рутокена сохранён с Windows Hello.";
    }
}
