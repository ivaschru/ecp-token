using System.IO;
using System.Security.Cryptography;

namespace EcpToken;

// Отдельный файл содержит состояние выключателя и 256-битный ключ целиком
// под защитой DPAPI текущего пользователя. Реализацию защиты передаёт Windows,
// автономные тесты используют только временную папку и случайные данные.
internal sealed class McpSettings(string folder,Func<byte[],byte[]> protect,Func<byte[],byte[]> unprotect) : IDisposable
{
    private readonly string _path = Path.Combine(folder,"mcp.dpapi");
    private FileStream? _owner;

    // Открыть несколько документов можно и в разных окнах. Управлять сервером
    // и менять его настройки может только владелец блокировки. При закрытии
    // процесса Windows освобождает её автоматически, в файле нет данных.
    internal bool Acquire()
    {
        if (_owner != null) return true;
        Directory.CreateDirectory(folder);
        try
        {
            _owner = new FileStream(_path+".lock",FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
            return true;
        }
        catch (IOException) { return false; }
    }

    internal (bool Enabled,byte[] Key) Read()
    {
        byte[] bytes;
        try { bytes = File.ReadAllBytes(_path); }
        catch (FileNotFoundException) { return (false,[]); }
        catch (DirectoryNotFoundException) { return (false,[]); }
        var plain = unprotect(bytes);
        try
        {
            if (plain.Length != 33 || plain[0] > 1) throw new CryptographicException();
            return (plain[0] == 1,plain[1..]);
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    // Ошибка чтения не даёт незаметно выдать новый ключ. Заменить его
    // можно только по явной команде. Отключение сохраняет старое значение.
    internal void Write(bool enabled,bool replace)
    {
        if (_owner == null) throw new InvalidOperationException();
        byte[] key = replace ? [] : Read().Key;
        byte[] plain = new byte[33];
        try
        {
            plain[0] = enabled ? (byte)1 : (byte)0;
            if (key.Length == 0) RandomNumberGenerator.Fill(plain.AsSpan(1));
            else key.CopyTo(plain,1);
            string temp = _path+"."+Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllBytes(temp,protect(plain));
                File.Move(temp,_path,true);
            }
            finally { File.Delete(temp); }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    public void Dispose() => _owner?.Dispose();
}
