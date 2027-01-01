using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace EcpToken;

// В HTTP-слое нет команд входа, доступа к драйверу и чтения пути. Принимаем
// только содержимое файла. Подписать его может пользователь из обычного окна.
internal sealed class McpError(string text) : Exception(text);

internal sealed record AgentRequest(Guid Id, SourceFile[] Files, bool Attached)
{
    internal static AgentRequest Parse(JsonElement args)
    {
        McpApi.Allow(args,"requestId","files","format");
        Guid id = McpApi.RequestId(args);
        bool attached = args.TryGetProperty("format",out var format) && (format.GetString() switch
        {
            "attached" => true,
            "detached" => false,
            _ => throw new McpError("Формат должен быть detached или attached.")
        });
        var files = args.GetProperty("files");
        if (files.ValueKind != JsonValueKind.Array || files.GetArrayLength() is < 1 or > 256)
            throw new McpError("Передайте от 1 до 256 файлов.");
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var docs = new List<SourceFile>();
        foreach (var item in files.EnumerateArray())
        {
            McpApi.Allow(item,"name","dataBase64");
            var name = item.GetProperty("name").GetString();
            ValidateName(name,names);
            var encoded = item.GetProperty("dataBase64");
            if (encoded.ValueKind != JsonValueKind.String || !encoded.TryGetBytesFromBase64(out var data))
                throw new McpError("Файл должен быть передан в Base64.");
            docs.Add(new SourceFile("",name!,data));
        }
        return new(id,docs.ToArray(),attached);
    }

    // В CLI проверяем до чтения документа, а при сохранении ещё раз
    // проверяем исходную часть имени, пришедшего с расширением .sig.
    internal static void ValidateName(string? name,HashSet<string> names)
    {
        if (string.IsNullOrWhiteSpace(name) || name != name.Trim() || name.EndsWith('.') ||
            name.IndexOfAny(['/', '\\', ':', '"', '*', '?', '|', '<', '>']) >= 0 ||
            name.Any(c => char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c)
                is UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator))
            throw new McpError("Передайте только имя файла без пути и управляющих символов.");
        // Имя .sig должно помещаться в компонент пути NTFS и при ручном
        // экспорте из окна. Учитываем четыре дополнительных знака.
        if (name.Length + 4 > 255)
            throw new McpError("Сократите имя файла, чтобы сохранить его с расширением .sig.");
        // Не разрешаем неоднозначности при отображении пары и выдаче подписи.
        // В частности, одинаково выглядящие NFC и NFD имена считаем одним.
        string stem = name.Split('.')[0].TrimEnd().ToUpperInvariant();
        if (stem is "NUL" or "CON" or "PRN" or "AUX" ||
            (stem.Length == 4 && stem[..3] is "COM" or "LPT" && "123456789¹²³".Contains(stem[3])))
            throw new McpError("Это имя зарезервировано системой.");
        if (name.EndsWith(".sig",StringComparison.OrdinalIgnoreCase))
            throw new McpError("Файл .sig нельзя использовать как исходник.");
        if (!names.Add(name.Normalize())) throw new McpError("Имена файлов в запросе повторяются.");
    }

    internal void Clear()
    {
        foreach (var file in Files) CryptographicOperations.ZeroMemory(file.Bytes);
    }
}

// Удобная для пользователя очередь из одной заявки. Следующая не может
// заменить невыполненную заявку либо забрать ещё не полученный результат.
// Идентификатор отработавшей заявки не используется заново в этом сеансе.
internal sealed class McpInbox : IDisposable
{
    private readonly object _gate = new();
    private readonly HashSet<Guid> _seen = [];
    private AgentRequest? _pending;
    private Guid? _id;
    private string _state = "";
    private bool _closed, _collected;
    private (string Name,byte[] Bytes)[] _signatures = [];
    private Timer? _expiry;
    private byte[] _fingerprint = [];

    internal event Action? Changed;

    internal AgentRequest? Pending
    {
        get { lock (_gate) return _state == "pending" ? _pending : null; }
    }

    // Для повтора после завершения оставляем лишь отпечаток запроса, а не
    // документы. В хеш входят также порядок, границы, формат и точные имена.
    private static byte[] Fingerprint(AgentRequest request)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(BitConverter.GetBytes(request.Attached));
        foreach (var file in request.Files)
        {
            var name = Encoding.UTF8.GetBytes(file.Name);
            hash.AppendData(BitConverter.GetBytes(name.Length));
            hash.AppendData(name);
            hash.AppendData(BitConverter.GetBytes(file.Bytes.Length));
            hash.AppendData(file.Bytes);
        }
        return hash.GetHashAndReset();
    }

    internal object Submit(AgentRequest request)
    {
        var fingerprint = Fingerprint(request);
        lock (_gate)
        {
            if (_closed) throw new McpError("Сервер выключен.");
            if (_id == request.Id)
            {
                if (!CryptographicOperations.FixedTimeEquals(fingerprint,_fingerprint))
                    throw new McpError("Этот requestId уже назначен другому запросу.");
                return Result(false);
            }
            if (_seen.Contains(request.Id)) throw new McpError("Этот requestId уже был обработан.");
            if (_pending != null || (_signatures.Length > 0 && !_collected))
                throw new McpError("Дождитесь решения по предыдущему запросу и получите его подписи.");
            Forget();
            _seen.Add(request.Id);
            _fingerprint = fingerprint;
            _id = request.Id;
            _pending = request;
            _state = "pending";
            // Обработчик только ставит уведомление на диспетчер окна. Он не
            // меняет текущую страницу и не запускает подписание из HTTP.
            Changed?.Invoke();
            return Result(false);
        }
    }

    internal object Query(Guid id,bool collect)
    {
        lock (_gate)
        {
            if (id != _id || _closed) throw new McpError("Запрос не найден или срок результата истёк.");
            return Result(collect);
        }
    }

    private object Result(bool collect)
    {
        if (!collect) return new {requestId = _id,status = _state};
        // Преобразуем в Base64 до снятия блокировки. После этого выключение
        // сервера или другой запрос могут очистить исходные буферы результата.
        var signatures = _signatures.Select(s => new {name=s.Name,dataBase64=Convert.ToBase64String(s.Bytes)}).ToArray();
        if (signatures.Length > 0) _collected = true;
        return new {requestId = _id,status = _state,signatures};
    }

    internal void Begin(AgentRequest job)
    {
        lock (_gate)
        {
            if (_state != "pending" || !ReferenceEquals(job,_pending))
                throw new McpError("Запрос уже не ожидает подписи.");
            _state = "signing";
        }
    }

    // Вызывается из WPF после проверки CAdES и отзыва. Отсутствующий ответ
    // и частичный результат не должны приводить к повторному входу с PIN.
    internal void Finish(AgentRequest job,List<Result> verified,bool declined = false)
    {
        lock (_gate)
        {
            if (!ReferenceEquals(job,_pending)) return;
            if (_state != "signing" && !declined) throw new InvalidOperationException();
            // На экран готовых подписей переходят исходные буферы для ручного
            // экспорта. Агенту даём собственную копию подписи. Закрытие MCP,
            // истечение срока и сброс окна не портят результат другой стороны.
            _signatures = verified.Select(r => (r.File.Name+".sig",r.Signature.ToArray())).ToArray();
            _state = verified.Count == 0 ? declined ? "declined" : "failed" :
                verified.Count == job.Files.Length ? "signed" : "partial";
            if (verified.Count == 0) job.Clear();
            _pending = null;
            Guid completed = job.Id;
            _expiry = new Timer(_ =>
            {
                lock (_gate)
                    if (_id == completed) Forget();
            },null,TimeSpan.FromMinutes(15),Timeout.InfiniteTimeSpan);
            Changed?.Invoke();
        }
    }

    private void Forget()
    {
        _expiry?.Dispose();
        _expiry = null;
        _pending?.Clear();
        _pending = null;
        foreach (var signature in _signatures) CryptographicOperations.ZeroMemory(signature.Bytes);
        _signatures = [];
        CryptographicOperations.ZeroMemory(_fingerprint);
        _fingerprint = [];
        _id = null;
        _state = "";
        _collected = false;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _closed = true;
            Forget();
            _seen.Clear();
            Changed = null;
        }
    }
}
