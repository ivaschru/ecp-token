using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.IO;
using System.Security.Cryptography;
using System.Text.Json;

namespace EcpToken;

internal sealed class AgentFailure(string code,string message) : Exception(message)
{
    internal string Code => code;
}

// Обычный клиент того же MCP HTTP. Есть одна очередь и один сервер
// независимо от способа подключения. В HTTP передаём содержимое и имена,
// а пути исходников и папки назначения остаются в вызывающем процессе.
internal static class AgentCli
{
    private static AgentFailure Usage() => new("arguments","Проверьте команду, формат, UUID и абсолютные пути.");
    private static AgentFailure TooLarge() => new("size","Размер запроса с файлами в Base64 превышает 64 МиБ.");
    private static AgentFailure Invalid() => new("invalid_response","Не удалось проверить ответ приложения.");

    private static AgentFailure Credential() => new("credential","Проверьте доступ к сохранённому ключу MCP в настройках приложения.");

    // Фабрика только читает защищённую настройку и создаёт клиент. Запуск
    // окна через ConnectCallback возможен лишь при первой отправке HTTP.
    // При выключенном сервере не открываем документы пользователя.
    private static HttpClient Open(Func<bool,HttpClient?> connect,bool launch)
    {
        try
        {
            return connect(launch) ??
                throw new AgentFailure("disabled","Включите локальный MCP-сервер в настройках приложения «ЭЦП Токен».");
        }
        catch (Exception e) when (e is CryptographicException or UnauthorizedAccessException or IOException)
        { throw Credential(); }
    }

    // Возвращаем только предусмотренные поля, даже если приложение прислало
    // объёмный ответ. Тексты исключений ОС могут содержать пути пользователя.
    internal static async Task<(byte[] Json,int ExitCode)> Run(
        string[] args,Func<bool,HttpClient?> connect)
    {
        Guid? requestId = null;
        (byte[],int) Error(string code,string message) =>
            (JsonSerializer.SerializeToUtf8Bytes(requestId == null
                ? (object)new {ok=false,code,message}
                : new {ok=false,code,message,requestId}),1);
        try
        {
            if (args is ["doctor"])
            {
                using var probe = Open(connect,false);
                var version = typeof(AgentCli).Assembly.GetName().Version!.ToString(3);
                // Только отказ соединения при включённом MCP означает, что
                // окно можно открыть впоследствии по submit. Ошибка ключа,
                // другой процесс на порту и выключенный MCP — отдельные коды.
                bool running = true;
                try { await Initialize(probe); }
                catch (HttpRequestException e) when (e.GetBaseException() is AgentFailure {Code:"unavailable"})
                { running = false; }
                return (JsonSerializer.SerializeToUtf8Bytes(new {ok=true,version,running}),0);
            }
            var key = args switch
            {
                ["submit","--id",var id,"--format","attached" or "detached","--",_,..] => id,
                ["status",var id] => id,
                ["fetch",var id,"--output",_] => id,
                _ => throw Usage()
            };
            if (key.Length != 36 || !Guid.TryParseExact(key,"D",out var uuid)) throw Usage();
            requestId = uuid;
            bool submit = args[0]=="submit", fetch = args[0]=="fetch";
            string? output = fetch ? args[3] : null;
            if (output != null && !Path.IsPathFullyQualified(output)) throw Usage();
            if (submit && args.Skip(6).Any(path => !Path.IsPathFullyQualified(path))) throw Usage();
            using var client = Open(connect,submit);
            var query = submit ? Prepare(uuid,args[4],args[6..]) :
                Tool(fetch ? "get_signatures" : "signature_status",new {requestId});
            try
            {
                await Initialize(client);
                using var result = await Send(client,query);
                var reply = Result(result,2);
                if (reply.TryGetProperty("isError",out var err) && err.ValueKind == JsonValueKind.True)
                    throw new AgentFailure("rejected","Проверьте UUID и состояние предыдущего запроса.");
                if (!reply.TryGetProperty("structuredContent",out var data)) throw Invalid();
                return (ParseReply(uuid,output,data),0);
            }
            finally { Array.Clear(query); }
        }
        catch (HttpRequestException e) when (e.GetBaseException() is AgentFailure error)
        { return Error(error.Code,error.Message); }
        catch (AgentFailure e) { return Error(e.Code,e.Message); }
        catch (McpError e) { return Error("files",e.Message); }
        catch (JsonException) { return Error("invalid_response",Invalid().Message); }
        catch (InvalidDataException) { return Error("invalid_response",Invalid().Message); }
        catch { return Error("transport","Соединение с приложением прервано. Проверьте статус по тому же UUID."); }
    }

    private static byte[] Tool(string name,object arguments) => JsonSerializer.SerializeToUtf8Bytes(
        new {jsonrpc="2.0",id=2,method="tools/call",@params=new {name,arguments}});

    // И при doctor, и перед заявкой удостоверяемся, что отвечает нужное
    // приложение с нужной версией протокола. Ошибочный ответ на initialize
    // не должен превращаться в разрешение автозапуска или выдачу файлов.
    private static async Task Initialize(HttpClient client)
    {
        using var hello = await Send(client,JsonSerializer.SerializeToUtf8Bytes(new
        {
            jsonrpc="2.0",id=1,method="initialize",@params=new
            {
                protocolVersion="2025-11-25",capabilities=new {},
                clientInfo=new {name="ecp-token",version=typeof(AgentCli).Assembly.GetName().Version!.ToString(3)}
            }
        }));
        var server = Result(hello,1);
        if (!server.TryGetProperty("protocolVersion",out var version) ||
            version.ValueKind != JsonValueKind.String || !version.ValueEquals("2025-11-25") ||
            !server.TryGetProperty("serverInfo",out var info) || info.ValueKind != JsonValueKind.Object ||
            !info.TryGetProperty("name",out var name) ||
            name.ValueKind != JsonValueKind.String || !name.ValueEquals("ecp-token"))
            throw new AgentFailure("mismatch","Проверьте версию и доступность приложения «ЭЦП Токен».");
        client.DefaultRequestHeaders.Add("MCP-Protocol-Version","2025-11-25");
        using var ready = await Send(client,JsonSerializer.SerializeToUtf8Bytes(
            new {jsonrpc="2.0",method="notifications/initialized"}),notice:true);
    }

    private static JsonElement Result(JsonDocument response,int expectedId)
    {
        var root = response.RootElement;
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("id",out var id) || id.ValueKind != JsonValueKind.Number ||
            !id.TryGetInt32(out var actual) || actual!=expectedId ||
            !root.TryGetProperty("result",out var result) || result.ValueKind != JsonValueKind.Object)
            throw Invalid();
        return result;
    }

    private static async Task<JsonDocument> Send(HttpClient client,byte[] data,bool notice=false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post,McpServer.Address);
        request.Headers.Accept.ParseAdd("application/json, text/event-stream");
        request.Content = new ByteArrayContent(data);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var response = await client.SendAsync(request);
        if (response.StatusCode == HttpStatusCode.Unauthorized) throw Credential();
        if (notice && response.StatusCode == HttpStatusCode.Accepted) return JsonDocument.Parse("{}");
        if (response.StatusCode != HttpStatusCode.OK || notice) throw Invalid();
        return await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(),
            new JsonDocumentOptions {AllowDuplicateProperties=false});
    }

    private static byte[] Prepare(Guid requestId,string format,string[] paths)
    {
        if (paths.Length > 256) throw new AgentFailure("files","Передайте от 1 до 256 файлов.");
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var files = new List<object>();
        var buffers = new List<byte[]>();
        long total = 0;
        try
        {
            foreach (string path in paths)
            {
                var name = Path.GetFileName(path);
                AgentRequest.ValidateName(name,names);
                using var file = File.OpenRead(path);
                // Открываем документ один раз и ограничиваем выделение памяти
                // до чтения. Точный размер с именами проверяется после кодирования.
                long size = file.Length;
                if (size > McpServer.BodyLimit || (total += (size+2)/3*4) > McpServer.BodyLimit)
                    throw TooLarge();
                var data = new byte[size];
                buffers.Add(data);
                file.ReadExactly(data);
                files.Add(new {name,dataBase64=data});
            }
            var message = Tool("request_signature",new {requestId,format,files});
            if (message.Length <= McpServer.BodyLimit) return message;
            Array.Clear(message);
            throw TooLarge();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        { throw new AgentFailure("files","Не удалось прочитать один из файлов. Проверьте доступ."); }
        finally { foreach (var bytes in buffers) Array.Clear(bytes); }
    }

    private static byte[] ParseReply(Guid requestId,string? output,JsonElement answer)
    {
        if (answer.ValueKind != JsonValueKind.Object) throw Invalid();
        if (!answer.TryGetProperty("requestId",out var id) || id.ValueKind != JsonValueKind.String ||
            !id.TryGetGuid(out var parsed) || parsed != requestId ||
            !answer.TryGetProperty("status",out var state) || state.ValueKind != JsonValueKind.String)
            throw Invalid();
        var status = state.GetString();
        if (status is not ("pending" or "signing" or "signed" or "partial" or "declined" or "failed"))
            throw Invalid();
        if (output == null) return JsonSerializer.SerializeToUtf8Bytes(new {ok=true,requestId,status});
        if (!answer.TryGetProperty("signatures",out var files) || files.ValueKind != JsonValueKind.Array ||
            (status is "signed" or "partial") != (files.GetArrayLength() > 0))
            throw Invalid();
        int saved = files.GetArrayLength();
        if (saved > 0) Save(output,files);
        return JsonSerializer.SerializeToUtf8Bytes(new {ok=true,requestId,status,saved});
    }

    private static void Save(string folder,JsonElement files)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var results = new List<(string Path,byte[] Bytes)>();
        try
        {
            foreach (var item in files.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object || !item.TryGetProperty("name",out var value) ||
                    value.ValueKind != JsonValueKind.String || value.GetString() is not string name ||
                    !name.EndsWith(".sig",StringComparison.OrdinalIgnoreCase)) throw Invalid();
                AgentRequest.ValidateName(name[..^4],names);
                var target = Path.Combine(folder,name);
                if (File.Exists(target) || Directory.Exists(target))
                    throw new AgentFailure("output","В папке уже есть такое имя. Выберите другую папку.");
                if (!item.TryGetProperty("dataBase64",out var encoded) || encoded.ValueKind != JsonValueKind.String ||
                    !encoded.TryGetBytesFromBase64(out var bytes) || bytes.Length == 0) throw Invalid();
                results.Add((target,bytes));
            }
            Directory.CreateDirectory(folder);
            foreach (var (target,bytes) in results)
            {
                // Запись в той же папке, затем переименование без замены. Если
                // другой процесс уже создал .sig, его файл останется нетронут.
                string temp = Path.Combine(folder,Path.GetRandomFileName());
                using (var stream = new FileStream(temp,FileMode.CreateNew,FileAccess.Write))
                {
                    try { stream.Write(bytes); stream.Flush(); }
                    catch { stream.Dispose(); File.Delete(temp); throw; }
                }
                try { File.Move(temp,target,overwrite:false); }
                catch { File.Delete(temp); throw; }
            }
        }
        catch (McpError) { throw Invalid(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        { throw new AgentFailure("output","Не удалось сохранить все подписи. Повторите fetch в пустую папку."); }
        finally { foreach (var (_,bytes) in results) Array.Clear(bytes); }
    }
}
