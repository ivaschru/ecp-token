using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EcpToken;

// Изолированная проверка обычного HTTP-клиента и того же Kestrel, что в окне.
// Не открывает GUI. Вместо DPAPI диску передаём случайный индекс записи в
// памяти. Системную защиту Windows, stdout WinExe и PID сокета проверяют на ПК.
internal static class AgentChecks
{
    // Здесь нет реального сервера. Переданная фабрика возвращает null
    // так же, как AgentWindows.Connect при выключенной настройке. Пути
    // намеренно не существуют. При попытке открыть исходник раньше проверки
    // доступа submit вернул бы files вместо disabled.
    private static async Task Disabled(string folder,Action<bool,string> check)
    {
        string id = Guid.NewGuid().ToString("D");
        string output = Path.Combine(folder,"unused");
        string[][] commands =
        [
            ["doctor"],
            ["submit","--id",id,"--format","detached","--",Path.Combine(folder,"missing.pdf")],
            ["status",id],
            ["fetch",id,"--output",output]
        ];
        foreach (var args in commands)
        {
            int checks = 0;
            var (json,exit) = await AgentCli.Run(args,_ => { checks++; return null; });
            var response = JsonSerializer.Deserialize<JsonElement>(json);
            bool hasId = response.TryGetProperty("requestId",out var requestId);
            check(checks == 1 && exit == 1 && !response.GetProperty("ok").GetBoolean() &&
                response.GetProperty("code").GetString()=="disabled" && !response.TryGetProperty("running",out _) &&
                (args[0]=="doctor" ? !hasId : hasId && requestId.GetString()==id) &&
                !Directory.Exists(output),"MCP выключен · "+args[0]+" возвращает disabled без файлов и HTTP");
        }
    }

    // Подмена только уровня транспорта для ошибок подключения и протокола.
    // Успешный цикл submit → status → fetch ниже идёт через настоящий Kestrel.
    private sealed class Probe(Func<HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request,CancellationToken cancel) =>
            Task.FromResult(respond());
    }

    private static async Task ConnectionErrors(Action<bool,string> check)
    {
        var id = Guid.NewGuid().ToString("D");
        static HttpClient Stopped(bool launch) => new(new Probe(() => throw new HttpRequestException(
            "test",new AgentFailure("unavailable","Сервер ещё не запущен."))));
        var cold = await AgentCli.Run(["doctor"],Stopped);
        var data = JsonSerializer.Deserialize<JsonElement>(cold.Json);
        check(cold.ExitCode==0 && data.GetProperty("ok").GetBoolean() && !data.GetProperty("running").GetBoolean() &&
            Version.TryParse(data.GetProperty("version").GetString(),out _),
            "MCP включён, окно закрыто · doctor возвращает running=false");

        async Task Expect(string[] args,Func<bool,HttpClient?> factory,string code)
        {
            var (json,exit) = await AgentCli.Run(args,factory);
            var response = JsonSerializer.Deserialize<JsonElement>(json);
            check(exit == 1 && !response.GetProperty("ok").GetBoolean() &&
                response.GetProperty("code").GetString()==code,args[0]+" · "+code);
        }
        await Expect(["status",id],Stopped,"unavailable");
        await Expect(["doctor"],_ => throw new CryptographicException(),"credential");
        await Expect(["status",id],_ => throw new UnauthorizedAccessException(),"credential");
        await Expect(["doctor"],_ => new(new Probe(() => throw new HttpRequestException())),"transport");
        await Expect(["doctor"],_ => new(new Probe(() => new HttpResponseMessage {
            Content=new StringContent("""{"id":1,"result":{"protocolVersion":"2025-11-25","serverInfo":{"name":"other"}}}""")
        })),"mismatch");
        await Expect(["doctor"],_ => new(new Probe(() => new HttpResponseMessage {
            Content=new StringContent("""{"id":2,"result":{}}""")
        })),"invalid_response");
    }

    internal static async Task Run()
    {
        int total = 0;
        void Check(bool valid,string what)
        {
            if (!valid) throw new Exception(what);
            Console.WriteLine($"OK Agent {++total}  {what}");
        }
        string folder = Directory.CreateTempSubdirectory("ecp-agent-").FullName;
        var store = new Dictionary<string,byte[]>();
        byte[] Protect(byte[] bytes)
        {
            byte[] index = RandomNumberGenerator.GetBytes(16);
            store[Convert.ToHexString(index)] = bytes.ToArray();
            return index;
        }
        byte[] Unprotect(byte[] index) => store[Convert.ToHexString(index)].ToArray();
        McpSettings Settings() => new(folder,Protect,Unprotect);
        try
        {
            using var settings = Settings();
            Check(!settings.Read().Enabled && !Directory.EnumerateFiles(folder).Any(),"Чтение чистой установки");
            Check(settings.Acquire(),"Первое окно управляет настройками");
            using (var second = Settings())
            {
                Check(!second.Acquire(),"Второе окно не владеет сервером");
                try { second.Write(true,true); throw new Exception("Второе окно изменило ключ"); }
                catch (InvalidOperationException) { Check(true,"Запрет конкурирующей замены"); }
            }
            settings.Write(true,false);
            var first = settings.Read();
            Check(first.Enabled && first.Key.Length == 32 && new FileInfo(Path.Combine(folder,"mcp.dpapi")).Length == 16,
                "На диск попадает только результат защиты");
            settings.Write(false,false);
            var disabled = settings.Read();
            Check(!disabled.Enabled && disabled.Key.SequenceEqual(first.Key),"Выключение сохраняет ключ");
            settings.Write(true,false);
            settings.Dispose();
            using var restored = Settings();
            Check(restored.Acquire() && restored.Read().Enabled && restored.Read().Key.SequenceEqual(first.Key),
                "Возврат управления и доступа после нового запуска");

            string key = Convert.ToHexStringLower(first.Key);
            bool startRequested = false;
            HttpClient Connect(bool start)
            {
                startRequested = start;
                var client = new HttpClient(new HttpClientHandler {UseProxy=false,AllowAutoRedirect=false});
                client.DefaultRequestHeaders.Authorization = new("Bearer",key);
                return client;
            }
            string file = Path.Combine(folder,"Пример без расширения");
            string output = Path.Combine(folder,"Подписи");
            string id = Guid.NewGuid().ToString("D");
            var submit = new[]{"submit","--id",id.ToUpperInvariant(),"--format","attached","--",file};
            var fetch = new[]{"fetch",id,"--output",output};
            await File.WriteAllBytesAsync(file,[1,2,3]);
            async Task<JsonElement> Call(string[] args,string? error=null)
            {
                var (json,exit) = await AgentCli.Run(args,Connect);
                var text = Encoding.UTF8.GetString(json);
                if (text.Contains(key) || text.Contains("AQID") || text.Contains("dataBase64") ||
                    text.Contains("signatures") || text.Contains(folder) || text.Contains('\n'))
                    throw new Exception("В stdout появились лишние данные");
                var response = JsonSerializer.Deserialize<JsonElement>(json);
                Check(response.GetProperty("ok").GetBoolean() == (error == null) && exit == (error==null ? 0 : 1) &&
                    (error==null || response.GetProperty("code").GetString()==error),args[0]+" "+(error ?? "ok"));
                return response;
            }
            await Disabled(folder,Check);
            await ConnectionErrors(Check);
            await using (var server = new McpServer(restored.Read().Key))
            {
                await server.Start();
                Check((await Call(["doctor"])).GetProperty("running").GetBoolean() && !startRequested,
                    "Проверка подключённого сервера только чтением");
                await Call(["status","bad"],"arguments");
                await Call(["fetch",id,"--output","relative"],"arguments");
                await Call(["submit","--id",id,"--format","attached","--",file+".sig"],"files");
                await Call(["submit","--id",id,"--format","detached","--",file+"x"],"files");
                // Файл разреженный. По размеру отклоняем его до чтения или
                // передачи содержимого, не выделяя память под большой запрос.
                var large = Path.Combine(folder,"oversize");
                using (var sparse = File.Create(large)) sparse.SetLength(McpServer.BodyLimit+1L);
                await Call(["submit","--id",id,"--format","detached","--",large],"size");
                Check(server.Inbox.Pending == null,"Ошибочные запросы не создали заявку");
                var asked = await Call(submit);
                var job = server.Inbox.Pending!;
                Check(startRequested && asked.GetProperty("requestId").GetString()==id &&
                    asked.GetProperty("status").GetString()=="pending" && job.Attached &&
                    job.Files.Single().Path=="" && job.Files.Single().Bytes.SequenceEqual(new byte[]{1,2,3}),
                    "Только submit разрешает запуск, файл передан без пути");
                Check((await Call(fetch)).GetProperty("saved").GetInt32()==0 && !Directory.Exists(output) && !startRequested,
                    "До согласия нет каталога и подписей");
                await Call(submit);
                Check(ReferenceEquals(job,server.Inbox.Pending),"Повтор не создаёт новую заявку");
                server.Inbox.Begin(job);
                Check((await Call(["status",id])).GetProperty("status").GetString()=="signing" && !startRequested,
                    "Тот же статус в общей очереди");
                server.Inbox.Finish(job,[new Result(job.Files[0],[5,6],DateTimeOffset.UtcNow)]);
                var done = await Call(fetch);
                string saved = Path.Combine(output,Path.GetFileName(file)+".sig");
                Check(done.GetProperty("saved").GetInt32()==1 && done.GetProperty("status").GetString()=="signed" &&
                    File.ReadAllBytes(saved).SequenceEqual(new byte[]{5,6}),"Сохранена только подпись");
                File.WriteAllBytes(saved,[7]);
                await Call(fetch,"output");
                Check(File.ReadAllBytes(saved).SequenceEqual(new byte[]{7}),"Существующий файл не изменён");
            }
            restored.Write(true,true);
            var changed = restored.Read();
            Check(changed.Enabled && !changed.Key.SequenceEqual(first.Key),"Явная замена ключа");
            await using var next = new McpServer(changed.Key);
            await next.Start();
            await Call(["doctor"],"credential");
            key = Convert.ToHexStringLower(changed.Key);
            await Call(["doctor"]);
            await Call(["status",id],"rejected");
        }
        finally
        {
            foreach (var bytes in store.Values) CryptographicOperations.ZeroMemory(bytes);
            Directory.Delete(folder,true);
        }
    }
}
