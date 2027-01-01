using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using EcpToken;

// Настоящий HTTP на loopback, но никакого Windows API и драйвера. Имитация
// действий пользователя вызывает только методы очереди с маркерными байтами.
internal static class McpChecks
{
    internal static async Task Run()
    {
        int total = 0;
        void Check(bool valid,string name)
        {
            if (!valid) throw new Exception(name);
            Console.WriteLine($"OK MCP {++total}  {name}");
        }

        using var client = new HttpClient(new HttpClientHandler {UseProxy=false,AllowAutoRedirect=false});
        string key = "";
        async Task<JsonElement> Send(object body,int code=200,Action<HttpRequestMessage>? change=null)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post,McpServer.Address);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer",key);
            req.Headers.Accept.ParseAdd("application/json, text/event-stream");
            req.Content = new StringContent(body as string ?? JsonSerializer.Serialize(body),Encoding.UTF8,"application/json");
            change?.Invoke(req);
            using var response = await client.SendAsync(req);
            if ((int)response.StatusCode != code) throw new Exception($"HTTP {(int)response.StatusCode}, ожидался {code}");
            string result = await response.Content.ReadAsStringAsync();
            if (result.Contains(key,StringComparison.Ordinal)) throw new Exception("Отражение ключа в ответе.");
            if (code != 200)
            {
                Check(code != 202 || result == "",$"HTTP {code}");
                return default;
            }
            return JsonSerializer.Deserialize<JsonElement>(result);
        }
        Task<JsonElement> Rpc(string method,object? arguments=null) =>
            Send(new {jsonrpc="2.0",id=1,method,@params=arguments ?? new {}});
        async Task<JsonElement> Tool(string name,object arguments,bool reject=false)
        {
            var reply = await Rpc("tools/call",new {name,arguments});
            if (reject)
            {
                Check(reply.TryGetProperty("error",out _) ||
                    reply.GetProperty("result").GetProperty("isError").GetBoolean(),"Отклонено · "+name);
                return default;
            }
            var result = reply.GetProperty("result");
            var data = result.GetProperty("structuredContent");
            if (!JsonElement.DeepEquals(data,JsonSerializer.Deserialize<JsonElement>(result.GetProperty("content")[0].GetProperty("text").GetString()!)))
                throw new Exception("Различаются два представления ответа.");
            return data;
        }

        static object File(string name) => new {name,dataBase64="QUJD"};
        static string? Status(JsonElement reply) => reply.GetProperty("status").GetString();
        const string request="request_signature", status="signature_status", get="get_signatures";
        var id = Guid.NewGuid();
        object Args(Guid requestId,params object[] files) => new {requestId,files};
        object valid = Args(id,File("Пример.txt"));
        var ping = new {jsonrpc="2.0",id=1,method="ping"};
        McpInbox previous;
        await using (var server = new McpServer())
        {
            await server.Start();
            key = server.KeyForClipboard;
            previous = server.Inbox;
            await Send(ping,405,r => r.Method=HttpMethod.Get);
            await Send(ping,405,r => r.Method=HttpMethod.Delete);
            await Send(ping,401,r => r.Headers.Authorization=null);
            await Send(ping,401,r => r.Headers.Authorization=new("Bearer","invalid"));
            await Send(ping,403,r => r.Headers.Host="localhost:17843");
            await Send(ping,403,r => r.Headers.Add("Origin","null"));
            await Send(ping,404,r => r.RequestUri=new Uri(McpServer.Address+"?example"));
            await Send(ping,400,r => r.Headers.Add("MCP-Protocol-Version","legacy"));
            await Send(ping,415,r => r.Content!.Headers.ContentType=new("text/plain"));
            await Send("{",400);
            await Send("{\"id\":1,\"id\":2}",400);
            await Send(new {jsonrpc="2.0",method="notifications/initialized"},202);
            await Send(new {jsonrpc="2.0",method="tools/call",@params=new {name=request,arguments=valid}},202);
            Check(previous.Pending == null,"Уведомление не запускает команду");
            foreach (string version in new[] {"2025-03-26","2025-06-18","2025-11-25","unknown"})
            {
                var hello = (await Rpc("initialize",new {protocolVersion=version})).GetProperty("result");
                Check(hello.GetProperty("protocolVersion").GetString() == (version=="unknown" ? "2025-11-25" : version),"Версия "+version);
            }
            Check((await Rpc("ping")).GetProperty("result").ValueKind == JsonValueKind.Object,"ping");
            Check((await Rpc("tools/list")).GetProperty("result").GetProperty("tools").EnumerateArray()
                .Select(t => t.GetProperty("name").GetString()).SequenceEqual([request,status,get]),"Три инструмента");
            Check((await Rpc("other")).GetProperty("error").GetProperty("code").GetInt32()==-32601,"Неизвестный метод");
            foreach (string file in new[] {"",".sig","../secret",@"C:\secret","file.SiG","f\u202E.txt","file.","NUL.txt","a:stream"})
                await Tool(request,Args(id,File(file)),true);
            foreach (object bad in new object[]
            {
                Args(id),Args(id,File(new string('a',252))),Args(id,File("X"),File("x")),Args(id,File("é"),File("e\u0301")),
                Args(id,new {name="x",dataBase64="??"}),Args(id,new {name="x",dataBase64="",path="x"}),
                Args(id,Enumerable.Range(0,257).Select(i => File(i.ToString())).ToArray()),
                new {requestId=id,files=new[]{File("x")},pin=false},
                new {requestId=id.ToString("N"),files=new[]{File("x")}},
                new {requestId=id,files=new[]{File("x")},format="zip"}
            }) await Tool(request,bad,true);
            Check(previous.Pending == null,"Ошибочные аргументы не создали запрос");
            Check(Status(await Tool(request,valid))=="pending","Сначала только запрос на просмотр");
            var one = previous.Pending!;
            Check(!one.Attached && one.Files[0].Path=="" && one.Files[0].Bytes.AsSpan().SequenceEqual("ABC"u8),"Без пути, detached по умолчанию");
            await Tool(request,valid);
            Check(ReferenceEquals(previous.Pending,one),"Повтор не заменяет документы");
            await Tool(request,Args(id,File("другое")),true);
            await Tool(request,Args(Guid.NewGuid(),File("новое")),true);
            await Tool(status,new {requestId=id,extra=true},true);
            Check((await Tool(get,new {requestId=id})).GetProperty("signatures").GetArrayLength()==0,"До решения агент ничего не получает");
            previous.Finish(one,[],declined:true);
            Check(Status(await Tool(request,valid))=="declined" && one.Files[0].Bytes.All(b=>b==0),"Отказ и очистка оригинала");

            var two = Guid.NewGuid();
            var documents = new {requestId=two.ToString("D").ToUpperInvariant(),files=new[]{File("a"),File("b")},format="attached"};
            await Tool(request,documents);
            var job = previous.Pending!;
            previous.Begin(job);
            Check(job.Attached && Status(await Tool(status,new {requestId=two}))=="signing","Присоединённая подпись и UUID разного регистра");
            byte[] marker = [4,5,6];
            previous.Finish(job,[new Result(job.Files[0],marker,DateTimeOffset.UtcNow)]);
            Check(Status(await Tool(status,new {requestId=two}))=="partial","Частичный результат");
            await Tool(request,Args(Guid.NewGuid(),File("новое")),true);
            var part = (await Tool(get,new {requestId=two})).GetProperty("signatures");
            Check(part.GetArrayLength()==1 && part[0].GetProperty("name").GetString()=="a.sig" &&
                part[0].GetProperty("dataBase64").GetString()=="BAUG","Только подтверждённая часть");

            Check(Status(await Tool(get,new {requestId=two}))=="partial","Повторная выдача до следующего запроса");
            foreach (bool success in new[] {false,true})
            {
                var next = Guid.NewGuid();
                await Tool(request,Args(next,File("x")));
                var chosen = previous.Pending!;
                previous.Begin(chosen);
                previous.Finish(chosen,success ? [new Result(chosen.Files[0],[8],DateTimeOffset.UtcNow)] : []);
                Check(Status(await Tool(get,new {requestId=next}))==(success?"signed":"failed"),"Полный результат либо отказ драйвера");
            }
            Check(marker.AsSpan().SequenceEqual(new byte[]{4,5,6}) && job.Files[0].Bytes.AsSpan().SequenceEqual("ABC"u8),
                "Локальная копия доступна после замены результата в MCP");
            await Tool(get,new {requestId=two},true);
            await Tool(request,valid,true);
        }
        try { previous.Submit(new AgentRequest(id,[],false)); throw new Exception("Старая очередь открыта."); }
        catch (McpError) { Check(true,"Старый обработчик не примет запрос после выключения"); }
        await using var fresh = new McpServer();
        await fresh.Start();
        await Send(ping,401);
        key = fresh.KeyForClipboard;
        await Tool(status,new {requestId=id},true);
        Check((await Rpc("ping")).GetProperty("id").GetInt32()==1,"Новый ключ и чистый сеанс");
    }
}
