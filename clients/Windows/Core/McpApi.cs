using System.Text.Json;

namespace EcpToken;

// Stateless Streamable HTTP. Заголовки и HTTP-коды обрабатывает McpServer,
// здесь только JSON-RPC. У обработчика нет доступа к окну, PIN или USB.
internal static class McpApi
{
    private const string Latest = "2025-11-25";
    internal static bool Supported(string? version) => version is Latest or "2025-06-18" or "2025-03-26";

    private static readonly object IdField = new { type="string", format="uuid" };
    private static readonly object IdSchema = new
    {
        type="object", properties=new {requestId=IdField},
        required=new[] {"requestId"}, additionalProperties=false
    };
    private static readonly object[] Tools =
    [
        new
        {
            name="request_signature",
            description="Поставить файлы на просмотр. Подписание возможно только после подтверждения человеком в приложении. Повторяйте тот же UUID для того же запроса.",
            inputSchema=new
            {
                type="object", additionalProperties=false, required=new[] {"requestId","files"},
                properties=new
                {
                    requestId=IdField,
                    format=new {type="string", @enum=new[] {"detached","attached"}, @default="detached"},
                    files=new
                    {
                        type="array", minItems=1, maxItems=256,
                        items=new
                        {
                            type="object", additionalProperties=false, required=new[] {"name","dataBase64"},
                            properties=new
                            {
                                name=new {type="string",minLength=1,description="Имя без пути. Исходные .sig не принимаются."},
                                dataBase64=new {type="string",contentEncoding="base64"}
                            }
                        }
                    }
                }
            }
        },
        new {name="signature_status",description="Узнать состояние запроса по UUID.",inputSchema=IdSchema},
        new {name="get_signatures",description="Получить готовые .sig в Base64. Заберите результат в течение 15 минут.",inputSchema=IdSchema}
    ];

    // additionalProperties из схемы проверяем на сервере на каждом уровне:
    // клиент не может добавить путь, PIN, сертификат или режим автоподписи.
    internal static void Allow(JsonElement value,params string[] names)
    {
        if (value.ValueKind != JsonValueKind.Object || value.EnumerateObject().Any(x => !names.Contains(x.Name)))
            throw new McpError("Переданы недопустимые поля.");
    }

    internal static Guid RequestId(JsonElement args)
    {
        string? id = args.GetProperty("requestId").GetString();
        if (id?.Length != 36 || !Guid.TryParseExact(id,"D",out var parsed))
            throw new McpError("requestId должен быть UUID с дефисами.");
        return parsed;
    }

    internal static object Error(object? id,int code,string message) =>
        new {jsonrpc="2.0",id,error=new {code,message}};

    internal static object? Dispatch(JsonElement request,McpInbox inbox)
    {
        if (request.ValueKind != JsonValueKind.Object ||
            !request.TryGetProperty("jsonrpc",out var version) || version.ValueKind != JsonValueKind.String || version.GetString() != "2.0" ||
            !request.TryGetProperty("method",out var method) || method.ValueKind != JsonValueKind.String)
            return Error(null,-32600,"Некорректный запрос JSON-RPC.");
        // Даже tools/call без id является уведомлением. Никакого побочного
        // действия у уведомления быть не может.
        if (!request.TryGetProperty("id",out var id)) return null;
        if (id.ValueKind is not (JsonValueKind.Number or JsonValueKind.String))
            return Error(null,-32600,"Некорректный id.");

        object Answer(object result) => new {jsonrpc="2.0",id,result};
        try
        {
            Allow(request,"id","jsonrpc","method","params");
            bool hasParams = request.TryGetProperty("params",out var p);
            if (hasParams && p.ValueKind != JsonValueKind.Object)
                return Error(id,-32602,"Нужен объект params.");
            switch (method.GetString())
            {
                case "initialize":
                    var proposed = p.GetProperty("protocolVersion").GetString();
                    return Answer(new
                    {
                        protocolVersion=Supported(proposed) ? proposed : Latest,
                        capabilities=new {tools=new {listChanged=false}},
                        serverInfo=new {name="ecp-token",version=typeof(McpApi).Assembly.GetName().Version!.ToString(3)},
                        instructions="Только ручное подтверждение в ЭЦП Токен. Не запрашивайте PIN. Один запрос за раз."
                    });
                case "ping": return Answer(new {});
                case "tools/list": return Answer(new {tools=Tools});
                case "tools/call":
                    Allow(p,"name","arguments","_meta");
                    var name = p.GetProperty("name").GetString();
                    var args = p.GetProperty("arguments");
                    object data;
                    if (name == "request_signature")
                        data = inbox.Submit(AgentRequest.Parse(args));
                    else if (name is "signature_status" or "get_signatures")
                    {
                        Allow(args,"requestId");
                        data = inbox.Query(RequestId(args),name=="get_signatures");
                    }
                    else return Error(id,-32602,"Неизвестный инструмент.");
                    // Старые клиенты читают только текст, новые могут работать
                    // с тем же объектом напрямую, без повторного разбора строки.
                    return Answer(new
                    {
                        content=new[] {new {type="text",text=JsonSerializer.Serialize(data)}},
                        structuredContent=data
                    });
                default: return Error(id,-32601,"Неизвестный метод.");
            }
        }
        catch (McpError problem)
        {
            return Answer(new {isError=true,content=new[] {new {type="text",text=problem.Message}}});
        }
        catch (Exception ex) when (ex is InvalidOperationException or KeyNotFoundException or ArgumentException or FormatException)
        {
            return Error(id,-32602,"Проверьте имена и типы параметров.");
        }
    }
}
