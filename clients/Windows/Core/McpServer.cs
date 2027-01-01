using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace EcpToken;

// Один экземпляр живёт от «Включить» до «Выключить». Только Kestrel на IPv4
// loopback, без HTTP.sys, резервирования URL или конфигурации с диска.
internal sealed class McpServer : IAsyncDisposable
{
    private const string Authority = "127.0.0.1:17843";
    internal const string Address = "http://"+Authority+"/mcp";
    internal const int BodyLimit = 64*1024*1024;
    private readonly WebApplication _app;
    private readonly CancellationTokenSource _end = new();
    private readonly byte[] _key;
    private readonly SemaphoreSlim _request = new(1);
    internal McpInbox Inbox {get;} = new();
    internal string KeyForClipboard => Convert.ToHexStringLower(_key);

    internal McpServer(byte[]? key = null)
    {
        // Отдельная копия существует лишь до выключения. Новое окно читает
        // прежний ключ из защищённого хранилища. Автономные тесты дают null.
        _key = key?.ToArray() ?? RandomNumberGenerator.GetBytes(32);
        // Пустой host не читает appsettings, параметры запуска или настройки
        // конечных точек ASPNETCORE_URLS. Запросы, заголовки и файлы не логируем.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions {Args=[]});
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelCore().UseSockets().ConfigureKestrel(k =>
        {
            k.AddServerHeader = false;
            k.Limits.MaxRequestBodySize = BodyLimit;
            k.Listen(IPAddress.Loopback,17843,l => l.Protocols = HttpProtocols.Http1);
        });
        _app = builder.Build();
        _app.Run(Serve);
    }

    internal Task Start() => _app.StartAsync();

    private bool Authorized(string? auth)
    {
        const string prefix = "Bearer ";
        if (auth == null || auth.Length != prefix.Length+64 || !auth.StartsWith(prefix,StringComparison.OrdinalIgnoreCase))
            return false;
        // Сравниваем точное значение Bearer без раннего выхода на первом
        // несовпадении. Ключ не возвращается в HTTP-ответах и не бывает в URL.
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(auth[prefix.Length..]),Encoding.ASCII.GetBytes(KeyForClipboard));
    }

    private async Task Serve(HttpContext context)
    {
        var req = context.Request;
        var res = context.Response;
        res.Headers.CacheControl = "no-store";
        if (req.Headers.Host != Authority || req.Headers.ContainsKey("Origin"))
        { res.StatusCode = 403; return; }
        if (context.Features.Get<IHttpRequestFeature>()?.RawTarget != "/mcp")
        { res.StatusCode = 404; return; }
        if (!HttpMethods.IsPost(req.Method))
        { res.Headers.Allow="POST"; res.StatusCode=405; return; }
        var auth = req.Headers.Authorization;
        if (_end.IsCancellationRequested || auth.Count != 1 || !Authorized(auth[0]))
        { res.Headers.WWWAuthenticate="Bearer"; res.StatusCode=401; return; }
        if (!req.HasJsonContentType()) { res.StatusCode=415; return; }
        if (req.Headers.TryGetValue("MCP-Protocol-Version",out var protocol) &&
            (protocol.Count != 1 || !McpApi.Supported(protocol[0])))
        { res.StatusCode=400; return; }
        if (req.ContentLength > BodyLimit) { res.StatusCode=413; return; }

        // Не держим в памяти много копий 64-МиБ JSON. Отмена сеанса обрывает
        // ожидание, чтение тела и ответ, а Inbox.Dispose блокирует даже запрос,
        // который прошёл авторизацию до смены ключа и ещё разбирает документы.
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted,_end.Token);
        var cancel = lifetime.Token;
        try
        {
            await _request.WaitAsync(cancel);
            try
            {
                using var document = await JsonDocument.ParseAsync(req.Body,
                    new JsonDocumentOptions {AllowDuplicateProperties=false},cancel);
                cancel.ThrowIfCancellationRequested();
                var answer = McpApi.Dispatch(document.RootElement,Inbox);
                if (answer == null) { res.StatusCode=202; return; }
                await res.WriteAsJsonAsync(answer,cancel);
            }
            finally { _request.Release(); }
        }
        catch (OperationCanceledException) { context.Abort(); }
        catch (Microsoft.AspNetCore.Http.BadHttpRequestException ex) { res.StatusCode=ex.StatusCode; }
        catch (JsonException) when (!res.HasStarted)
        {
            res.StatusCode=400;
            await res.WriteAsJsonAsync(McpApi.Error(null,-32700,"Не удалось разобрать JSON."),cancel);
        }
        catch
        {
            if (res.HasStarted) context.Abort();
            else res.StatusCode=500;
        }
    }

    public async ValueTask DisposeAsync()
    {
        _end.Cancel();
        Inbox.Dispose();
        CryptographicOperations.ZeroMemory(_key);
        try { await _app.StopAsync(); }
        finally
        {
            await _app.DisposeAsync();
            _request.Dispose();
            _end.Dispose();
        }
    }
}
