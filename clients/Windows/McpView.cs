using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Security.Cryptography;

namespace EcpToken;

public partial class MainWindow
{
    // В хранилище только ключ и выбор пользователя. Содержимое входящей
    // очереди остаётся в памяти окна и не переживает остановку сервера.
    private readonly McpSettings _settings = AgentWindows.Settings();
    private bool _mcpEnabled;
    private McpServer? _server;
    private AgentRequest? _agentJob;
    private bool _localAgentResult;
    private uint _copiedKey;

    [DllImport("user32.dll")]
    private static extern uint GetClipboardSequenceNumber();

    internal async Task InitializeMcp()
    {
        Closed += (_,_) => _settings.Dispose();
        await RestoreServer();
    }

    private void McpControls(string status,bool retry=false,bool canChange=true,bool hasKey=true)
    {
        McpState.Text = status;
        McpToggle.Content = _mcpEnabled ? "Выключить" : "Включить";
        McpToggle.Visibility = canChange ? Visibility.Visible : Visibility.Collapsed;
        McpRetry.Visibility = retry ? Visibility.Visible : Visibility.Collapsed;
        McpRetry.Content = canChange ? "Повторить запуск" : "Проверить снова";
        McpReplace.Visibility = McpHelp.Visibility = hasKey ? Visibility.Visible : Visibility.Collapsed;
        McpAddress.Visibility = McpKey.Visibility = _server == null ? Visibility.Collapsed : Visibility.Visible;
    }

    private async Task RestoreServer()
    {
        byte[] key = [];
        try
        {
            if (!_settings.Acquire())
            {
                McpControls("Настройки сервера открыты в другом окне. После его закрытия проверьте снова.",
                    retry:true,canChange:false,hasKey:false);
                return;
            }
            (_mcpEnabled,key) = _settings.Read();
            if (!_mcpEnabled)
            {
                McpControls("Выключен",hasKey:key.Length > 0);
                CryptographicOperations.ZeroMemory(key);
                return;
            }
        }
        catch (CryptographicException)
        {
            McpControls("Windows не смогла открыть сохранённый ключ. Замените ключ, чтобы настроить доступ заново.",
                canChange:false);
            return;
        }
        catch
        {
            McpControls("Не удалось открыть настройки MCP.",retry:true,canChange:false,hasKey:false);
            return;
        }
        var server = new McpServer(key);
        CryptographicOperations.ZeroMemory(key);
        server.Inbox.Changed += () => Dispatcher.InvokeAsync(() =>
        {
            // Восстанавливаем свёрнутое окно только при новом запросе. Выбор
            // документов и переход к вводу PIN по-прежнему делает пользователь.
            UpdateAgentNotice();
            if (_server == server && server.Inbox.Pending != null && !_busy)
            {
                if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
                Activate();
            }
        });
        try { await server.Start(); }
        catch
        {
            await server.DisposeAsync();
            McpControls("Сервер не запущен. Проверьте, свободен ли порт 17843. Ключ сохранён.",retry:true);
            return;
        }
        _server = server;
        McpControls("Включён   ·   " + McpServer.Address);
        UpdateAgentNotice();
    }

    private async void RetryMcp(object sender,RoutedEventArgs e) => await Run(RestoreServer);

    private async void ToggleMcp(object sender,RoutedEventArgs e) =>
        await Run(() => ConfigureMcp(!_mcpEnabled,false));

    private async void ReplaceMcp(object sender,RoutedEventArgs e)
    {
        // Замена отзывает доступ существующих клиентов и удаляет невостребованные
        // результаты. Обычное выключение этого ключа не меняет.
        if (MessageBox.Show(this,"Старый ключ перестанет работать. Текущий запрос и доступные агенту подписи будут удалены. Заменить ключ?",
            "Заменить ключ MCP",MessageBoxButton.YesNo,MessageBoxImage.Warning,MessageBoxResult.No) != MessageBoxResult.Yes) return;
        await Run(() => ConfigureMcp(_mcpEnabled,true));
    }

    private async Task ConfigureMcp(bool enabled,bool replace)
    {
        // Сначала атомарно сохраняем изменение. Ошибка записи не оставит
        // пользователя с ключом, который перестанет работать после перезапуска.
        try { _settings.Write(enabled,replace); }
        catch { Status.Text = "Не удалось сохранить настройки MCP. Изменения не применены."; return; }
        if (_server != null) await DisableServer();
        await RestoreServer();
        if (replace) Status.Text = "Ключ заменён. Обновите его у подключённых клиентов.";
    }

    private async Task DisableServer()
    {
        var server = _server!;
        _server = null;
        if (_agentJob != null)
        {
            _agentJob = null;
            ClearSelection();
        }
        UpdateAgentNotice();
        var stopping = server.DisposeAsync();
        // Если после копирования пользователь работал с буфером обмена, его
        // новое содержимое не читаем и не очищаем.
        try
        {
            if (_copiedKey != 0 && GetClipboardSequenceNumber() == _copiedKey) Clipboard.Clear();
        }
        catch (ExternalException) { Status.Text = "Не удалось очистить буфер обмена."; }
        _copiedKey = 0;
        await stopping;
    }

    private void CopyMcp(object sender,RoutedEventArgs e)
    {
        if (_server == null) return;
        try
        {
            if (sender == McpAddress)
            {
                Clipboard.SetText(McpServer.Address);
                Status.Text = "Адрес скопирован.";
                return;
            }
            // Windows распознаёт этот служебный формат и исключает запись из
            // истории буфера и облачной синхронизации. PIN тут не участвует.
            var data = new DataObject();
            data.SetText(_server.KeyForClipboard);
            data.SetData("ExcludeClipboardContentFromMonitorProcessing",new MemoryStream(new byte[4]));
            Clipboard.SetDataObject(data,true);
            _copiedKey = GetClipboardSequenceNumber();
            Status.Text = "Скопирован только ключ доступа. Передавайте его лишь доверенному клиенту.";
        }
        catch (ExternalException) { Status.Text = "Буфер обмена занят. Попробуйте ещё раз."; }
    }

    private void UpdateAgentNotice()
    {
        var job = _agentJob ?? _server?.Inbox.Pending;
        AgentNotice.Visibility = job == null ? Visibility.Collapsed : Visibility.Visible;
        if (job == null) { AgentText.Text = ""; return; }
        OpenRequest.Visibility = _agentJob == null ? Visibility.Visible : Visibility.Collapsed;
        AgentText.Text = _agentJob == null
            ? $"Входящий запрос агента · файлов {job.Files.Length}. Ожидает просмотра."
            : $"Запрос агента · файлов {job.Files.Length}. После подписания агент получит доступ к .sig.";
    }

    private void OpenAgent(object sender,RoutedEventArgs e)
    {
        if (_busy || _server?.Inbox.Pending is not { } job) return;
        if (_docs.Length != 0 || _done.Count != 0)
        {
            Status.Text = "Сначала завершите текущую работу в разделе «Подписать». Для готовых подписей сохраните результат и нажмите «Подписать другие файлы».";
            return;
        }
        _agentJob = job;
        ShowPage(SignPage);
        Present(job.Files,job.Attached);
        UpdateAgentNotice();
    }

    private void DeclineAgent(object sender,RoutedEventArgs e)
    {
        if (_busy || _server?.Inbox.Pending is not { } job) return;
        // Отклонение непросмотренной заявки не закрывает другую работу.
        if (_agentJob == null) _server.Inbox.Finish(job,[],declined:true);
        else Reset(sender,e);
        UpdateAgentNotice();
        Status.Text = "Запрос агента отклонён.";
    }

    private void FailAgent(AgentRequest job)
    {
        _server!.Inbox.Finish(job,[]);
        _agentJob = null;
        ClearSelection();
        ShowPage(SignPage);
        UpdateAgentNotice();
    }
}
