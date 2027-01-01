using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using Velopack;

namespace EcpToken;

public partial class MainWindow
{
    // У проверок сети своя очередь и своя отмена. Run и Status используются
    // при работе с токеном, затрагивать их из фона нельзя.
    private readonly DispatcherTimer _updateTimer = new() { Interval = TimeSpan.FromHours(1) };
    private WindowsUpdates? _updates;
    private UpdateSettings _updateSettings = new();
    private UpdateInfo? _offer;
    private FileStream? _updateOwner, _package;
    private CancellationTokenSource? _downloading;
    private bool _checking, _automaticDownload, _windowClosed;

    private void SetupUpdates()
    {
        // Вспомогательные процессы --agent и --expiry не создают MainWindow.
        // Сетевые запросы начинаются только после появления основного окна.
        Loaded += async (_,_) =>
        {
            try
            {
                var manager = new WindowsUpdates();
                if (!manager.IsInstalled)
                {
                    Installation.Text = App.UpdateStatus();
                    return;
                }
                _updates = manager;
            }
            catch
            {
                Installation.Text = "Не удалось подключить обновления. Проверьте установку приложения.";
                return;
            }
            _updateTimer.Tick += async (_,_) => await CheckRelease(manual:false);
            _updateTimer.Start();
            Activated += async (_,_) =>
            {
                // Если первое окно закрыли, второе сможет подхватить настройки
                // сразу при активации, без перезапуска и ожидания таймера.
                if (_updateOwner == null) await CheckRelease(manual:false);
            };
            await CheckRelease(manual:false);
        };
        Closed += FinishUpdates;
    }

    private void OpenUpdateSettings(object sender,RoutedEventArgs e)
    {
        Navigate(PreferencesNav,e);
        // До раскладки ранее скрытой страницы координаты секции неизвестны.
        _ = Dispatcher.InvokeAsync(() => UpdateSection.BringIntoView(),DispatcherPriority.Loaded);
    }

    private bool OwnUpdates()
    {
        if (_updateOwner != null) return true;
        try
        {
            // Как и для MCP, на все окна один владелец настроек и загрузки.
            // Дескриптор снимает блокировку и при аварийном выходе.
            Directory.CreateDirectory(App.DataFolder);
            _updateOwner = new FileStream(Path.Combine(App.DataFolder,"updates.lock"),
                FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
            _updateSettings = UpdateSettings.Load(App.DataFolder);
            UpdateOptions.Visibility = Visibility.Visible;
            ShowUpdates("Ленту обновлений публикует Равелин. Резервный источник — GitHub.");
            return true;
        }
        catch (IOException ex) when ((ex.HResult & 0xffff) == 32)
        {
            Installation.Text = "Обновлениями управляет другое окно «ЭЦП Токен».";
        }
        catch
        {
            Installation.Text = "Не удалось открыть настройки обновлений.";
        }
        _updateOwner?.Dispose();
        _updateOwner = null;
        return false;
    }

    private void SaveUpdates(UpdateSettings settings)
    {
        // При ошибке записи выключение автоматической установки всё равно
        // действует в этом сеансе. Не возвращаем флажок молча обратно.
        _updateSettings = settings;
        try
        {
            settings.Save(App.DataFolder);
            UpdateWarning.Visibility = Visibility.Collapsed;
        }
        catch
        {
            UpdateWarning.Text = "Не удалось сохранить настройки обновлений. Изменения действуют до выхода.";
            UpdateWarning.Visibility = Visibility.Visible;
        }
    }

    private void ShowUpdates(string? message = null)
    {
        if (_windowClosed) return;
        if (message != null) Installation.Text = message;
        DailyUpdates.IsChecked = _updateSettings.AutoCheck;
        InstallOnExit.IsEnabled = _updateSettings.AutoCheck;
        InstallOnExit.IsChecked = _updateSettings.AutoCheck && _updateSettings.AutoInstall;
        CheckedAt.Text = _updateSettings.LastCheck is { } date
            ? $"Последняя проверка {date.LocalDateTime:dd.MM.yyyy в HH:mm}"
            : "Обновления ещё не проверялись.";
        bool ready = _package != null, downloading = _downloading != null;
        CheckUpdates.IsEnabled = !_checking && !downloading && !ready;
        GetUpdate.Visibility = CheckUpdates.IsEnabled && _offer != null ? Visibility.Visible : Visibility.Collapsed;
        CancelUpdate.Visibility = ready || downloading ? Visibility.Visible : Visibility.Collapsed;
        CancelUpdate.Content = ready ? "Отменить установку" : "Отменить загрузку";
        CancelUpdate.IsEnabled = _downloading?.IsCancellationRequested != true;
        DownloadBar.Visibility = downloading ? Visibility.Visible : Visibility.Collapsed;
        UpdateNotice.Content = ready ? "Готово к установке" : downloading ? "Загрузка обновления"
            : $"Доступна версия {_offer?.TargetFullRelease.Version}";
        UpdateNotice.Visibility = _offer == null ? Visibility.Collapsed : Visibility.Visible;
    }

    private async void ChangeUpdates(object sender,RoutedEventArgs e)
    {
        bool check = DailyUpdates.IsChecked == true;
        SaveUpdates(_updateSettings with { AutoCheck = check, AutoInstall = check && InstallOnExit.IsChecked == true });
        ShowUpdates();
        // Выключение фоновой установки отменяет и уже подготовленную автоматом
        // установку. Явный выбор «Скачать и установить при выходе» независим.
        if (!_updateSettings.AutoInstall && _automaticDownload) CancelDownload();
        if (_updateSettings.AutoInstall && _offer != null) await DownloadRelease(automatic:true);
        else if (check) await CheckRelease(manual:false);
    }

    private async void CheckUpdatesNow(object sender,RoutedEventArgs e) => await CheckRelease(manual:true);

    private async Task CheckRelease(bool manual)
    {
        if (_windowClosed || _updates == null || _checking || _downloading != null || _package != null) return;
        if (!OwnUpdates() || (!manual && !_updateSettings.Due(DateTimeOffset.Now))) return;
        _checking = true;
        ShowUpdates("Проверяем обновления…");
        try
        {
            var info = await _updates.CheckForUpdatesAsync();
            if (_windowClosed) return;
            _offer = info;
            SaveUpdates(_updateSettings with { LastCheck = DateTimeOffset.Now });
            Installation.Text = info == null ? "Установлена последняя версия."
                : $"Доступна версия {info.TargetFullRelease.Version}.";
        }
        catch (Exception ex)
        {
            _offer = null;
            ShowUpdates(ex is InvalidDataException ? "Не удалось подтвердить подлинность списка обновлений."
                : "Не удалось проверить обновления. Проверьте подключение к интернету и повторите попытку.");
            return;
        }
        finally { _checking = false; ShowUpdates(); }
        // Используем текущее значение флажка, его могли снять во время запроса.
        if (_updateSettings.AutoInstall && _updateSettings.AutoCheck) await DownloadRelease(automatic:true);
    }

    private async void DownloadUpdateNow(object sender,RoutedEventArgs e) => await DownloadRelease(automatic:false);

    private async Task DownloadRelease(bool automatic)
    {
        if (_windowClosed || _updates == null || _offer == null || _checking || _downloading != null || _package != null) return;
        var version = _offer.TargetFullRelease.Version;
        _automaticDownload = automatic;
        using var stop = _downloading = new CancellationTokenSource();
        DownloadBar.Value = 0;
        ShowUpdates($"Скачиваем версию {version}…");
        // Поздние сообщения из очереди диспетчера не должны менять индикатор
        // следующей загрузки или текст уже завершённой операции.
        IProgress<int> progress = new Progress<int>(value =>
        {
            if (_downloading != stop || stop.IsCancellationRequested) return;
            DownloadBar.Value = value;
            Installation.Text = value < 100 ? $"Скачиваем версию {version} · {value} %" : "Проверяем обновление…";
        });
        try
        {
            var file = await _updates.Stage(_offer,progress.Report,stop.Token);
            // Отмена могла прийти между последней проверкой пакета и возвратом
            // управления на UI-поток. Такой пакет никогда не ставим.
            if (stop.IsCancellationRequested || _windowClosed)
            {
                file.Dispose();
                return;
            }
            _package = file;
            Installation.Text = $"Версия {version} готова. Обновление установится при выходе. Если открыто несколько окон, закройте это окно последним.";
        }
        catch (Exception ex)
        {
            if (!stop.IsCancellationRequested)
                ShowUpdates(ex is InvalidDataException ? "Пакет не прошёл проверку. Установка отменена."
                    : "Не удалось скачать обновление. Проверьте подключение к интернету и повторите попытку.");
        }
        finally
        {
            _downloading = null;
            if (_package == null) _automaticDownload = false;
            ShowUpdates();
        }
    }

    private void CancelUpdateNow(object sender,RoutedEventArgs e) => CancelDownload();

    private void CancelDownload()
    {
        _downloading?.Cancel();
        _package?.Dispose();
        _package = null;
        _automaticDownload = false;
        ShowUpdates("Установка отменена.");
    }

    private static bool AnotherCopyRunning()
    {
        // Проверяем именно тот же исполняемый файл. В служебных запусках
        // нет окон, но они тоже могут пользоваться установленными файлами.
        var path = Environment.ProcessPath!;
        var copies = Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path));
        try
        {
            foreach (var copy in copies)
            {
                if (copy.Id == Environment.ProcessId) continue;
                try
                {
                    if (string.Equals(copy.MainModule?.FileName,path,StringComparison.OrdinalIgnoreCase)) return true;
                }
                catch (InvalidOperationException) { /* Процесс уже завершился. */ }
            }
            return false;
        }
        finally { foreach (var copy in copies) copy.Dispose(); }
    }

    private void FinishUpdates(object? sender,EventArgs e)
    {
        // ClosingApp может отменить первое закрытие на время подписи или
        // остановки MCP. Только Closed означает, что окно действительно закрыто.
        _windowClosed = true;
        _updateTimer.Stop();
        _downloading?.Cancel();
        try
        {
            if (_package == null || _updates == null || _offer == null) return;
            if (AnotherCopyRunning())
            {
                // Не завершаем постороннюю работу. Следующее активное окно
                // выполнит свежую проверку и получит свою блокировку пакета.
                (_updateSettings with { LastCheck = null }).Save(App.DataFolder);
                return;
            }
            _updates.WaitExitThenApplyUpdates(_offer.TargetFullRelease,true,false);
        }
        catch
        {
            // В момент выхода не показываем модальное окно и не мешаем закрытию.
            // Неудавшуюся установку предложим повторить при следующем запуске.
            try { (_updateSettings with { LastCheck = null }).Save(App.DataFolder); }
            catch (Exception) { /* Недоступность диска не должна помешать выходу. */ }
        }
        finally
        {
            // Открытый только для чтения пакет удерживается до вызова Velopack.
            _package?.Dispose();
            _updateOwner?.Dispose();
        }
    }
}
