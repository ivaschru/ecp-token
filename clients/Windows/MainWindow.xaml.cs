using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;

namespace EcpToken;

public partial class MainWindow : Window
{
    private readonly History _history = new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Ravelin", "EcpToken"));
    private SourceFile[] _docs = [];
    private List<Result> _done = [];
    private bool _attached, _busy;
    private CancellationTokenSource? _stop;
    private byte[]? _embedded;
    private string _name = "", _export = "";

    public MainWindow()
    {
        InitializeComponent();
        SetupPreferences();
        // Размеры WPF и рабочая область выражены в одних логических единицах.
        // Учитываем масштаб экрана и панель задач, чтобы заголовок и кнопки
        // оставались доступны и в небольшом окне виртуальной машины.
        var area = SystemParameters.WorkArea;
        MinHeight = Math.Min(MinHeight,area.Height);
        MinWidth = Math.Min(MinWidth,area.Width);
        Height = Math.Min(Height,area.Height-24);
        Width = Math.Min(Width,area.Width-24);
        Left = area.Left+(area.Width-Width)/2;
        Top = area.Top+(area.Height-Height)/2;
        // При переключении приложения секреты в оставленной форме не нужны.
        Deactivated += (_,_) => { Pin.Clear(); ResetCodes(); };
        foreach (var box in new[] { Old, NewCode, Repeat }) box.PasswordChanged += CheckLengths;
        ShowPage(SignPage);
        Loaded += async (_,_) =>
        {
            // Поддерживаем передачу путей из «Открыть с помощью» и запуск
            // программы с несколькими исходниками. Тип .sig выбирает проверку.
            var files = Environment.GetCommandLineArgs().Skip(1).ToArray();
            if (files.Length == 1 && files[0].EndsWith(".sig",StringComparison.OrdinalIgnoreCase))
            {
                ShowPage(VerifyPage);
                await CheckFile(files[0]);
            }
            else if (files.Length > 0) await LoadFiles(files);
        };
    }

    // Переход на другой экран убирает PIN. Уже выданные подписи доступны
    // при возвращении в раздел до явного выбора «Подписать другие файлы».
    private void ShowPage(FrameworkElement page)
    {
        Pin.Clear();
        ResetCodes();
        InfoPanel.Visibility = Visibility.Collapsed;
        foreach (FrameworkElement p in Pages.Children)
            p.Visibility = p == page ? Visibility.Visible : Visibility.Collapsed;
        foreach (Button b in Nav.Children)
        {
            if ((string)b.Tag == (page == PinPage || page == DonePage ? SignPage.Name : page.Name))
                b.SetResourceReference(BackgroundProperty,"Paper");
            else b.ClearValue(BackgroundProperty);
        }
        Status.Text = "";
        Scroll.ScrollToTop();
    }

    private async void Navigate(object sender, RoutedEventArgs e)
    {
        var target = (FrameworkElement)FindName((string)((Button)sender).Tag);
        ShowPage(target == SignPage && _done.Count > 0 ? DonePage : target);
        if (target == TokenPage)
            await Run(async () => UsedItems.ItemsSource = await Task.Run(App.UsedList.Read));
        if (target == PreferencesPage) await ShowPreferences();
        if (target == HistoryPage)
            await Run(async () => Journal.ItemsSource = await Task.Run(_history.Read));
    }

    // Один доступ к устройству за раз. Нельзя закрывать окно или выбирать другой
    // документ между проверкой сертификата и обработкой результата драйвера.
    private async Task Run(Func<Task> action, string message = "")
    {
        if (_busy) return;
        _busy = true;
        Pages.IsEnabled = Nav.IsEnabled = false;
        BusyBar.Visibility = Visibility.Visible;
        StopButton.Visibility = _stop == null ? Visibility.Collapsed : Visibility.Visible;
        StopButton.IsEnabled = true;
        Status.Text = message;
        try { await action(); }
        catch (Exception ex) { Status.Text = Labels.Error(ex); }
        finally
        {
            _busy = false;
            Pages.IsEnabled = Nav.IsEnabled = true;
            BusyBar.Visibility = StopButton.Visibility = Visibility.Collapsed;
        }
    }

    private void Stop(object sender, RoutedEventArgs e)
    {
        _stop?.Cancel();
        StopButton.IsEnabled = false;
        Status.Text = "Завершаем текущую команду Рутокена…";
    }

    private async void ClosingApp(object? sender, CancelEventArgs e)
    {
        if (_busy) { e.Cancel=true; return; }
        if (_server == null) return;
        // Сначала завершаем HTTP и освобождаем буферы. Планируем повторное
        // закрытие после возврата из Closing даже при синхронной остановке.
        e.Cancel=true;
        await Run(DisableServer);
        _ = Dispatcher.BeginInvoke(new Action(Close));
    }

    private void Reset(object sender, RoutedEventArgs e)
    {
        if (_agentJob is { } job)
        {
            _agentJob=null;
            _server?.Inbox.Finish(job,[],declined:true);
        }
        ClearSelection();
        ShowPage(SignPage);
    }

    private void ClearSelection()
    {
        Summary.Text = Card.Text = FileCount.Text = Timing.Text = "";
        Pin.Clear();
        SignPage.AllowDrop = Format.IsEnabled = true;
        ReplaceFiles.Visibility = Visibility.Visible;
        ShowExport.Visibility = Visibility.Collapsed;
        if (_localAgentResult)
        {
            foreach (var original in _docs) Array.Clear(original.Bytes);
            foreach (var result in _done) Array.Clear(result.Signature);
            _localAgentResult = false;
        }
        _done = [];
        _docs = [];
        DoneList.ItemsSource = Files.ItemsSource = Cert.ItemsSource = null;
        Options.Visibility = ChooseCert.Visibility = Visibility.Collapsed;
        Intro.Visibility = DropArea.Visibility = Visibility.Visible;
    }

    private async Task LoadFiles(string[] paths) => await Run(async () =>
    {
        if (_agentJob != null) return;
        Present(await Task.Run(() => SourceFile.Load(paths)),false);
    });

    private void Present(SourceFile[] documents,bool attached)
    {
        _docs=documents;
        SignPage.AllowDrop = Format.IsEnabled = _agentJob == null;
        ReplaceFiles.Visibility = _agentJob == null ? Visibility.Visible : Visibility.Collapsed;
        Files.ItemsSource = _docs;
        Mode.SelectedIndex = Files.SelectedIndex = 0;
        Format.SelectedIndex = attached ? 1 : 0;
        Estimate(this,null!);
        Intro.Visibility = DropArea.Visibility = Visibility.Collapsed;
        FileCount.Text = $"Файлы · {_docs.Length}";
        Options.Visibility = Visibility.Visible;
        ChooseCert.Visibility = Visibility.Collapsed;
        Cert.ItemsSource = null;
        Status.Text = $"Выбрано файлов – {_docs.Length}. Подключите Рутокен по USB.";
    }

    private async void Choose(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Multiselect = true };
        if (dialog.ShowDialog(this) == true) await LoadFiles(dialog.FileNames);
    }

    private async void DropFiles(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] paths) await LoadFiles(paths);
    }

    private async void Preview(object sender, RoutedEventArgs e)
    {
        if (Files.SelectedItem is SourceFile doc) await Run(() => Viewer.Open(this, doc));
        else Status.Text = "Выберите файл в списке.";
    }

    private async void Scan(object sender, RoutedEventArgs e) => await Run(async () =>
    {
        Devices.Text = "";
        Cert.ItemsSource = null;
        ChooseCert.Visibility = Visibility.Collapsed;
        var found = await Task.Run(Usb.Scan);
        Cert.ItemsSource = found;
        Cert.SelectedIndex = 0;
        ChooseCert.Visibility = Visibility.Visible;
        Scroll.ScrollToEnd();
        Status.Text = "";
    }, "Читаем сертификаты…");

    private void SelectCert(object sender, SelectionChangedEventArgs e)
    {
        if (Cert.SelectedItem is not Identity id) return;
        Next.IsEnabled = id.Cert.IsValidNow && !id.Locked;
        Card.Text = id.Cert.IsValidNow ? $"{id.Model}   ·   № {id.Serial}\n{id.Cert.IssuerDN}\n{id.PinStatus}"
            : "Срок действия сертификата ещё не наступил или уже истёк.";
    }

    private async void ToPin(object sender, RoutedEventArgs e)
    {
        if (Cert.SelectedItem is not Identity id) return;
        var names = string.Join("\n", _docs.Select(d => d.Name));
        Summary.Text = $"{id}\n{Format.Text}\n{Mode.Text}\n{id.PinStatus}\nФайлов – {_docs.Length}\n{names}";
        if (_agentJob != null)
            Summary.Text = "Запрос агента. После подтверждения подписи будут доступны ему в приложении.\n" + Summary.Text;
        // Проверка доступности не показывает системный диалог и не читает
        // зашифрованный PIN. Файлы и сертификат остаются фиксированы в Run.
        await Run(async () =>
        {
            _canHello = HelloStore.Identified(id.Serial) && await WindowsHello.Available();
            ShowPage(PinPage);
            ConfigurePin(_canHello && !id.LastTry && _hello.CanRead(id.Serial));
            if (!_canHello && _hello.Exists(id.Serial))
                Status.Text = "Windows Hello сейчас недоступна. Введите PIN вручную.";
        });
        if (!_useHello) Pin.Focus();
    }

    private void Back(object sender, RoutedEventArgs e) { ShowPage(SignPage); Scroll.ScrollToEnd(); }

    private void UpdatePin(object sender, RoutedEventArgs e)
    {
        using var secret = Pin.SecurePassword;
        Submit.IsEnabled = _useHello || secret.Length > 0;
    }

    // Избегаем создания неизменяемой строки с PIN. Копии, которыми управляет
    // приложение, очищаются здесь и в Usb.Sign даже при отказе драйвера.
    private static byte[] ReadPin(PasswordBox box, bool clear)
    {
        using var secret = box.SecurePassword;
        if (clear) box.Clear();
        var chars = new char[secret.Length];
        var buffer = Marshal.SecureStringToGlobalAllocUnicode(secret);
        try
        {
            Marshal.Copy(buffer, chars, 0, chars.Length);
            return Encoding.UTF8.GetBytes(chars);
        }
        finally
        {
            Array.Clear(chars);
            Marshal.ZeroFreeGlobalAllocUnicode(buffer);
        }
    }

    private async void Confirm(object sender, RoutedEventArgs e)
    {
        if (Cert.SelectedItem is not Identity id || _busy) return;
        using var cancel = new CancellationTokenSource();
        _stop = cancel;
        var job = _agentJob;
        var inbox = _server?.Inbox;
        bool began = false;
        await Run(async () =>
        {
            // Пока открыт диалог Windows Hello, запрос агента остаётся pending.
            // Отказ позволяет вернуться к ручному PIN без обращения к токену.
            PinAttempt pin;
            try { pin = await PreparePin(id); }
            catch
            {
                Status.Text = _useHello
                    ? "Windows Hello не подтвердила доступ. PIN не отправлен. Введите его вручную."
                    : "Не удалось сохранить PIN с Windows Hello. Можно подписать без сохранения.";
                ConfigurePin(false);
                return;
            }
            _attached = Format.SelectedIndex == 1;
            var fast = Mode.SelectedIndex == 0;
            var progress = new Progress<string>(text => { if (!cancel.IsCancellationRequested) Status.Text = text; });
            // Переход к C_Login и кнопка отмены упорядочены диспетчером UI.
            // Уже принятую отмену нельзя пропустить даже в конце хеширования.
            void Commit() => Dispatcher.Invoke(() =>
            {
                cancel.Token.ThrowIfCancellationRequested();
                StopButton.Visibility = Visibility.Collapsed;
                Status.Text = "Подтверждаем PIN пользователя…";
            });
            Batch batch;
            string? note;
            try
            {
                cancel.Token.ThrowIfCancellationRequested();
                if (job != null)
                {
                    // Поздний ответ Windows не даёт права подписать другой
                    // запрос, даже если пользователь успел отключить сеанс.
                    if (!ReferenceEquals(job,_agentJob) || !ReferenceEquals(inbox,_server?.Inbox))
                        throw new OperationCanceledException();
                    inbox!.Begin(job);
                    began = true;
                }
                batch = await Task.Run(() => Usb.Sign(id, _docs, _attached, fast, pin, progress, cancel.Token,Commit));
            }
            finally
            {
                StopButton.Visibility = Visibility.Collapsed;
                note = await _hello.Complete(pin);
            }
            if (batch.Success.Count == 0)
            {
                if (pin.Rejected || !_hello.CanRead(id.Serial)) ConfigurePin(false);
                Status.Text = batch.Error + (note == null ? "" : " "+note);
                return;
            }
            var report = await Task.Run(() => _trust.Report(id.Cert));
            batch = report.Deliver(batch);
            _done = batch.Success;
            if (report.Revoked)
            {
                ShowPage(SignPage);
                Status.Text = batch.Error;
                return;
            }
            if (job != null)
            {
                // Экспорт доступен и после остановки сервера. Сеть получает
                // копию ровно тех .sig, которые прошли общую проверку отзыва.
                _server!.Inbox.Finish(job,_done);
                _agentJob = null;
                _localAgentResult = true;
                UpdateAgentNotice();
            }
            ShowPage(DonePage);
            DoneTitle.Text = $"Подписано {_done.Count} из {_docs.Length}";
            DoneList.ItemsSource = _done;
            OneFile.IsChecked = false;
            DoneList.SelectedIndex = 0;
            OneFile.Visibility = _done.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
            DoneMessage.Text = "Каждая подпись сверена с файлом и выбранным сертификатом. Сохраните результат до закрытия приложения.";
            if (note != null) DoneMessage.Text += "\n"+note;
            if (job != null)
                DoneMessage.Text += "\nЗапрос агента. Подписи доступны ему до 15 минут, до завершения сеанса.";
            if (batch.Error != null) DoneMessage.Text += "\n" + batch.Error;
            SaveSet.Content = _attached ? "Сохранить контейнеры" : "Сохранить комплект";
            OnlySig.Visibility = _attached ? Visibility.Collapsed : Visibility.Visible;
            DoneMessage.Text += $"\n{id}\n{_done[0].When.LocalDateTime:dd.MM.yyyy HH:mm:ss}\n" + report.Message;
            await Remember(id);
            // У файлов агента нет локального пути для открытия из журнала.
            if (job != null) return;
            // Журнал не влияет на доступность готовых подписей при сбое диска.
            try { await Task.Run(() => _history.Add(_done)); }
            catch (Exception ex) { Status.Text = "История не обновлена. " + Labels.Error(ex); }
        });
        _stop = null;
        // Исключения, отмена и отказ драйвера также завершают запрос. Даже
        // после ошибки исходный UUID не может повторно вызвать подпись.
        if (began && job != null && _agentJob == job)
        {
            var error = Status.Text;
            FailAgent(job);
            Status.Text = error;
        }
    }

    private async void Save(object sender, RoutedEventArgs e)
    {
        var folder = new OpenFolderDialog { Title = "Куда сохранить подписи?" };
        if (folder.ShowDialog(this) != true) return;
        var parent = folder.FolderName;
        var originals = !_attached && sender == SaveSet;
        List<Result> set = _done;
        if (OneFile.IsChecked == true)
        {
            if (DoneList.SelectedItem is not Result one) { Status.Text = "Выберите файл в списке."; return; }
            set = [one];
        }
        await Run(async () =>
        {
            _export = await Task.Run(() => Outputs.Write(parent, set, originals));
            ShowExport.Visibility = Visibility.Visible;
            Status.Text = "Сохранено в " + _export;
        });
    }

    private async void Reveal(object sender, RoutedEventArgs e) => await Run(() =>
    {
        // Открываем только созданную папку, без запуска вложений и отправки
        // данных. Получателя пользователь выбирает в меню Проводника сам.
        if (!Directory.Exists(_export)) throw new DirectoryNotFoundException("Папка экспорта недоступна.");
        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(_export) {UseShellExecute=true});
        Status.Text = "Выделите нужные файлы в Проводнике и нажмите «Поделиться».";
        return Task.CompletedTask;
    });

    private async void Renamed(object sender,RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Выберите файл подписи любого расширения" };
        if (dialog.ShowDialog(this) == true) await CheckFile(dialog.FileName);
    }

    private async void Check(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Filter = "Подпись (*.sig)|*.sig|Все файлы|*.*" };
        if (dialog.ShowDialog(this) != true) return;
        await CheckFile(dialog.FileName);
    }

    private async void DropSignature(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] paths && paths.Length == 1)
            await CheckFile(paths[0]);
        else Status.Text = "Выберите одну подпись.";
    }

    private async Task CheckFile(string path)
    {
        _embedded = null;
        Peek.Visibility = Extract.Visibility = Visibility.Collapsed;
        CheckTitle.Text = CheckInfo.Text = "";
        await Run(async () =>
        {
            var bytes = await File.ReadAllBytesAsync(path);
            Verified result;
            try { result = await Task.Run(() => Cades.Verify(bytes, null)); }
            catch (NeedsOriginal)
            {
                var pick = new OpenFileDialog { Title = "Выберите исходный файл" };
                if (pick.ShowDialog(this) != true) { Status.Text = "Проверка отменена."; return; }
                var source = pick.FileName;
                result = await Task.Run(() => Cades.Verify(bytes, SourceFile.Load([source])[0].Bytes));
            }
            var cert = result.Certificate;
            CheckTitle.Text = "Подпись соответствует файлу";
            CheckInfo.Text = $"{Cades.Owner(cert)}\nСрок сертификата до {cert.NotAfter.ToLocalTime():dd.MM.yyyy HH:mm}\nИздатель – {cert.IssuerDN}\n\nПроверены файл и подпись.";
            if (result.Signed is DateTime stamp)
                CheckInfo.Text += $"\nВремя по данным подписанта – {stamp.ToLocalTime():dd.MM.yyyy HH:mm:ss}";
            CheckInfo.Text += "\n" + (await Task.Run(() => _trust.Report(cert))).Message;
            _embedded = result.Embedded;
            _name = Path.GetFileNameWithoutExtension(path);
            if (_embedded != null) Peek.Visibility = Extract.Visibility = Visibility.Visible;
            Status.Text = "";
        }, "Проверяем подпись…");
    }

    private async void ExtractOriginal(object sender, RoutedEventArgs e)
    {
        if (_embedded == null) return;
        var dialog = new SaveFileDialog { FileName = _name };
        if (dialog.ShowDialog(this) == true)
            await Run(async () => { await File.WriteAllBytesAsync(dialog.FileName, _embedded); Status.Text = "Оригинал сохранён."; });
    }

    private async void Compare(object sender, RoutedEventArgs e)
    {
        if (Journal.SelectedItem is not HistoryItem entry) { Status.Text = "Выберите запись в истории."; return; }
        await Run(async () =>
        {
            var bytes = await File.ReadAllBytesAsync(entry.Location);
            var match = await Task.Run(() => entry.Matches(bytes));
            Status.Text = match ? "Файл совпадает с подписанным." : "Файл изменился после подписания.";
            try { await Viewer.Open(this, new(entry.Location, entry.FileName, bytes), Status.Text); }
            catch (Exception ex) { Status.Text += " " + Labels.Error(ex); }
        });
    }

    private async void Clear(object sender, RoutedEventArgs e) => await Run(async () =>
    {
        // Полную историю нельзя восстановить из Рутокена.
        if (MessageBox.Show(this,"Удалить все записи истории? Файлы останутся на месте.","ЭЦП Токен",
            MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        await Task.Run(_history.Clear);
        Journal.ItemsSource = null;
    });
}
