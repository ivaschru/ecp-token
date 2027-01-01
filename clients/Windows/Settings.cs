using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;

namespace EcpToken;

public partial class MainWindow
{
    private readonly Trust _trust = new(Path.Combine(App.DataFolder,"Trust"));
    private bool _changing;

    private void CheckLengths(object sender, RoutedEventArgs e)
    {
        ConfirmChange.IsEnabled = false;
        PinNotes.Text = "";
        if (_busy || DeviceList.SelectedItem is not Device device) return;
        byte[] current = [], replacement = [], repeat = [];
        try
        {
            // PasswordBox сообщает длину в UTF-16. Она не позволяет вычислить
            // длину для Рутокена. Не создаём строк и очищаем копии сразу.
            current = ReadPin(Old,clear:false);
            replacement = ReadPin(NewCode,clear:false);
            repeat = ReadPin(Repeat,clear:false);
            ShowRules(device,PinFields.Check(device,current,replacement,repeat));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(current);
            CryptographicOperations.ZeroMemory(replacement);
            CryptographicOperations.ZeroMemory(repeat);
        }
    }

    private void ShowRules(Device device, PinFields fields)
    {
        Devices.Text = $"Прошивка {device.Firmware}   ·   {device.Attempts}\n";
        Devices.Text += device.ChangeAllowed
            ? $"{fields.Title}. {device.Hint}"
            : "Пользователю запрещено менять PIN на этом устройстве.";
        PinNotes.Text = fields.Hint ?? "";
        ConfirmChange.IsEnabled = fields.Ready;
    }

    private void ResetCodes()
    {
        Old.Clear();
        NewCode.Clear();
        Repeat.Clear();
    }

    private async void Inspect(object sender, RoutedEventArgs e) => await Run(async () =>
    {
        ResetCodes();
        _changing = sender == StartChange;
        InfoPanel.Visibility = Visibility.Collapsed;
        DeviceList.ItemsSource = null;
        var devices = await Task.Run(Usb.Inspect);
        DeviceList.ItemsSource = devices;
        InfoPanel.Visibility = Visibility.Visible;
        DeviceList.SelectedIndex = 0;
        Status.Text = "";
    }, "Читаем сведения без ввода PIN…");

    private void DeviceSelected(object sender, SelectionChangedEventArgs e)
    {
        ResetCodes();
        if (DeviceList.SelectedItem is not Device device) return;
        ForgetPanel.Visibility = _hello.Exists(device.LoginSerial) ? Visibility.Visible : Visibility.Collapsed;
        ShowRules(device,PinFields.Check(device,[],[],[]));
        ChangePanel.Visibility = _changing && device.ChangeAllowed && device.Remaining > 0
            ? Visibility.Visible : Visibility.Collapsed;
    }

    private void CancelChange(object sender,RoutedEventArgs e)
    {
        ResetCodes();
        _changing = false;
        ChangePanel.Visibility = Visibility.Collapsed;
    }

    private async void ApplyPin(object sender,RoutedEventArgs e)
    {
        if (DeviceList.SelectedItem is not Device expected) return;
        await Run(async () =>
        {
            // До первого входа проверяем совпадение копий нового PIN локально.
            // Разрешённый набор совпадает с формой iPhone. Действующий PIN
            // передаём без преобразования регистра или удаления пробелов.
            byte[] current = [], replacement = [], repeat = [];
            try
            {
                current = ReadPin(Old,clear:true);
                replacement = ReadPin(NewCode,clear:true);
                repeat = ReadPin(Repeat,clear:true);
                var fields = PinFields.Check(expected,current,replacement,repeat);
                if (!fields.Ready) throw new InvalidOperationException(fields.Hint ?? "Заполните все поля PIN.");
                // После запроса заново открывать форму можно только с актуальными
                // сведениями. Даже при потере связи команда не повторяется.
                InfoPanel.Visibility = Visibility.Collapsed;
                await Task.Run(() => Usb.Change(expected,current,replacement));
                Status.Text = "Рутокен подтвердил смену PIN пользователя.";
                // После успешной смены старый PIN уже нельзя подавать в C_Login.
                // Новый код сам по себе не является согласием сохранить его.
                if (expected.LoginSerial is { } serial && _hello.Exists(serial))
                {
                    try
                    {
                        await _hello.Forget(serial);
                        Status.Text += " Прежний PIN удалён с компьютера.";
                    }
                    catch { Status.Text += " Не удалось полностью удалить старую запись Windows Hello. Забудьте PIN в разделе «Мой Рутокен»."; }
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(current);
                CryptographicOperations.ZeroMemory(replacement);
                CryptographicOperations.ZeroMemory(repeat);
                ResetCodes();
            }
        }, "Меняем PIN. Не отключайте Рутокен.");
    }

    private async Task Remember(Identity id)
    {
        try
        {
            var entry = Used.From(id.Cert);
            await Task.Run(() => { App.UsedList.Update(entry,true); App.Schedule(entry,true); });
        }
        catch (Exception ex) { DoneMessage.Text += "\nНапоминания не настроены. " + Labels.Error(ex); }
    }

    private async void Sync(object sender,RoutedEventArgs e) => await Run(async () =>
    {
        var list = await Task.Run(App.UsedList.Read);
        await Task.Run(() => { foreach (var item in list) App.Schedule(item,true); });
        Status.Text = "Расписание обновлено.";
    });

    private async void Forget(object sender,RoutedEventArgs e) => await Run(async () =>
    {
        if (UsedItems.SelectedItem is not Used item) { Status.Text = "Выберите сертификат."; return; }
        await Task.Run(() => { App.Schedule(item,false); App.UsedList.Update(item,false); });
        UsedItems.ItemsSource = await Task.Run(App.UsedList.Read);
        Status.Text = "Напоминания отключены до следующей подписи этим сертификатом.";
    });

    private async void RemoveHistory(object sender,RoutedEventArgs e) => await Run(async () =>
    {
        if (Journal.SelectedItem is not HistoryItem entry) { Status.Text = "Выберите запись."; return; }
        await Task.Run(() => _history.Remove(entry));
        Journal.ItemsSource = await Task.Run(_history.Read);
    });

    private async void PreviewEmbedded(object sender,RoutedEventArgs e)
    {
        if (_embedded != null) await Run(() => Viewer.Open(this,new("",_name,_embedded)));
    }

    private async void RefreshLists(object sender,RoutedEventArgs e) => await Run(async () =>
    {
        Lists.Text = await Task.Run(_trust.Refresh);
        Status.Text = "Списки обновлены. Откройте подпись заново для повторной проверки.";
    },"Загружаем и проверяем списки отзыва…");

    private void Estimate(object sender,SelectionChangedEventArgs e)
    {
        if (Timing == null || _docs.Length == 0) return;
        // Ориентир общей модели USB, полученный в проекте Apple. Не замеряем
        // скорость пользователя и не переносим скорость процессора iPhone на ПК.
        double seconds = _docs.Sum(d => d.Bytes.LongLength) * 4.236 / 32768;
        var time = seconds < 60 ? $"{Math.Ceiling(seconds)} с" : $"{Math.Ceiling(seconds / 60)} мин";
        Timing.Text = Mode.SelectedIndex == 1
            ? $"Ориентировочно {time} на обработку по USB. Скорость зависит от устройства."
            : "Хеш вычисляется на компьютере. Подписывает Рутокен.";
    }
}
