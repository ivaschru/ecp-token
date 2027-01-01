using System.IO;
using System.Windows;

namespace EcpToken;

public partial class MainWindow
{
    private readonly HelloStore _hello = new(Path.Combine(App.DataFolder,"Hello"),new WindowsHello());
    private bool _canHello, _useHello;

    // Согласие на сохранение сбрасывается при каждом открытии экрана. Для
    // существующей записи можно выбрать разовый ручной вход без её замены.
    private void ConfigurePin(bool useHello)
    {
        _useHello = useHello;
        KeepPin.IsChecked = false;
        Pin.Clear();
        PinTitle.Text = useHello ? "Подтвердите подпись" : "Введите PIN";
        KeepPin.Visibility = _canHello ? Visibility.Visible : Visibility.Collapsed;
        ManualPanel.Visibility = useHello ? Visibility.Collapsed : Visibility.Visible;
        ManualEntry.Visibility = useHello ? Visibility.Visible : Visibility.Collapsed;
        Submit.Content = useHello ? "Подписать с Windows Hello" : "Подписать";
        Submit.IsEnabled = useHello;
        ExplainHello(this,null!);
    }

    private void ExplainHello(object sender,RoutedEventArgs e)
    {
        HelloNote.Text = _useHello
            ? "Подтвердите этот пакет с помощью Windows Hello. Оставьте Рутокен подключённым."
            : KeepPin.IsChecked == true
                ? "После успешного входа PIN сохранится на этом компьютере для выбранного Рутокена. Подтвердить подпись сможет каждый, кто может пройти Windows Hello в этой учётной записи, в том числе с помощью PIN Windows."
                : "Введённый PIN не сохранится. Оставьте Рутокен подключённым.";
    }

    private void ManualPin(object sender,RoutedEventArgs e)
    {
        ConfigurePin(false);
        Pin.Focus();
    }

    private async Task<PinAttempt> PreparePin(Identity id)
    {
        if (_useHello)
        {
            Status.Text = "Подтвердите подпись в Windows Hello.";
            return await _hello.Read(id.Serial);
        }
        // Получаем копию до открытия системного диалога. При потере фокуса
        // само поле пароля принудительно очищается обработчиком окна.
        var entered = ReadPin(Pin,clear:true);
        if (entered.Length == 0) throw new InvalidOperationException("Введите PIN.");
        if (KeepPin.IsChecked != true) return new PinAttempt(id.Serial,entered);
        Status.Text = "Подтвердите сохранение PIN в Windows Hello.";
        return await _hello.Prepare(id.Serial,entered);
    }

    private async void ForgetPin(object sender,RoutedEventArgs e)
    {
        if (DeviceList.SelectedItem is not Device {LoginSerial:{ } serial}) return;
        await Run(async () =>
        {
            try
            {
                await _hello.Forget(serial);
                Status.Text = "PIN удалён с компьютера. На самом Рутокене он не изменился.";
            }
            catch { Status.Text = "Не удалось полностью удалить запись Windows Hello."; }
            ForgetPanel.Visibility = _hello.Exists(serial) ? Visibility.Visible : Visibility.Collapsed;
        });
    }
}
