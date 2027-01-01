using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using Windows.UI.ViewManagement;

namespace EcpToken;

public partial class App
{
    private readonly AppearanceStore _preferences = new(DataFolder);
    private UISettings? _colors;
    internal Appearance Choice { get; private set; }

    internal void InitializeAppearance()
    {
        _colors = new UISettings();
        _colors.ColorValuesChanged += (_,_) =>
        {
            // WinRT присылает событие в фоновом потоке. Меняем ресурсы WPF
            // на диспетчере, учитывая выбор пользователя на момент обработки.
            Dispatcher.InvokeAsync(() => { if (Choice == Appearance.System) Repaint(); });
        };
        ApplyAppearance(_preferences.Load(),save:false);
    }

    internal void ApplyAppearance(Appearance choice,bool save)
    {
        Choice = choice;
        // Свойство WPF в .NET 10 помечено WPF0001. Применяем его к приложению
        // целиком, чтобы поля, списки и всплывающие меню, а также окно просмотра
        // использовали ту же тему Fluent, что и основные страницы.
#pragma warning disable WPF0001
        ThemeMode = choice switch
        {
            Appearance.Light => System.Windows.ThemeMode.Light,
            Appearance.Dark => System.Windows.ThemeMode.Dark,
            _ => System.Windows.ThemeMode.System
        };
#pragma warning restore WPF0001
        Repaint();
        if (save) _preferences.Save(choice);
    }

    private void Repaint()
    {
        // Цвет фона приложений Windows, включая активную системную тему.
        // Содержимое исходных документов (PDF, изображений) не перекрашиваем.
        var color = _colors!.GetColorValue(UIColorType.Background);
        bool dark = Choice == Appearance.Dark ||
            (Choice == Appearance.System && 3*color.R + 6*color.G + color.B < 1280);
        void Paint(string role,string day,string night)
        {
            var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(dark ? night : day));
            brush.Freeze();
            Resources[role] = brush;
        }
        Paint("Backdrop","#F4F5F7","#19191E");
        Paint("Paper","#FFFFFF","#24242A");
        Paint("Field","#F5F6F8","#303138");
        Paint("Secondary","#EBEDF1","#3A3B44");
        Paint("Ink","#252331","#FAFAFC");
        Paint("Muted","#5B6273","#BFC2D1");
        Paint("Warning","#A3261D","#FF9C90");
        Paint("DropZone","#FFF6DF","#413520");
    }

    // Читаем локальную привязку, не проверяем сеть и не объявляем приложение
    // актуальным. Само наличие идентичности MSIX ещё не означает, что при
    // установке зарегистрирован адрес App Installer.
    internal static string UpdateStatus()
    {
        uint length = 0;
        var result = GetCurrentPackageFullName(ref length,IntPtr.Zero);
        if (result == 15700) return "Для обновлений установите «ЭЦП Токен» с сайта ravelin-ai.ru.";
        if (result != 122) return "Windows не сообщила способ установки.";
        try
        {
            var info = global::Windows.ApplicationModel.Package.Current.GetAppInstallerInfo();
            return info?.Uri != null
                ? "Канал App Installer подключён. Обновлениями управляет Windows."
                : "Пакет MSIX установлен без привязки к App Installer.";
        }
        catch (Exception) { return "Не удалось узнать состояние App Installer."; }
    }
}

public partial class MainWindow
{
    private void SetupPreferences()
    {
        var app = (App)Application.Current;
        // Восстановление выбора не перезаписывает настройки на диске.
        foreach (RadioButton button in Themes.Children)
        {
            var mode = Enum.Parse<Appearance>((string)button.Tag);
            button.IsChecked = app.Choice == mode;
            button.Checked += (_,_) =>
            {
                try { app.ApplyAppearance(mode,save:true); Status.Text = ""; }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    Status.Text = "Оформление применено, но сохранить выбор для следующего запуска не удалось.";
                }
            };
        }
        var version = typeof(App).Assembly.GetName().Version!.ToString(3);
        InstalledVersion.Text = $"ЭЦП Токен  ·  Версия {version}";
        AboutVersion.Text = $"ЭЦП Токен {version}   ·   © Равелин ИИ   ·   ravelin-ai.ru";
        SetupUpdates();
        PreviewKeyDown += (_,e) =>
        {
            if (e.Key != Key.OemComma || Keyboard.Modifiers != ModifierKeys.Control) return;
            e.Handled = true;
            if (!_busy) Navigate(PreferencesNav,e);
        };
    }

    private async Task ShowPreferences()
    {
        // Локальные списки занимают десятки мегабайт. Их проверка не должна
        // блокировать смену оформления и переходы по разделам. Сетевой запрос
        // возможен исключительно по отдельной кнопке после этой проверки.
        if (!UpdateLists.IsEnabled) return;
        UpdateLists.IsEnabled = false;
        Lists.Text = "Проверяем сохранённые списки…";
        try { Lists.Text = await Task.Run(_trust.Status); }
        catch (Exception) { Lists.Text = "Нет актуальных списков отзыва."; }
        finally { UpdateLists.IsEnabled = true; }
    }
}
