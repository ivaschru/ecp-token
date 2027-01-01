using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Windows.Data.Pdf;
using Windows.Storage.Streams;

namespace EcpToken;

// Показываем только снимок из памяти. Не передаём выбранный файл внешней
// программе, которая могла бы исполнить его или открыть уже изменённую копию.
internal static class Viewer
{
    private static BitmapImage Bitmap(Stream stream)
    {
        var bitmap = new BitmapImage();
        bitmap.BeginInit();
        bitmap.CacheOption = BitmapCacheOption.OnLoad;
        bitmap.StreamSource = stream;
        bitmap.EndInit();
        bitmap.Freeze();
        return bitmap;
    }

    internal static async Task Open(Window owner, SourceFile file, string? note = null)
    {
        var viewer = new Window
        {
            Owner = owner, Title = note == null ? file.Name : $"{file.Name}  –  {note}",
            Width = owner.ActualWidth * .88, Height = owner.ActualHeight * .95,
            WindowStartupLocation = WindowStartupLocation.CenterOwner
        };
        viewer.SetResourceReference(Window.BackgroundProperty,"Paper");
        viewer.SetResourceReference(Window.ForegroundProperty,"Ink");
        var image = new Image { Stretch = Stretch.Uniform };
        using var snapshot = new MemoryStream(file.Bytes, writable: false);
        switch (Path.GetExtension(file.Name).ToLowerInvariant())
        {
            case ".png": case ".jpg": case ".jpeg": case ".bmp":
                image.Source = Bitmap(snapshot);
                viewer.Content = image;
                break;
            case ".txt": case ".csv": case ".md": case ".json": case ".xml":
                using (var reader = new StreamReader(snapshot, new UTF8Encoding(false, true)))
                    viewer.Content = new TextBox
                    {
                        IsReadOnly = true, Text = await reader.ReadToEndAsync(),
                        TextWrapping = TextWrapping.Wrap, Padding = new Thickness(18),
                        VerticalScrollBarVisibility = ScrollBarVisibility.Auto, FontSize = 16
                    };
                break;
            case ".pdf":
                using (var input = snapshot.AsRandomAccessStream())
                {
                    var pdf = await PdfDocument.LoadFromStreamAsync(input);
                    var panel = new DockPanel();
                    var controls = new StackPanel
                    {
                        Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center
                    };
                    var prev = new Button { Content = "Назад" };
                    var next = new Button { Content = "Далее" };
                    var counter = new TextBlock { Margin = new Thickness(8,10,16,0) };
                    controls.Children.Add(prev);
                    controls.Children.Add(counter);
                    controls.Children.Add(next);
                    DockPanel.SetDock(controls, Dock.Bottom);
                    panel.Children.Add(controls);
                    panel.Children.Add(image);
                    viewer.Content = panel;
                    uint current = 0;
                    // Держим поток открытым, пока просматривается PDF. На каждой
                    // странице создаём ровно один растр через системный рендерер.
                    async Task Draw(uint index)
                    {
                        controls.IsEnabled = false;
                        try
                        {
                            using var page = pdf.GetPage(index);
                            using var output = new InMemoryRandomAccessStream();
                            await page.RenderToStreamAsync(output);
                            output.Seek(0);
                            using var read = output.AsStreamForRead();
                            image.Source = Bitmap(read);
                            current = index;
                            counter.Text = $"{index + 1} из {pdf.PageCount}";
                            prev.IsEnabled = index > 0;
                            next.IsEnabled = index + 1 < pdf.PageCount;
                        }
                        catch (Exception ex) { counter.Text = Labels.Error(ex); }
                        finally { controls.IsEnabled = true; }
                    }
                    prev.Click += async (_, _) => await Draw(current - 1);
                    next.Click += async (_, _) => await Draw(current + 1);
                    await Draw(0);
                    viewer.ShowDialog();
                }
                return;
            default:
                throw new NotSupportedException("Для этого формата предпросмотр недоступен.");
        }
        viewer.ShowDialog();
    }
}
