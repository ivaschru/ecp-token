using System.Diagnostics;
using System.IO;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using EcpToken;

// Только локальная упаковка. Не ищем в системе ключ, не подписываем
// и не публикуем. Временный каталог содержит лишь свежий вывод publish.
if (args.Length != 3 || !Uri.TryCreate(args[1].TrimEnd('/')+"/",UriKind.Absolute,out var directory)
    || directory.Scheme != "https")
    throw new ArgumentException("Укажите Subject издателя, HTTPS-каталог и локальную папку выпуска.");
var output = Directory.CreateDirectory(args[2]).FullName;
var stage = Directory.CreateTempSubdirectory("EcpToken-").FullName;
void Execute(string name, params string[] arguments)
{
    var config = new ProcessStartInfo(name) { UseShellExecute=false };
    foreach (var argument in arguments) config.ArgumentList.Add(argument);
    using var process = Process.Start(config)!;
    process.WaitForExit();
    if (process.ExitCode != 0) throw new InvalidOperationException($"{name}: {process.ExitCode}");
}
try
{
    Execute("dotnet","publish","EcpToken.csproj","--no-restore","-c","Release","--self-contained","false","-o",stage);
    var meta = FileVersionInfo.GetVersionInfo(Path.Combine(stage,"EcpToken.dll"));
    var release = new Manifest(args[0],meta.FileVersion!,directory);
    release.Package().Save(Path.Combine(stage,"AppxManifest.xml"));
    var art = Directory.CreateDirectory(Path.Combine(stage,"Assets")).FullName;
    var icon = new BitmapImage(new Uri(Path.GetFullPath("../Podpis/App/Assets.xcassets/AppIcon.appiconset/Token.png")));
    foreach (int side in new[]{44,50,150})
    {
        var bitmap = new TransformedBitmap(icon,new ScaleTransform(
            (double)side/icon.PixelWidth,(double)side/icon.PixelHeight));
        var png = new PngBitmapEncoder();
        png.Frames.Add(BitmapFrame.Create(bitmap));
        using var stream = File.Create(Path.Combine(art,side+".png"));
        png.Save(stream);
    }
    Execute("makeappx.exe","pack","/d",stage,"/p",Path.Combine(output,release.PackageName));
    release.Feed().Save(Path.Combine(output,Manifest.FeedName));
}
finally { Directory.Delete(stage,true); }
