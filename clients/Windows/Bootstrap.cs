namespace EcpToken;

internal static class Program
{
    [STAThread]
    public static void Main(string[] args)
    {
        // Установщик вызывает короткие служебные команды до запуска WPF.
        // Не даём Velopack применять произвольный nupkg из кеша при старте.
        // Установка разрешена только после проверки подписи и выхода владельца.
        // Фоновый клиент MCP и планировщик не обслуживают каталог обновлений,
        // пока его использует основное окно.
        if (args is not ["--agent" or "--expiry", ..])
            Velopack.VelopackApp.Build().SetAutoApplyOnStartup(false).Run();
        App.Main();
    }
}
