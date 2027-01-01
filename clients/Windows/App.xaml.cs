using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Windows;

namespace EcpToken;

public partial class App : Application
{
    internal static readonly string DataFolder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Ravelin","EcpToken");
    internal static readonly Certificates UsedList = new(DataFolder);

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is ["--agent",..])
        {
            // WinExe не создаёт консоль, но сохраняет stdout, переданный
            // запускающим процессом. Пишем один JSON в UTF-8 без BOM и логов.
            var (json,code) = await Task.Run(() => AgentCli.Run(e.Args[1..],AgentWindows.Connect));
            try
            {
                using var output = Console.OpenStandardOutput();
                output.Write(json);
                output.WriteByte(10);
                output.Flush();
            }
            catch (IOException) { code = 1; }
            Environment.ExitCode = code;
            Shutdown(code);
            return;
        }
        if (e.Args is ["--expiry", var id])
        {
            // Отдельный запуск Планировщика не открывает документы, не обращается
            // к токену и не показывает удалённый или уже истёкший сертификат.
            try
            {
                var item = UsedList.Read().FirstOrDefault(c => c.Id == id && c.Expires > DateTimeOffset.Now);
                if (item != null)
                    MessageBox.Show($"Срок действия сертификата подходит к концу.\n\n{item}\n\nЗапланируйте продление.",
                        "ЭЦП Токен", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            finally { Shutdown(); }
            return;
        }
        InitializeAppearance();
        var window = new MainWindow();
        await window.InitializeMcp();
        window.Show();
    }

    [DllImport("kernel32.dll")]
    private static extern int GetCurrentPackageFullName(ref uint length, IntPtr value);

    private static string LaunchPath()
    {
        uint length = 0;
        // У MSIX каталог меняется с каждой версией. Нужен постоянный
        // псевдоним из манифеста. Для обычной сборки используем путь exe.
        if (GetCurrentPackageFullName(ref length,IntPtr.Zero) == 15700)
            return Environment.ProcessPath!;
        var alias = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Microsoft","WindowsApps","Ravelin.EcpToken.exe");
        if (!File.Exists(alias))
            throw new InvalidOperationException("Включите псевдоним Ravelin.EcpToken.exe в параметрах Windows.");
        return alias;
    }

    // Для обычного приложения Win32 недоступны плановые toast.
    // Вместо службы используем одну видимую задачу Windows с пятью триггерами
    // для вошедшего пользователя. В аргументах только отпечаток, без ФИО и PIN.
    internal static void Schedule(Used item, bool add)
    {
        using var owner = WindowsIdentity.GetCurrent();
        dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true)!)!;
        service.Connect();
        dynamic folder = service.GetFolder("\\");
        var name = $"Ravelin.EcpToken.{owner.User!.Value}.{item.Id}";
        var end = item.Expires.LocalDateTime;
        var dates = Used.Plan(end,DateTime.Now);
        if (!add || dates.Length == 0)
        {
            try { folder.DeleteTask(name,0); }
            catch (Exception ex) when (ex.HResult == unchecked((int)0x80070002)) { /* Уже удалена. */ }
            return;
        }
        dynamic job = service.NewTask(0);
        job.RegistrationInfo.Description = "ЭЦП Токен – напомнить о продлении сертификата";
        job.Principal.UserId = owner.Name;
        job.Principal.LogonType = 3; // TASK_LOGON_INTERACTIVE_TOKEN, без сохранения пароля
        job.Principal.RunLevel = 0;
        job.Settings.DisallowStartIfOnBatteries = false;
        job.Settings.StopIfGoingOnBatteries = false;
        job.Settings.StartWhenAvailable = true;
        job.Settings.DeleteExpiredTaskAfter = "PT1H";
        foreach (var date in dates)
        {
            dynamic trigger = job.Triggers.Create(1); // TASK_TRIGGER_TIME
            trigger.StartBoundary = date.ToString("s");
            trigger.EndBoundary = end.ToString("s");
        }
        dynamic run = job.Actions.Create(0); // TASK_ACTION_EXEC
        run.Path = LaunchPath();
        run.Arguments = "--expiry " + item.Id;
        folder.RegisterTaskDefinition(name,job,6,owner.Name,null,3); // создать или обновить
    }
}
