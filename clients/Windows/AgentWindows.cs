using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace EcpToken;

// У CLI нет отдельных ключей и разрешений. DPAPI открывает только запись
// текущего пользователя, созданную кнопкой «Включить» в настройках окна.
internal static class AgentWindows
{
    internal static McpSettings Settings() => new(App.DataFolder,
        data => ProtectedData.Protect(data,null,DataProtectionScope.CurrentUser),
        data => ProtectedData.Unprotect(data,null,DataProtectionScope.CurrentUser));

    internal static HttpClient? Connect(bool launch)
    {
        using var settings = Settings();
        var (enabled,key) = settings.Read();
        try
        {
            if (!enabled) return null;
            var handler = new SocketsHttpHandler
            {
                UseProxy = false,AllowAutoRedirect = false,
                ConnectCallback = async (context,cancel) =>
                {
                    // HTTP отправляет заголовки только после возврата потока.
                    // Сверяем владельца именно этого соединения, иначе занявшее
                    // порт приложение могло бы получить Bearer вместе с файлами.
                    bool canOpen = launch;
                    launch = false;
                    var socket = await Open(context.DnsEndPoint.Port,canOpen,cancel);
                    try
                    {
                        if (!IsOurServer((IPEndPoint)socket.RemoteEndPoint!,(IPEndPoint)socket.LocalEndPoint!))
                            throw new AgentFailure("mismatch","На этом порту отвечает другая программа.");
                        return new NetworkStream(socket,ownsSocket:true);
                    }
                    catch { socket.Dispose(); throw; }
                }
            };
            var client = new HttpClient(handler);
            client.DefaultRequestHeaders.Authorization = new("Bearer",Convert.ToHexStringLower(key));
            return client;
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    private static async Task<Socket> Open(int port,bool launch,CancellationToken cancel)
    {
        var watch = Stopwatch.StartNew();
        const string unavailable = "Локальный MCP недоступен. Проверьте настройки приложения.";
        bool first = true;
        while (true)
        {
            var socket = new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp);
            try
            {
                await socket.ConnectAsync(IPAddress.Loopback,port,cancel);
                return socket;
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
            {
                socket.Dispose();
                // doctor, status и fetch ничего не запускают. Повторяем только
                // установку соединения до первой передачи HTTP-запроса.
                if (!launch || watch.Elapsed > TimeSpan.FromSeconds(12))
                    throw new AgentFailure("unavailable",unavailable);
                if (first)
                {
                    first = false;
                    using var check = Settings();
                    // Открытое окно уже владеет сервером или его запуском.
                    if (check.Acquire()) LaunchWindow();
                }
                await Task.Delay(150,cancel);
            }
            catch { socket.Dispose(); throw; }
        }
    }

    // Создаём процесс того же установленного приложения без аргументов
    // и наследования дескрипторов. Иначе открытое окно удержит stdout агента
    // после завершения CLI, а клиент будет ждать EOF до закрытия программы.
    private static void LaunchWindow()
    {
        var startup = new Startup { Size = Marshal.SizeOf<Startup>() };
        if (!CreateProcessW(Environment.ProcessPath!,new System.Text.StringBuilder("\"" + Environment.ProcessPath + "\""),IntPtr.Zero,IntPtr.Zero,false,
            0,IntPtr.Zero,AppContext.BaseDirectory,ref startup,out var info))
            throw new AgentFailure("unavailable","Не удалось открыть окно приложения.");
        CloseHandle(info.Thread);
        CloseHandle(info.Process);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Startup
    {
        internal int Size;
        internal IntPtr Reserved,Desktop,Title;
        internal int X,Y,Width,Height,Columns,Rows,Attributes,Flags;
        internal short Show,ReservedCount;
        internal IntPtr ReservedBytes,Input,Output,Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct Created
    {
        internal IntPtr Process,Thread;
        internal uint ProcessId,ThreadId;
    }

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    private static extern bool CreateProcessW(string path,System.Text.StringBuilder command,IntPtr processSecurity,IntPtr threadSecurity,
        bool inherit,uint flags,IntPtr environment,string folder,ref Startup startup,out Created created);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[]? table,ref int size,bool sorted,
        int family,int kind,uint reserved);
    [DllImport("advapi32.dll")]
    private static extern bool OpenProcessToken(SafeProcessHandle process,uint access,out SafeAccessTokenHandle token);

    private static bool IsOurServer(IPEndPoint server,IPEndPoint client)
    {
        // MIB_TCPTABLE_OWNER_PID = DWORD количества + строки из шести DWORD.
        // В MIB_TCPROW_OWNER_PID порты хранятся в сетевом порядке байтов.
        // Перечитываем таблицу при изменении её размера между двумя вызовами.
        const int ipv4 = 2, allWithPid = 5;
        const uint moreSpace = 122, queryToken = 8;
        int size = 0;
        byte[]? rows = null;
        uint code;
        while ((code = GetExtendedTcpTable(rows,ref size,false,ipv4,allWithPid,0)) == moreSpace)
            rows = new byte[size];
        if (code != 0 || rows == null) return false;
        int local = BitConverter.ToInt32(IPAddress.Loopback.GetAddressBytes());
        static ushort Port(int n) => unchecked((ushort)IPAddress.HostToNetworkOrder((short)n));
        int count = BitConverter.ToInt32(rows,0);
        for (int i=0; i<count; i++)
        {
            int start = 4+i*24;
            if (BitConverter.ToInt32(rows,start+4) != local || BitConverter.ToInt32(rows,start+12) != local ||
                BitConverter.ToUInt16(rows,start+8) != Port(server.Port) ||
                BitConverter.ToUInt16(rows,start+16) != Port(client.Port)) continue;
            using var owner = Process.GetProcessById(BitConverter.ToInt32(rows,start+20));
            using var current = Process.GetCurrentProcess();
            if (owner.SessionId != current.SessionId ||
                !string.Equals(owner.MainModule?.FileName,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase) ||
                !OpenProcessToken(owner.SafeHandle,queryToken,out var token)) return false;
            using (token)
            using (var remote = new WindowsIdentity(token.DangerousGetHandle()))
            using (var me = WindowsIdentity.GetCurrent())
                return me.User != null && me.User == remote.User;
        }
        return false;
    }
}
