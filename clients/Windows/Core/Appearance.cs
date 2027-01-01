using System.IO;

namespace EcpToken;

// Храним выбор, а не текущую яркость интерфейса. После перезапуска режим
// System снова следует за системой, даже если она изменилась в отсутствие нас.
internal enum Appearance { System, Light, Dark }

internal sealed class AppearanceStore(string directory)
{
    private readonly string _file = Path.Combine(directory,"appearance.txt");
    internal Appearance Load()
    {
        try
        {
            return File.ReadAllText(_file) switch
            {
                "Light" => Appearance.Light,
                "Dark" => Appearance.Dark,
                _ => Appearance.System
            };
        }
        catch (IOException) { return Appearance.System; }
        catch (UnauthorizedAccessException) { return Appearance.System; }
    }

    internal void Save(Appearance choice)
    {
        Directory.CreateDirectory(directory);
        File.WriteAllText(_file,choice.ToString());
    }
}
