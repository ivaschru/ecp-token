using System.Xml.Linq;

namespace EcpToken;

// Идентификаторы и версия совпадают у пакета и описания канала. Адрес и
// издатель появятся только при подготовке выпуска. URL в приложение не зашит.
internal sealed class Manifest(string publisher, string version, Uri directory)
{
    internal const string Name = "Ravelin.EcpToken";
    internal const string FeedName = Name + ".appinstaller";
    internal string PackageName => $"{Name}-{version}-x64.msix";
    private static readonly XNamespace P = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";
    private static readonly XNamespace U = "http://schemas.microsoft.com/appx/manifest/uap/windows10";
    private static readonly XNamespace Alias = "http://schemas.microsoft.com/appx/manifest/uap/windows10/5";
    private static readonly XNamespace Res = "http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities";
    private static readonly XNamespace A = "http://schemas.microsoft.com/appx/appinstaller/2018";

    private XAttribute[] Identity() => [new("Name",Name),new("Publisher",publisher),
        new("Version",version),new("ProcessorArchitecture","x64")];

    internal XElement Package() =>
        new(P+"Package",
            new XAttribute(XNamespace.Xmlns+"uap",U),
            new XAttribute(XNamespace.Xmlns+"uap5",Alias),
            new XAttribute(XNamespace.Xmlns+"rescap",Res),
            new XAttribute("IgnorableNamespaces","uap uap5 rescap"),
            new XElement(P+"Identity",Identity()),
            new XElement(P+"Properties",
                new XElement(P+"DisplayName","ЭЦП Токен"),
                new XElement(P+"PublisherDisplayName","Равелин ИИ"),
                new XElement(P+"Logo",@"Assets\50.png")),
            new XElement(P+"Dependencies",new XElement(P+"TargetDeviceFamily",
                new XAttribute("Name","Windows.Desktop"),new XAttribute("MinVersion","10.0.19041.0"),
                new XAttribute("MaxVersionTested","10.0.19041.0"))),
            new XElement(P+"Resources",new XElement(P+"Resource",new XAttribute("Language","ru-RU"))),
            new XElement(P+"Applications",new XElement(P+"Application",
                new XAttribute("Id","EcpToken"),new XAttribute("Executable","EcpToken.exe"),
                new XAttribute("EntryPoint","Windows.FullTrustApplication"),
                new XElement(U+"VisualElements",new XAttribute("DisplayName","ЭЦП Токен"),
                    new XAttribute("Description","Подпись и проверка файлов с Рутокеном"),
                    new XAttribute("BackgroundColor","transparent"),
                    new XAttribute("Square44x44Logo",@"Assets\44.png"),
                    new XAttribute("Square150x150Logo",@"Assets\150.png")),
                new XElement(P+"Extensions",
                    new XElement(Alias+"Extension",new XAttribute("Category","windows.appExecutionAlias"),
                        new XElement(Alias+"AppExecutionAlias",
                            new XElement(Alias+"ExecutionAlias",new XAttribute("Alias",Name+".exe")))),
                    new XElement(U+"Extension",new XAttribute("Category","windows.fileTypeAssociation"),
                        new XElement(U+"FileTypeAssociation",new XAttribute("Name","ecptokensig"),
                            new XElement(U+"SupportedFileTypes",new XElement(U+"FileType",".sig"))))))),
            new XElement(P+"Capabilities",new XElement(Res+"Capability",new XAttribute("Name","runFullTrust"))));

    internal XElement Feed() =>
        new(A+"AppInstaller",new XAttribute("Version",version),
            new XAttribute("Uri",new Uri(directory,FeedName).AbsoluteUri),
            new XElement(A+"MainPackage",Identity(),new XAttribute("Uri",new Uri(directory,PackageName).AbsoluteUri)),
            new XElement(A+"UpdateSettings",
                new XElement(A+"OnLaunch",new XAttribute("HoursBetweenUpdateChecks",12),
                    new XAttribute("ShowPrompt",false),new XAttribute("UpdateBlocksActivation",false)),
                new XElement(A+"AutomaticBackgroundTask")));
}
