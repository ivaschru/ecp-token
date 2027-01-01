using EcpToken;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

// Тесты работают на обычном .NET без Windows, драйвера, PIN и закрытых ключей.
// Проверка CMS использует только общедоступный сертификат ФНС из проекта iOS.
if (args is ["--updates", ..])
{
    await UpdateChecks.Run(args[1..]);
    return;
}

if (args is ["--agent"])
{
    await AgentChecks.Run();
    return;
}
if (args is ["--mcp"])
{
    await McpChecks.Run();
    return;
}

if (args is ["--hello"])
{
    await HelloChecks.Run();
    return;
}

int total = 0;
void Require(bool condition, string what)
{
    if (!condition) throw new Exception(what);
    Console.WriteLine($"OK {++total}  {what}");
}
void Reject<T>(Action action, string what) where T : Exception
{
    try { action(); }
    catch (T) { Require(true, what); return; }
    throw new Exception(what);
}

var dir = Directory.CreateTempSubdirectory("ecp-test-").FullName;
try
{
    // Настройка оформления проверяется в собственном временном каталоге.
    // Реальные параметры Windows и локальные данные пользователя не затрагиваем.
    var store = new AppearanceStore(dir);
    Require(store.Load()==Appearance.System,"Первый запуск с темой Windows");
    foreach (var choice in new[] { Appearance.Dark, Appearance.Light, Appearance.System })
    {
        store.Save(choice);
        Require(new AppearanceStore(dir).Load()==choice,$"Восстановление темы после запуска – {choice}");
    }
    var a = Path.Combine(dir, "Договор");
    var b = Path.Combine(Directory.CreateDirectory(Path.Combine(dir,"Второй")).FullName, "Договор");
    File.WriteAllBytes(a, [1]);
    File.WriteAllBytes(b, []);
    var docs = SourceFile.Load([a,b]);
    Require(docs[1].Name == "Договор (2)" && docs[1].Bytes.Length == 0, "Имена без расширений и пустой документ");
    Reject<InvalidDataException>(() => SourceFile.Load([a + ".SiG"]), "Отсев .sig без учёта регистра");
    File.WriteAllBytes(a, [2]);
    var results = docs.Select(d => new Result(d,[9],DateTimeOffset.Now)).ToList();
    var all = Outputs.Write(dir, results, true);
    var sig = Outputs.Write(dir, results, false);
    Require(Directory.GetFiles(all).Length == 4 && Directory.GetFiles(sig).Length == 2, "Комплект и только подписи");
    Require(File.ReadAllBytes(Path.Combine(all, "Договор"))[0] == 1, "Экспорт подписанной версии");
    Require(File.ReadAllBytes(Path.Combine(sig, "Договор (2).sig"))[0] == 9, "Отдельная подпись второго файла");
    var history = new History(dir);
    history.Add(results);
    var record = history.Read()[0];
    Require(record.Matches([1]) && !record.Matches(File.ReadAllBytes(record.Location)), "Изменение после подписи");
    history.Remove(record);
    Require(history.Read().Length == 1 && history.Read()[0].Location == b, "Удаление одной записи");
    history.Clear();
    Require(history.Read().Length == 0 && File.Exists(a), "Очистка истории сохраняет оригинал");

    if (args.Length == 0) throw new ArgumentException("Укажите каталог Vendor/Trust проекта iOS.");
    var parser = new X509CertificateParser();
    var cert = parser.ReadCertificate(File.ReadAllBytes(Path.Combine(args[0], "fns.crt")));
    var root = parser.ReadCertificate(File.ReadAllBytes(Path.Combine(args[0], "root.crt")));
    cert.Verify(root.GetPublicKey());
    Require(Cades.Key.Equals(cert.SubjectPublicKeyInfo.Algorithm.Algorithm), "Подпись сертификата ФНС проверена по открытому ключу Минцифры");
    var subject = Used.From(cert);
    var list = new Certificates(dir);
    list.Update(subject,true);
    list.Update(subject,true);
    Require(list.Read().Single() == subject,"Повторная подпись не дублирует напоминания");
    list.Update(subject,false);
    Require(list.Read().Length == 0,"Отключение напоминаний одного сертификата");
    var now = new DateTime(2028,1,1);
    var plan = Used.Plan(new DateTime(2028,3,31,9,0,0),now);
    Require(plan.SequenceEqual(new DateTime[] {
        new(2028,2,29,10,0,0), new(2028,3,17,10,0,0), new(2028,3,24,10,0,0),
        new(2028,3,28,10,0,0),new(2028,3,31,8,0,0) }), "Календарный месяц, утреннее истечение и пять порогов");
    Require(Used.Plan(new DateTime(2028,4,1),now).Last() == new DateTime(2028,3,31,10,0,0),
        "Последний день для истечения в полночь");
    Require(Used.Plan(new DateTime(2028,1,1),now).Length == 0, "Истёкшие сертификаты не создают уведомлений");

    // Здесь проверяем состояние и порядок команд. Нет модуля, логина,
    // реального серийного номера, старого PIN или нового PIN.
    var device = new Device("TEST","MODEL","",3,10,6,249,true,"");
    Reject<InvalidOperationException>(() => (device with {Serial="OTHER"}).Match(device,7),"Смена устройства");
    Reject<InvalidOperationException>(() => (device with {Remaining=2}).Match(device,7),"Снижение числа попыток");
    Reject<InvalidOperationException>(() => (device with {ChangeAllowed=false}).Match(device,7),"Запрет смены");
    Reject<InvalidOperationException>(() => device.Match(device,5),"Слишком короткий PIN");
    // Только синтетические образцы Unicode. Вызовов драйвера здесь нет.
    var latin = PinFields.Check(device,"A"u8,"abcdef"u8,"abcdef"u8);
    Require(latin.Title == "От 6 до 249 символов" && latin.Ready,"Латиница в минимальной длине");
    var russian = PinFields.Check(device,"A"u8,"Ёжё"u8,"Ёжё"u8);
    Require(russian.Title == "От 3 до 124 русских букв" && russian.Ready,"Русские буквы, включая Ё и ё");
    var odd = PinFields.Check(device with {Min=7,Max=9},"A"u8,"яюэа"u8,"яюэа"u8);
    Require(odd.Title == "От 4 до 4 русских букв" && odd.Ready,"Округление нечётных границ");
    var mixed = PinFields.Check(device,"A"u8,"Ё1!ю"u8,"Ё1!ю"u8);
    Require(mixed.Ready && mixed.Title == "Длина PIN подходит","Смешанный набор точно на границе");
    var small = PinFields.Check(device,"A"u8,"Ё1!"u8,"Ё1!"u8);
    Require(!small.Ready && small.Hint!.Contains("короткий") && small.Title=="Проверьте длину PIN","Короткий смешанный набор");
    var large = PinFields.Check(device with { Max=6 },"A"u8,"Ё1!юa"u8,"Ё1!юa"u8);
    Require(!large.Ready && large.Hint!.Contains("длинный"),"Верхний предел по UTF-8");
    var same = PinFields.Check(device,"Ёжё"u8,"Ёжё"u8,"Ёжё"u8);
    Require(!same.Ready && same.Hint!.Contains("текущего"),"Совпадение с текущим PIN");
    var mismatch = PinFields.Check(device,"A"u8,"Ёжё"u8,"Ёжя"u8);
    Require(!mismatch.Ready && mismatch.Hint!.Contains("не совпадают"),"Разные повторения равной длины");
    var combining = PinFields.Check(device,"A"u8,"abcdé"u8,"abcde\u0301"u8);
    Require(!combining.Ready,"Отсутствие неявной нормализации");
    Require(PinFields.Check(device,"A"u8,"🌿аб"u8,"🌿аб"u8).Ready,"Символ вне BMP и кириллица");
    Require(!PinFields.Check(device,"A"u8,"Ёжё"u8,[]).Ready,"Незаполненный повтор");
    var commands = new List<string>();
    Usb.ChangeOnce(() => commands.Add("login"), () => commands.Add("set"),() => commands.Add("logout"));
    Require(string.Join(",",commands) == "login,set,logout","Единственный вход и единственная запись");
    commands.Clear();
    Reject<IOException>(() => Usb.ChangeOnce(() => throw new IOException(),() => commands.Add("set"),() => commands.Add("logout")),
        "Отказ входа возвращает ошибку");
    Require(commands.Count == 0,"После отказа нет записи и выхода");
    Reject<IOException>(() => Usb.ChangeOnce(() => commands.Add("login"),() => {commands.Add("set");throw new IOException();},() => commands.Add("logout")),
        "Потеря ответа при записи");
    Require(string.Join(",",commands) == "login,set,logout","После потери ответа нет автоповтора");

    var batch = new Batch(results,null);
    Require(new TrustReport("Отозван",Revoked:true).Deliver(batch).Success.Count==0,"Подтверждённый отзыв запрещает выдачу всего пакета");
    Require(new TrustReport("Нет данных").Deliver(batch).Success.Count==2,"Недоступность списков не блокирует выдачу");
    if (File.Exists(Path.Combine(args[0],"fns.crl")) && File.Exists(Path.Combine(args[0],"root.crl")))
    {
        var trust = new Trust(args[0]);
        Require(trust.Status().Contains("ФНС"),"Проверены отпечатки УЦ, сроки и подписи полных списков отзыва");
        var offline = new Trust(dir,args[0]);
        Require(offline.Status().Contains("ФНС"),"Первый запуск с комплектом без кэша");
        File.WriteAllBytes(Path.Combine(dir,"fns.crl"),[1,2,3]);
        Require(offline.Status().Contains("ФНС"),"Повреждённый кэш не перекрывает действующий список в комплекте");
    }
    var bytes = docs[0].Bytes;
    var hash = DigestUtilities.CalculateDigest(Cades.Hash, bytes);
    foreach (var attached in new[] {true,false})
    {
        // Недействительная подпись позволяет проверить кодирование, запрос
        // оригинала и отказ при подмене без выпуска временного ключа.
        var sigBytes = Cades.Create(cert, bytes, hash, attached, _ => new byte[64]);
        var cms = attached ? new CmsSignedData(sigBytes) : new CmsSignedData(new CmsProcessableByteArray(bytes),sigBytes);
        var signer = cms.GetSignerInfos().GetSigners().Single();
        Cades.CheckBinding(signer,cert);
        Require(!signer.Verify(cert.GetPublicKey()), $"CMS распознан, нулевая подпись отклонена, вложение {attached}");
        Reject<InvalidDataException>(() => Cades.CheckBinding(signer,root), "Неверная привязка сертификата");
        if (!attached) Reject<NeedsOriginal>(() => Cades.Verify(sigBytes,null), "Запрос оригинала для отдельной подписи");
        else Reject<InvalidDataException>(() => Cades.Verify(sigBytes,[2]), "Вложение отличается от предъявленного файла");
        Reject<InvalidDataException>(() => Cades.Verify(sigBytes,bytes), "Ошибочную подпись нельзя экспортировать");
    }
    var manifest = new Manifest("CN=TEST & TEST","0.1.0.0",new Uri("https://example.invalid/packages/"));
    var xml = manifest.Package();
    var feed = manifest.Feed();
    var id = xml.Elements().Single(x => x.Name.LocalName == "Identity");
    var main = feed.Elements().Single(x => x.Name.LocalName == "MainPackage");
    Require(id.Attributes().All(a => a.Value == main.Attribute(a.Name)?.Value),"Идентичность MSIX и App Installer");
    Require(feed.Descendants().Any(x => x.Name.LocalName == "AutomaticBackgroundTask")
        && feed.Descendants().Any(x => x.Name.LocalName == "OnLaunch" && x.Attribute("HoursBetweenUpdateChecks")?.Value=="12"),
        "Фоновая проверка и запуск через App Installer");
    Require(xml.Descendants().Any(x => x.Attribute("Alias")?.Value=="Ravelin.EcpToken.exe")
        && xml.Descendants().Any(x => x.Value == ".sig"),"Стабильный запуск напоминания и ассоциация .sig");
    if (args.Length == 2)
    {
        // Пара извне только по явному пути. Никаких ключей или PIN в тесте.
        var doc = File.ReadAllBytes(args[1]);
        var detached = File.ReadAllBytes(args[1] + ".sig");
        var embedded = File.ReadAllBytes(args[1] + ".attached.sig");
        var first = Cades.Verify(detached,doc);
        Require(first.Embedded == null,"Проверен отдельный контейнер Mac");
        var second = Cades.Verify(embedded,null,first.Certificate);
        Require(doc.AsSpan().SequenceEqual(second.Embedded),"Проверено вложение Mac");
        Reject<CmsException>(() => Cades.Verify(detached,[..doc,0]),"Изменённый документ Mac отклонён");
    }
}
finally { Directory.Delete(dir,true); }
