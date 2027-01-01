using System.Security.Cryptography;
using EcpToken;
using Net.Pkcs11Interop.Common;

// Никаких вызовов Windows, ключей подписи, PIN пользователя или USB. Подменяем
// только границы с системой. Проверяем настоящий контейнер и переходы после
// входа. Фиктивный ответ не служит защитой данных и не входит в приложение.
internal static class HelloChecks
{
    private sealed class FakeHello : IHelloKey
    {
        internal readonly HashSet<string> Keys = [];
        internal int Prompts;
        internal bool Deny;
        internal byte[] AnswerBuffer = [];
        public Task<byte[]> Answer(string name,byte[] challenge,bool create)
        {
            Prompts++;
            if (Deny) throw new OperationCanceledException();
            if (create ? !Keys.Add(name) : !Keys.Contains(name))
                throw new InvalidOperationException("Нет ключа для этой записи.");
            AnswerBuffer = SHA256.HashData(challenge);
            return Task.FromResult(AnswerBuffer);
        }
        public Task Delete(string name)
        {
            Keys.Remove(name);
            return Task.CompletedTask;
        }
    }

    internal static async Task Run()
    {
        int total = 0;
        void Check(bool condition,string name)
        {
            if (!condition) throw new InvalidOperationException(name);
            Console.WriteLine($"OK Hello {++total}  {name}");
        }
        static byte[] Fixture() => Enumerable.Range(1,48).Select(i=>(byte)i).ToArray();
        const string serial = "TEST-A", other = "TEST-B";
        var directory = Directory.CreateTempSubdirectory("ecp-hello-test-");
        try
        {
            var auth = new FakeHello();
            var store = new HelloStore(directory.FullName,auth);
            Check(!HelloStore.Identified("000000") && !HelloStore.Identified(" ") && !store.Exists(null),
                "Без номера нет предложения сохранить");
            byte[] sample = Fixture();
            var manual = new PinAttempt(serial,sample);
            manual.LoginOnce(serial,true,_=>{});
            await store.Complete(manual);
            Check(auth.Prompts == 0 && !store.Exists(serial) && sample.All(x=>x==0),
                "Ручной вход без согласия ничего не сохраняет");

            var rejected = await store.Prepare(serial,Fixture());
            Check(!store.Exists(serial),"До C_Login запись не опубликована");
            try { rejected.LoginOnce(serial,false,_=>throw new Pkcs11Exception("C_Login",CKR.CKR_PIN_INCORRECT)); }
            catch (Pkcs11Exception) { }
            await store.Complete(rejected);
            Check(rejected.Rejected && !store.Exists(serial) && auth.Keys.Count==0,"Отказ не сохраняет PIN и ключ");

            var cancelled = await store.Prepare(serial,Fixture());
            await store.Complete(cancelled);
            Check(!store.Exists(serial) && auth.Keys.Count==0,"Отмена до входа удаляет временный ключ");

            var consent = await store.Prepare(serial,Fixture());
            consent.LoginOnce(serial,false,_=>{});
            await store.Complete(consent);
            Check(store.Exists(serial) && !store.Exists(other) && auth.Keys.Count==1,"Сохранение привязано к токену");
            string path = store.Location(serial);
            var saved = File.ReadAllBytes(path);
            Check(saved.AsSpan().IndexOf(Fixture())<0 && auth.AnswerBuffer.All(x=>x==0),
                "Файл не содержит исходного буфера, временный ответ очищен");

            int prompts = auth.Prompts, logins = 0;
            for (int i=0;i<2;i++)
            {
                var pin = await store.Read(serial);
                pin.LoginOnce(serial,false,bytes=>
                {
                    logins++;
                    Check(bytes.AsSpan().SequenceEqual(Fixture()),"Точное восстановление после подтверждения");
                });
                try { pin.LoginOnce(serial,false,_=>logins++); }
                catch (InvalidOperationException) { }
                await store.Complete(pin);
            }
            Check(logins==2 && auth.Prompts==prompts+2,"Для двух пакетов два подтверждения и два входа");

            auth.Deny = true;
            bool denied = false;
            try { await store.Read(serial); }
            catch (OperationCanceledException) { denied=true; }
            auth.Deny = false;
            Check(denied && store.CanRead(serial),"Отмена Hello не удаляет запись");
            foreach (bool lastTry in new[] {false,true})
            {
                var pin = await store.Read(serial);
                try { pin.LoginOnce(lastTry ? serial : other,lastTry,_=>logins++); }
                catch (InvalidOperationException) { }
                await store.Complete(pin);
                Check(logins==2 && store.CanRead(serial),lastTry ? "Не тратим последнюю попытку" : "Не отдаём PIN заменённому токену");
            }

            var lost = await store.Read(serial);
            try { lost.LoginOnce(serial,false,_=>throw new IOException()); }
            catch (IOException) { }
            await store.Complete(lost);
            Check(!lost.Rejected && store.CanRead(serial),"Потеря USB не равна ошибочному PIN");

            // Изменение тела не должно давать доступ к восстановленному буферу.
            var changed = saved.ToArray();
            changed[^1] ^= 1;
            File.WriteAllBytes(path,changed);
            bool refused = false;
            try { await store.Read(serial); }
            catch (CryptographicException) { refused=true; }
            File.WriteAllBytes(path,saved);
            Check(refused,"Повреждённое содержимое отклонено");

            var stale = await store.Read(serial);
            try { stale.LoginOnce(serial,false,_=>throw new Pkcs11Exception("C_Login",CKR.CKR_PIN_INCORRECT)); }
            catch (Pkcs11Exception) { }
            await store.Complete(stale);
            Check(!store.CanRead(serial) && !File.Exists(path) && auth.Keys.Count==0,"При неверном сохранённом PIN удалены ключ и файл");

            foreach (var device in new[] {serial,other,serial})
            {
                var fresh = await store.Prepare(device,Fixture());
                fresh.LoginOnce(device,false,_=>{});
                await store.Complete(fresh);
            }
            Check(auth.Keys.Count==2 && !File.ReadAllBytes(path).AsSpan().SequenceEqual(saved),
                "Обновление записи меняет ключ, другой токен не затронут");
            await store.Forget(serial);
            Check(!store.Exists(serial) && store.Exists(other) && auth.Keys.Count==1,"Удаление касается только выбранного токена");
            await store.Forget(other);
            Check(auth.Keys.Count==0 && Directory.GetFiles(directory.FullName).Length==0,"Записи удалены без временных остатков");
        }
        finally { directory.Delete(true); }
    }
}
