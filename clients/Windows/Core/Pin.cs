using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;

namespace EcpToken;

internal sealed record Device(string Serial, string Model, string Firmware, uint Remaining, uint Total,
                              uint Min, uint Max, bool ChangeAllowed, string Hint, string? LoginSerial=null)
{
    internal string Attempts => Remaining switch
    {
        0 => "PIN заблокирован.",
        1 => "Последняя попытка. Ошибка заблокирует PIN.",
        _ => $"Осталось попыток – {Remaining} из {Total}."
    };
    public override string ToString() => $"{Model}   ·   № {Serial}";

    // Не расходуем попытку на вход, если текущие данные отличаются от тех,
    // которые показали пользователю. Окончательное решение принимает токен.
    internal void Match(Device expected, int length)
    {
        if (Serial != expected.Serial || Serial == "0000000000000000" || LoginSerial != expected.LoginSerial)
            throw new InvalidOperationException("Подключите тот же Рутокен. PIN не отправлен.");
        if (!ChangeAllowed || Remaining == 0)
            throw new InvalidOperationException("Смена PIN пользователя недоступна.");
        if (Remaining < expected.Remaining)
            throw new InvalidOperationException("Осталось меньше попыток. Прочитайте сведения заново.");
        if (length < Min || length > Max)
            throw new InvalidOperationException("Длина нового PIN не соответствует правилам токена. PIN не отправлен.");
    }
}

// Тот же контракт, что у PINFields в проекте Apple. Во время ввода и перед
// отправкой сравниваются те же последовательности UTF-8. Не нормализуем
// визуально одинаковые символы. В результате остаются только подсказки.
internal sealed record PinFields(string Title, string? Hint, bool Ready)
{
    internal static PinFields Check(Device device, ReadOnlySpan<byte> current,
                                    ReadOnlySpan<byte> next, ReadOnlySpan<byte> repeated)
    {
        uint min = device.Min, max = device.Max;
        bool shortCode = next.Length < min, longCode = next.Length > max;
        string? hint = null;
        if (!next.IsEmpty && shortCode) hint = "PIN слишком короткий. Добавьте ещё символы.";
        else if (longCode) hint = "PIN слишком длинный. Уберите несколько символов.";
        else if (!current.IsEmpty && CryptographicOperations.FixedTimeEquals(current,next))
            hint = "Укажите PIN, который отличается от текущего.";
        else if (!repeated.IsEmpty && !CryptographicOperations.FixedTimeEquals(repeated,next))
            hint = "Новые PIN не совпадают.";

        // Цифры, обычная латиница и знаки занимают по одной позиции лимита,
        // русские буквы – по две. У смешанного ввода единой длины в символах
        // нет, поэтому даём итог для уже введённого значения.
        string title;
        if (System.Text.Ascii.IsValid(next))
            title = $"От {min} до {max} символов";
        else if (RussianLetters(next))
            title = $"От {(min + 1) / 2} до {max / 2} русских букв";
        else title = shortCode || longCode ? "Проверьте длину PIN" : "Длина PIN подходит";
        return new(title,hint,!current.IsEmpty && !next.IsEmpty && !repeated.IsEmpty && hint == null);
    }

    private static bool RussianLetters(ReadOnlySpan<byte> bytes)
    {
        while (!bytes.IsEmpty)
        {
            if (Rune.DecodeFromUtf8(bytes,out var code,out var count) != System.Buffers.OperationStatus.Done ||
                code.Value is not (>= 0x410 and <= 0x44F or 0x401 or 0x451)) return false;
            bytes = bytes[count..];
        }
        return true;
    }
}

internal static partial class Usb
{
    // Windows x64 использует 32-разрядные CK_ULONG. В rtpkcs11t.h структура
    // состоит из 14 полей, 8 байт серийного номера, двух размеров памяти,
    // 64 байт ATR и семи полей до ulBatteryFlags. Сохраняем серийный номер
    // целиком, не преобразуя его в локальный порядок байтов.
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate uint GetExtended(uint slot, [In, Out] byte[] data);

    private static Device Details(ISlot slot, ISession session)
    {
        var info = slot.GetTokenInfo();
        byte[] bytes = new byte[164];
        BitConverter.GetBytes((uint)bytes.Length).CopyTo(bytes,0);
        uint Field(int index) => BitConverter.ToUInt32(bytes, index * 4);
        var module = NativeLibrary.Load(Path.Combine(Environment.SystemDirectory,"rtPKCS11ECP.dll"));
        try
        {
            var get = Marshal.GetDelegateForFunctionPointer<GetExtended>(
                NativeLibrary.GetExport(module, "C_EX_GetTokenInfoExtended"));
            if (get(checked((uint)slot.SlotId),bytes) != 0 || Field(0) < 64 ||
                    Field(12) == 0 || Field(13) > Field(12))
                throw new InvalidDataException("Не удалось узнать число попыток. PIN не отправлен.");
        }
        finally { NativeLibrary.Free(module); }
        var (min, hint) = PinRules(session);
        // Администрирование использует восьмибайтовый номер расширенного
        // API. Windows Hello индексируется строкой PKCS#11 из списка выбора
        // сертификатов. Не предполагаем совпадения этих представлений.
        return new Device(Convert.ToHexString(bytes,56,8),info.Model,info.FirmwareVersion,
            info.TokenFlags.UserPinLocked ? 0u : Field(13),Field(12),Math.Max(min,Field(9)),Field(8),
            (Field(5) & 2) != 0 && !info.TokenFlags.WriteProtected,hint,info.SerialNumber);
    }

    private static (uint, string) PinRules(ISession session)
    {
        // Политика применяется к CKU_USER. Если её не удалось прочитать,
        // оставляем возможность смены, но не обещаем, что хватит одних цифр.
        const string hint = "Можно вводить цифры, буквы и знаки (!, @, #). ";
        const string unknown = hint + "Дополнительные требования узнать не удалось.";
        try
        {
            var f = session.Factories.ObjectAttributeFactory;
            using var kind = f.Create(CKA.CKA_CLASS,CKO.CKO_HW_FEATURE);
            using var type = f.Create(CKA.CKA_HW_FEATURE_TYPE,0x80000006UL);
            using var user = f.Create(0x8000320BUL,(ulong)CKU.CKU_USER);
            var obj = session.FindAllObjects([kind,type,user]).FirstOrDefault();
            if (obj == null) return (0,unknown);
            var state = Read(session,obj,0x80003200);
            if (state.Length != 4 || BitConverter.ToUInt32(state) > 1) return (0,unknown);
            var attrs = new ulong[]{3,6,7,8,9,10}.Select(n => Read(session,obj,0x80003200+n)).ToArray();
            if (attrs.Any(a => a.Length != 1)) return (0,unknown);
            string[] labels = ["цифру", "заглавную букву", "строчную букву", "спецсимвол"];
            var required = labels.Where((_,i) => attrs[i+1][0]!=0).ToArray();
            var text = required.Length == 0 ? "Подойдут и одни цифры." : "Добавьте " + string.Join(", ",required) + ".";
            if (attrs[5][0]!=0) text += " Используйте хотя бы два разных символа.";
            return (attrs[0][0],hint+text);
        }
        catch (Pkcs11Exception) { return (0,unknown); }
    }

    internal static Device[] Inspect()
    {
        using var library = Open();
        var result = new List<Device>();
        foreach (var slot in library.GetSlotList(SlotsType.WithTokenPresent))
        {
            using var session = slot.OpenSession(SessionType.ReadOnly);
            if (IsUsb(session)) result.Add(Details(slot, session));
        }
        if (result.Count == 0) throw new InvalidOperationException("Подключите Рутокен по USB.");
        return result.ToArray();
    }

    // Проверяем результат входа до единственного вызова C_SetPIN. Для тестов
    // эта последовательность доступна без буферов PIN и без загрузки драйвера.
    internal static void ChangeOnce(Action login, Action write, Action logout)
    {
        login();
        try { write(); }
        finally
        {
            try { logout(); }
            catch (Pkcs11Exception) { /* Сеанс закроется через using. Не скрываем результат записи. */ }
        }
    }

    internal static void Change(Device expected, byte[] current, byte[] replacement)
    {
        bool sent = false, confirmed = false;
        try
        {
            using var library = Open();
            foreach (var slot in library.GetSlotList(SlotsType.WithTokenPresent))
            {
                using var session = slot.OpenSession(SessionType.ReadWrite);
                if (!IsUsb(session)) continue;
                var actual = Details(slot, session);
                if (actual.Serial != expected.Serial) continue;
                actual.Match(expected,replacement.Length);
                var state = session.GetSessionInfo();
                if (state.SlotId != slot.SlotId || state.State != CKS.CKS_RW_PUBLIC_SESSION)
                    throw new InvalidOperationException("Не удалось открыть сеанс смены PIN. PIN не отправлен.");
                try
                {
                    ChangeOnce(() => session.Login(CKU.CKU_USER,current),
                        () => { sent = true; session.SetPin(current,replacement); confirmed = true; },
                        session.Logout);
                }
                catch (Pkcs11Exception e) when (e.RV == CKR.CKR_PIN_INCORRECT)
                {
                    string left = "Прочитайте сведения, чтобы узнать остаток попыток.";
                    try
                    {
                        var after = Details(slot,session);
                        if (after.Serial == actual.Serial) left = after.Attempts;
                    }
                    catch (Exception) { /* Потеря связи не позволяет вычислить счётчик самостоятельно. */ }
                    throw new InvalidOperationException("Неверный текущий PIN. " + left);
                }
                return;
            }
            throw new InvalidOperationException("Подключите тот же Рутокен. PIN не отправлен.");
        }
        catch (Pkcs11Exception e) when (sent && !confirmed)
        {
            var reason = (ulong)e.RV switch
            {
                0x8000000B => "Этот PIN уже использовался.",
                0x8000000A or 0x1B8 or (ulong)CKR.CKR_PIN_INVALID or (ulong)CKR.CKR_PIN_LEN_RANGE =>
                    "Новый PIN не подходит по длине или сложности.",
                (ulong)CKR.CKR_PIN_LOCKED => "PIN заблокирован.",
                _ => "Результат не подтверждён. PIN мог измениться. Не пробуйте оба кода. Прочитайте сведения."
            };
            throw new InvalidOperationException($"{reason} C_SetPIN · {e.RV}");
        }
        catch (Pkcs11Exception) when (confirmed) { /* Запись подтверждена до ошибки закрытия сеанса. */ }
        finally
        {
            CryptographicOperations.ZeroMemory(current);
            CryptographicOperations.ZeroMemory(replacement);
        }
    }
}
