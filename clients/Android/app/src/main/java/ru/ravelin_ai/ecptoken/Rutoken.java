package ru.ravelin_ai.ecptoken;

import com.sun.jna.*;
import com.sun.jna.ptr.NativeLongByReference;
import ru.rutoken.pkcs11jna.*;
import static ru.rutoken.pkcs11jna.Pkcs11Constants.*;
import static ru.rutoken.pkcs11jna.RtPkcs11Constants.*;
import static ru.rutoken.pkcs11jna.Pkcs11Tc26Constants.CKM_GOSTR3411_12_256;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.operator.ContentSigner;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/** Все операции с устройством выполняются последовательно на рабочем потоке.
 * В UI между двумя касаниями передаём сертификат и серийный номер, никогда
 * не переносим дескриптор объекта или сессии из предыдущего подключения. */
final class Rutoken {
    interface Operation<T> { T run(Rutoken token) throws Exception; }
    static final class Problem extends IllegalStateException {
        Problem(String message) { super(message); }
    }

    private static NativeLong n(long v) { return new NativeLong(v); }
    private static void ok(NativeLong rv, String step) {
        long code = rv.longValue();
        if (code == CKR_OK) return;
        if (code == CKR_PIN_INCORRECT) throw new Problem("Неверный PIN. Проверьте остаток попыток в «Мой Рутокен».");
        if (code == CKR_PIN_LOCKED) throw new Problem("PIN заблокирован.");
        throw new Problem(step + " · PKCS#11 " + String.format(Locale.ROOT, "0x%08X", code));
    }

    private final RtPkcs11 api;
    private final NativeLong slot, session;
    private Rutoken(RtPkcs11 api, NativeLong slot, boolean writing) {
        this.api = api;
        this.slot = slot;
        var ref = new NativeLongByReference();
        ok(api.C_OpenSession(slot, n(CKF_SERIAL_SESSION | (writing ? CKF_RW_SESSION : 0)), null, null, ref),
            "Открытие сессии");
        session = ref.getValue();
    }

    static synchronized <T> T perform(boolean usb, boolean writing, Operation<T> work) throws Exception {
        RtPkcs11 api = Native.load("rtpkcs11ecp", RtPkcs11.class);
        return perform(api, usb, writing, work);
    }

    // В JVM сюда передаётся имитация таблицы функций. Настоящая библиотека
    // загружается исключительно в точке входа выше.
    static <T> T perform(RtPkcs11 api, boolean usb, boolean writing, Operation<T> work) throws Exception {
        var init = new CK_C_INITIALIZE_ARGS(null, null, null, null, n(CKF_OS_LOCKING_OK), null);
        ok(api.C_Initialize(init), "Запуск библиотеки");
        try {
            // Ожидаем касания либо системного разрешения USB. После выбора
            // устройства не повторяем операцию, даже при обрыве связи.
            long start = System.nanoTime();
            do {
                var count = new NativeLongByReference();
                ok(api.C_GetSlotList((byte)1, null, count), "Поиск Рутокена");
                int size = count.getValue().intValue();
                if (size > 0) {
                    var slots = new NativeLong[size];
                    Arrays.fill(slots, n(0));
                    NativeLong rv = api.C_GetSlotList((byte)1, slots, count);
                    if (rv.longValue() == CKR_BUFFER_TOO_SMALL) continue;
                    ok(rv, "Список устройств");
                    for (int i = 0; i < count.getValue().intValue(); i++) {
                        Rutoken token = new Rutoken(api, slots[i], writing);
                        try {
                            if (token.matches(usb)) return work.run(token);
                        } finally { api.C_CloseSession(token.session); }
                    }
                }
                Thread.sleep(250);
            } while (System.nanoTime() - start < TimeUnit.SECONDS.toNanos(30));
            throw new Problem(usb ? "Проверьте подключение USB и разрешение Android." :
                "Устройство не найдено. Проверьте NFC и расположение антенны.");
        } finally { api.C_Finalize(null); }
    }

    private List<NativeLong> objects(long type, long field, Object value) {
        int count = value == null ? 1 : 2;
        var template = (CK_ATTRIBUTE[])new CK_ATTRIBUTE().toArray(count);
        template[0].setAttr(CKA_CLASS, type);
        if (value instanceof byte[]) template[1].setAttr(field, (byte[])value);
        else if (value != null) template[1].setAttr(field, (long)value);
        ok(api.C_FindObjectsInit(session, template, n(count)), "Начало поиска");
        try {
            List<NativeLong> found = new ArrayList<>();
            var buffer = new NativeLong[8];
            Arrays.fill(buffer, n(0));
            var length = new NativeLongByReference();
            do {
                ok(api.C_FindObjects(session, buffer, n(buffer.length), length), "Поиск объектов");
                for (int i = 0; i < length.getValue().intValue(); i++) found.add(buffer[i]);
            } while (length.getValue().intValue() > 0);
            return found;
        } finally { api.C_FindObjectsFinal(session); }
    }

    private byte[] attribute(NativeLong object, long type) {
        var attr = (CK_ATTRIBUTE[])new CK_ATTRIBUTE().toArray(1);
        attr[0].setAttr(type, null, 0);
        ok(api.C_GetAttributeValue(session, object, attr, n(1)), "Длина атрибута");
        int length = attr[0].ulValueLen.intValue();
        if (length <= 0) return new byte[0];
        try (var bytes = new Memory(length)) {
            attr[0].setAttr(type, bytes, length);
            ok(api.C_GetAttributeValue(session, object, attr, n(1)), "Атрибут устройства");
            return bytes.getByteArray(0, attr[0].ulValueLen.intValue());
        }
    }

    private boolean matches(boolean usb) {
        var objects = objects(CKO_HW_FEATURE, CKA_HW_FEATURE_TYPE, CKH_VENDOR_TOKEN_INFO);
        if (objects.isEmpty()) return false;
        byte[] mask = attribute(objects.get(0), CKA_VENDOR_CURRENT_TOKEN_INTERFACE);
        // Оба ABI Android little endian, все нужные биты в младшем байте.
        if (mask.length == 0) return false;
        boolean wired = (mask[0] & INTERFACE_TYPE_USB) != 0;
        boolean near = (mask[0] & (INTERFACE_TYPE_NFC_TYPE_A | INTERFACE_TYPE_NFC_TYPE_B)) != 0;
        return wired != near && wired == usb;
    }

    static final class Details {
        String serial, model;
        int left, total, min, max;
        boolean canChange;
        final List<X509CertificateHolder> certs = new ArrayList<>();

        // Нули и отсутствующий номер не позволяют различать физические носители.
        boolean identifiable() { return serial.matches("[!-~]+") && !serial.matches("0+"); }
        boolean canUseSavedPin() { return identifiable() && left > 1 && left <= total; }
    }

    Details read() {
        var result = new Details();
        var info = new CK_TOKEN_INFO();
        ok(api.C_GetTokenInfo(slot, info), "Чтение сведений");
        result.serial = new String(info.serialNumber, StandardCharsets.US_ASCII).trim();
        result.model = new String(info.model, StandardCharsets.UTF_8).trim();
        var extra = new CK_TOKEN_INFO_EXTENDED();
        extra.ulSizeofThisStructure = n(extra.size());
        ok(api.C_EX_GetTokenInfoExtended(slot, extra), "Чтение политики PIN");
        result.left = extra.ulUserRetryCountLeft.intValue();
        result.total = extra.ulMaxUserRetryCount.intValue();
        result.min = extra.ulMinUserPinLen.intValue();
        result.max = extra.ulMaxUserPinLen.intValue();
        result.canChange = (extra.flags.longValue() & TOKEN_FLAGS_USER_CHANGE_USER_PIN) != 0;
        for (var object : objects(CKO_CERTIFICATE, 0, null)) {
            try {
                var cert = new X509CertificateHolder(attribute(object, CKA_VALUE));
                if (Cades.suitable(cert)) result.certs.add(cert);
            } catch (IOException ignored) { /* чужой тип сертификата */ }
        }
        return result;
    }

    private Details sameDevice(String serial) {
        var now = read();
        if (serial.isEmpty() || !serial.equals(now.serial)) throw new Problem("Подключите прежний Рутокен.");
        if (now.left == 0) throw new Problem("PIN заблокирован.");
        return now;
    }

    // Результат одной попытки нужен и при обрыве посреди пакета. Ошибка
    // подписи не доказывает, что PIN неверен, а ошибка чтения не доказывает,
    // что он верен. Учитываем только непосредственный ответ на C_Login.
    static final class Access {
        final boolean saved;
        boolean accepted, rejected;
        Access(boolean saved) { this.saved = saved; }
    }

    private void login(byte[] pin, Access access) throws InterruptedException {
        if (Thread.interrupted()) throw new InterruptedException();
        NativeLong answer = api.C_Login(session, n(CKU_USER), pin, n(pin.length));
        long code = answer.longValue();
        access.accepted = code == CKR_OK;
        access.rejected = code == CKR_PIN_INCORRECT || code == CKR_PIN_LOCKED ||
                code == CKR_PIN_INVALID || code == CKR_PIN_LEN_RANGE || code == CKR_PIN_EXPIRED;
        ok(answer, "Вход на Рутокен");
    }

    void changePin(String serial, byte[] oldPin, byte[] newPin) throws Exception {
        var info = sameDevice(serial);
        if (!info.canChange) throw new Problem("Сменить PIN может только администратор.");
        if (newPin.length < info.min || newPin.length > info.max)
            throw new Problem("Новый PIN не подходит по длине. Для кириллицы предел короче.");
        login(oldPin, new Access(false));
        try {
            ok(api.C_SetPIN(session, oldPin, n(oldPin.length), newPin, n(newPin.length)), "Смена PIN");
        } finally { api.C_Logout(session); }
    }

    private byte[] digest(InputStream input, boolean fast) throws Exception {
        var info = new CK_MECHANISM_INFO();
        ok(api.C_GetMechanismInfo(slot, n(CKM_GOSTR3411_12_256), info), "Поддержка ГОСТ");
        long flags = info.flags.longValue();
        if ((flags & CKF_DIGEST) == 0 || (!fast && (flags & CKF_HW) == 0))
            throw new Problem("Выбранный способ хеширования недоступен.");
        // DER OID включает программный расчёт внутри rtpkcs11ecp. NULL с
        // CKF_HW оставляет расчёт на устройстве. Скрытого переключения нет.
        byte[] oid = Cades.HASH.getAlgorithm().getEncoded();
        try (Memory param = new Memory(oid.length)) {
            param.write(0, oid, 0, oid.length);
            var mechanism = new CK_MECHANISM(CKM_GOSTR3411_12_256, fast ? param : null, fast ? oid.length : 0);
            ok(api.C_DigestInit(session, mechanism), "Запуск расчёта");
            byte[] buf = new byte[fast ? 262144 : 4096];
            for (int len; (len = input.read(buf)) >= 0;) {
                if (Thread.interrupted()) throw new InterruptedException();
                ok(api.C_DigestUpdate(session, buf, n(len)), "Хеширование");
            }
            byte[] out = new byte[32];
            var size = new NativeLongByReference(n(out.length));
            ok(api.C_DigestFinal(session, out, size), "Хеш файла");
            if (size.getValue().intValue() != out.length) throw new Problem("Длина хеша неверна.");
            return out;
        }
    }

    private ContentSigner signer(NativeLong key, boolean fast) {
        return new ContentSigner() {
            final ByteArrayOutputStream attrs = new ByteArrayOutputStream();
            public AlgorithmIdentifier getAlgorithmIdentifier() { return Cades.SIGN; }
            public OutputStream getOutputStream() { return attrs; }
            public byte[] getSignature() {
                byte[] hash;
                try { hash = digest(new ByteArrayInputStream(attrs.toByteArray()), fast); }
                catch (Problem e) { throw e; }
                catch (Exception e) { throw new Problem("Не удалось вычислить хеш атрибутов."); }
                byte[] sig = new byte[64];
                var len = new NativeLongByReference(n(sig.length));
                ok(api.C_SignInit(session, new CK_MECHANISM(CKM_GOSTR3410, null, 0), key), "Выбор ключа");
                ok(api.C_Sign(session, hash, n(hash.length), sig, len), "Подписание");
                if (len.getValue().intValue() != sig.length) throw new Problem("Длина подписи неверна.");
                return sig;
            }
        };
    }

    void sign(String serial, X509CertificateHolder cert, List<Path> files, boolean attached, boolean fast,
              byte[] pin, Access access, Consumer<Path> verified, Consumer<String> progress) throws Exception {
        // После биометрии пользователь прикладывает Рутокен повторно.
        // Сверяем номер и актуальный счётчик в том сеансе, где будет вход.
        var current = sameDevice(serial);
        if (access.saved && !current.canUseSavedPin())
            throw new Problem("Сохранённый PIN не отправлен. Проверьте остаток попыток и введите PIN вручную.");
        byte[] id = null;
        for (var object : objects(CKO_CERTIFICATE, 0, null)) {
            if (Arrays.equals(attribute(object, CKA_VALUE), cert.getEncoded())) {
                id = attribute(object, CKA_ID);
                break;
            }
        }
        if (id == null || id.length == 0 || objects(CKO_PUBLIC_KEY, CKA_ID, id).size() != 1)
            throw new Problem("Пара ключей для выбранного сертификата не найдена.");
        var hashes = new ArrayList<byte[]>();
        for (Path file : files) {
            progress.accept("Обработка " + (hashes.size()+1) + " из " + files.size());
            try (InputStream input = Files.newInputStream(file)) { hashes.add(digest(input, fast)); }
        }
        if (!cert.isValidOn(new Date())) throw new Problem("Сертификат вне срока действия.");
        progress.accept("Подписание");
        try { login(pin, access); }
        finally { Arrays.fill(pin, (byte)0); }
        try {
            var keys = objects(CKO_PRIVATE_KEY, CKA_ID, id);
            if (keys.size() != 1) throw new Problem("Невозможно однозначно выбрать ключ.");
            for (int i = 0; i < files.size(); i++) {
                if (Thread.interrupted()) throw new InterruptedException();
                Path file = files.get(i);
                Path out = signature(file);
                Cades.sign(file, out, attached, cert, hashes.get(i), signer(keys.get(0), fast));
                Path temp = file.getParent().resolve("check.tmp-" + UUID.randomUUID());
                try { Cades.verify(out, file, temp, cert); }
                finally { Files.deleteIfExists(temp); }
                // Уже завершённые элементы можно выдать при обрыве следующего.
                verified.accept(file);
            }
        } finally { api.C_Logout(session); }
    }

    static Path signature(Path file) { return file.resolveSibling(file.getFileName() + ".sig"); }
}
