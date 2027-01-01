package ru.ravelin_ai.ecptoken;

import java.lang.reflect.Proxy;
import java.util.*;
import com.sun.jna.NativeLong;
import com.sun.jna.ptr.NativeLongByReference;
import ru.rutoken.pkcs11jna.*;
import static ru.rutoken.pkcs11jna.Pkcs11Constants.*;
import static ru.rutoken.pkcs11jna.RtPkcs11Constants.*;
import org.junit.Test;
import static org.junit.Assert.*;

/** Имитация двух слотов. Ни одна команда в этом тесте не доходит до SDK.
 * Отдельно проверяем, что при подмене токена не расходуется попытка PIN и
 * отказ C_Login не вызывает C_SetPIN, Logout или повторную авторизацию. */
public class RutokenTest {
    private final List<String> calls = new ArrayList<>();
    private boolean loginRejected;
    private int left = 3;
    private int found;
    private NativeLong n(long value) { return new NativeLong(value); }
    private final RtPkcs11 api = (RtPkcs11)Proxy.newProxyInstance(RtPkcs11.class.getClassLoader(),
        new Class<?>[]{RtPkcs11.class}, (proxy, method, args) -> {
            String name = method.getName();
            calls.add(name);
            switch (name) {
                case "C_GetSlotList":
                    ((NativeLongByReference)args[2]).setValue(n(2));
                    if (args[1] != null) {
                        NativeLong[] slots = (NativeLong[])args[1];
                        slots[0] = n(1);
                        slots[1] = n(2);
                    }
                    break;
                case "C_OpenSession": ((NativeLongByReference)args[4]).setValue((NativeLong)args[0]); break;
                case "C_FindObjectsInit":
                    var attrs = (CK_ATTRIBUTE[])args[1];
                    found = attrs.length == 2 ? 1 : 0;
                    break;
                case "C_FindObjects":
                    ((NativeLongByReference)args[3]).setValue(n(found));
                    ((NativeLong[])args[1])[0] = n(42);
                    found = 0;
                    break;
                case "C_GetAttributeValue":
                    var field = ((CK_ATTRIBUTE[])args[2])[0];
                    assertEquals(CKA_VENDOR_CURRENT_TOKEN_INTERFACE, field.type.longValue());
                    field.ulValueLen = n(1);
                    if (field.pValue != null) field.pValue.setByte(0, (byte)(args[0].equals(n(1)) ? 1 : 128));
                    break;
                case "C_GetTokenInfo":
                    ((CK_TOKEN_INFO)args[1]).serialNumber[0] = (byte)(args[0].equals(n(1)) ? 'A' : 'B');
                    break;
                case "C_EX_GetTokenInfoExtended":
                    var details = (CK_TOKEN_INFO_EXTENDED)args[1];
                    details.ulUserRetryCountLeft = n(left);
                    details.ulMaxUserRetryCount = n(3);
                    details.ulMinUserPinLen = n(6);
                    details.ulMaxUserPinLen = n(12);
                    details.flags = n(TOKEN_FLAGS_USER_CHANGE_USER_PIN);
                    break;
                case "C_Login": if (loginRejected) return n(CKR_PIN_INCORRECT); break;
                case "C_Initialize": case "C_Finalize": case "C_FindObjectsFinal": case "C_SetPIN":
                case "C_Logout": case "C_CloseSession": break;
                default: throw new AssertionError(name);
            }
            return n(CKR_OK);
        });

    private void change(String expected) throws Exception {
        Rutoken.perform(api, false, true, token -> {
            token.changePin(expected, new byte[7], new byte[8]);
            return null;
        });
    }
    @Test public void transports() throws Exception {
        assertEquals("A", Rutoken.perform(api, true, false, Rutoken::read).serial);
        assertEquals("B", Rutoken.perform(api, false, false, Rutoken::read).serial);
        assertEquals(3, Collections.frequency(calls, "C_CloseSession"));
        assertTrue(!calls.contains("C_Login"));
    }
    @Test public void swapped() {
        assertThrows(Rutoken.Problem.class, () -> change("A"));
        assertFalse(calls.contains("C_Login"));
    }
    @Test public void wrongPin() {
        loginRejected = true;
        assertThrows(Rutoken.Problem.class, () -> change("B"));
        assertEquals(1, Collections.frequency(calls, "C_Login"));
        assertFalse(calls.contains("C_SetPIN"));
        assertFalse(calls.contains("C_Logout"));
    }
    @Test public void changeOnce() throws Exception {
        change("B");
        assertEquals(1, Collections.frequency(calls, "C_SetPIN"));
        assertTrue(calls.indexOf("C_Login") < calls.indexOf("C_SetPIN"));
        assertTrue(calls.indexOf("C_SetPIN") < calls.indexOf("C_Logout"));
    }

    // При подмене и при последней попытке останавливаемся до работы
    // с сертификатом и входа. Пустой список здесь намеренный.
    private void useSaved(String serial) throws Exception {
        Rutoken.perform(api, false, false, token -> {
            token.sign(serial, null, List.of(), false, true, new byte[7], new Rutoken.Access(true),
                    p -> fail(), p -> fail());
            return null;
        });
    }
    @Test public void savedPinNeverGoesToAnotherDevice() {
        assertThrows(Rutoken.Problem.class, () -> useSaved("A"));
        assertFalse(calls.contains("C_Login"));
    }
    @Test public void lastAttemptRequiresManualPin() {
        left = 1;
        assertTrue(assertThrows(Rutoken.Problem.class, () -> useSaved("B")).getMessage().contains("вручную"));
        assertFalse(calls.contains("C_Login"));
    }
    @Test public void unknownDeviceOrCounter() {
        var d = new Rutoken.Details();
        d.total = d.left = 3;
        for (String serial : new String[]{"", "0000000000000000", "�"}) {
            d.serial = serial;
            assertFalse(d.identifiable());
            assertFalse(d.canUseSavedPin());
        }
        d.serial = "B";
        assertTrue(d.canUseSavedPin());
        d.total = 0;
        assertFalse(d.canUseSavedPin());
    }
}
