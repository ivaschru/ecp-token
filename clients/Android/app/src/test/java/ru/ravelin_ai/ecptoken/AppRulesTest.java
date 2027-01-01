package ru.ravelin_ai.ecptoken;

import java.time.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class AppRulesTest {
    private static final ZoneId zone = ZoneId.of("Europe/Moscow");
    private static long at(int month, int day, int hour) {
        return ZonedDateTime.of(2028, month, day, hour, 0, 0, 0, zone).toInstant().toEpochMilli();
    }
    @Test public void leapYear() {
        long[] times = Expiry.dates(at(3,31,20), zone);
        assertArrayEquals(new long[]{at(2,29,10),at(3,17,10),at(3,24,10),at(3,28,10),at(3,31,10)}, times);
    }
    @Test public void earlyEnd() {
        long[] times = Expiry.dates(at(3,21,9), zone);
        assertEquals(at(2,21,10), times[0]);
        assertTrue(times[4] < at(3,21,9));
    }
    @Test public void names() {
        Document.checkName("счёт", false);
        Document.checkName("file.SIG", true);
        Document.checkName("file.sig.zip", false);
        assertThrows(Rutoken.Problem.class, () -> Document.checkName("x.SiG", false));
        assertThrows(Rutoken.Problem.class, () -> Document.checkName("../file.pdf", false));
    }
}
