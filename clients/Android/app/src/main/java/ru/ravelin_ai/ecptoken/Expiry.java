package ru.ravelin_ai.ecptoken;

import android.app.*;
import android.content.*;
import android.net.Uri;
import java.time.*;
import java.util.*;
import java.security.*;
import org.bouncycastle.cert.X509CertificateHolder;

/** В хранилище остаются только срок и отпечаток сертификата. Имя владельца
 * не выводим на заблокированном экране и не сохраняем после сеанса. */
public final class Expiry extends BroadcastReceiver {
    static SharedPreferences entries(Context c) {
        return c.getSharedPreferences("expiry", Context.MODE_PRIVATE);
    }
    static String fingerprint(X509CertificateHolder cert) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
        return android.util.Base64.encodeToString(digest, android.util.Base64.URL_SAFE | android.util.Base64.NO_WRAP);
    }
    static long[] dates(long until, ZoneId zone) {
        LocalDate day = Instant.ofEpochMilli(until).atZone(zone).toLocalDate();
        LocalDate[] days = { day.minusMonths(1), day.minusDays(14), day.minusDays(7), day.minusDays(3), day };
        long[] result = new long[days.length];
        for (int i = 0; i < days.length; i++) {
            // У части сертификатов последний день короче рабочего дня.
            long morning = days[i].atTime(10, 0).atZone(zone).toInstant().toEpochMilli();
            result[i] = Math.min(morning, until - 60000);
        }
        return result;
    }

    static void remember(Context c, String key, long until) {
        entries(c).edit().putLong(key, until).apply();
        schedule(c, key, until);
    }
    static void remove(Context c, String key) {
        entries(c).edit().remove(key).apply();
        schedule(c, key, 0);
        c.getSystemService(NotificationManager.class).cancel(key, 1);
    }
    // Один ближайший сигнал на сертификат. Фоновая доставка Android может
    // запаздывать, поэтому после пробуждения не выпускаем накопленные повторы.
    private static void schedule(Context c, String key, long until) {
        var alarm = c.getSystemService(AlarmManager.class);
        var intent = new Intent(c, Expiry.class).setData(Uri.parse("ecptoken:expiry/" + key));
        var pending = PendingIntent.getBroadcast(c, 0, intent, PendingIntent.FLAG_IMMUTABLE);
        alarm.cancel(pending);
        long now = System.currentTimeMillis();
        for (long time : dates(until, ZoneId.systemDefault())) {
            if (time > now) {
                alarm.setAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, time, pending);
                break;
            }
        }
    }

    @Override public void onReceive(Context c, Intent intent) {
        if (intent.getData() == null) {
            for (var entry : entries(c).getAll().entrySet()) schedule(c, entry.getKey(), (Long)entry.getValue());
            return;
        }
        String key = intent.getData().getSchemeSpecificPart().substring("expiry/".length());
        long until = entries(c).getLong(key, 0);
        if (until == 0) return; // удалено после постановки в очередь
        schedule(c, key, until);
        var service = c.getSystemService(NotificationManager.class);
        if (!service.areNotificationsEnabled()) return;
        service.createNotificationChannel(new NotificationChannel("expiry", "Срок сертификата",
            NotificationManager.IMPORTANCE_DEFAULT));
        var open = new Intent(c, MainActivity.class);
        String date = java.text.DateFormat.getDateInstance().format(new Date(until));
        var notice = new Notification.Builder(c, "expiry").setSmallIcon(R.drawable.bell)
            .setContentTitle("Срок действия сертификата")
            .setContentText("Сертификат " + key.substring(0,8) + " действует до " + date)
            .setContentIntent(PendingIntent.getActivity(c, 0, open, PendingIntent.FLAG_IMMUTABLE))
            .setAutoCancel(true).build();
        service.notify(key, 1, notice);
    }
}
