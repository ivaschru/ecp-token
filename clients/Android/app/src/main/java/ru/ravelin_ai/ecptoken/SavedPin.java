package ru.ravelin_ai.ecptoken;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import androidx.biometric.BiometricManager;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

import static androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG;

/** На каждый физический Рутокен – собственный ключ Android Keystore. Ключ
 * разрешает ровно одну операцию после системного подтверждения. В Preferences
 * попадает только результат GCM с IV и тегом, а в резервную копию приложения
 * данные не включаются (allowBackup=false). */
final class SavedPin {
    private static final String STORE = "AndroidKeyStore";
    private static final String PREFIX = "ecptoken.biometric.v1.";
    private final SharedPreferences records;

    SavedPin(Context context) {
        records = context.getSharedPreferences("biometric_pin_v1", Context.MODE_PRIVATE);
    }

    static boolean available(Context context) {
        return BiometricManager.from(context).canAuthenticate(BIOMETRIC_STRONG)
                == BiometricManager.BIOMETRIC_SUCCESS;
    }

    boolean contains(String serial) { return records.contains(serial); }
    Set<String> serials() { return new TreeSet<>(records.getAll().keySet()); }

    private static KeyStore keys() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return store;
    }

    // Во время смены PIN связь может пропасть уже после записи на токене.
    // Удаляем локальную копию до команды, не проверяя старый PIN повторно.
    boolean forget(String serial) {
        if (!contains(serial)) return true;
        boolean removed = records.edit().remove(serial).commit();
        try {
            keys().deleteEntry(PREFIX + serial);
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            // После удаления шифротекста один ключ не содержит PIN.
            return removed;
        }
        return true;
    }

    @SuppressWarnings("deprecation")
    private static SecretKey createKey(String serial) throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        var spec = new KeyGenParameterSpec.Builder(PREFIX + serial,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true);
        if (Build.VERSION.SDK_INT >= 30) spec.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG);
        else spec.setUserAuthenticationValidityDurationSeconds(-1);
        generator.init(spec.build());
        return generator.generateKey();
    }

    /** Именно этот Cipher передаём в BiometricPrompt.CryptoObject. Полученного
     * от системы события «успех» самого по себе для чтения PIN недостаточно. */
    Cipher prepare(String serial, boolean saving) throws GeneralSecurityException, IOException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        if (saving) {
            cipher.init(Cipher.ENCRYPT_MODE, createKey(serial));
        } else {
            var key = keys().getKey(PREFIX + serial, null);
            byte[] iv = Base64.getDecoder().decode(parts(serial)[0]);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        }
        return cipher;
    }

    private String[] parts(String serial) throws GeneralSecurityException {
        String[] values = records.getString(serial, "").split(":", 2);
        if (values.length != 2) throw new GeneralSecurityException();
        return values;
    }

    // Номер входит также в проверяемые данные. Подстановка шифротекста из
    // другой записи приводит к отказу до любого обращения к Рутокену.
    static String seal(Cipher authorized, String serial, byte[] pin) throws GeneralSecurityException {
        authorized.updateAAD(serial.getBytes(StandardCharsets.US_ASCII));
        var encoder = Base64.getEncoder();
        return encoder.encodeToString(authorized.getIV()) + ":" + encoder.encodeToString(authorized.doFinal(pin));
    }

    byte[] open(Cipher authorized, String serial) throws GeneralSecurityException {
        authorized.updateAAD(serial.getBytes(StandardCharsets.US_ASCII));
        return authorized.doFinal(Base64.getDecoder().decode(parts(serial)[1]));
    }

    // До положительного C_Login зашифрованный кандидат живёт только в памяти.
    // Явный отказ при использовании сохранённого PIN удаляет его. При
    // обрыве без ответа на C_Login предыдущая запись остаётся как была.
    boolean finish(String serial, Rutoken.Access access, String encrypted) {
        if (access.saved && access.rejected) return forget(serial);
        if (!access.accepted || encrypted == null) return true;
        return records.edit().putString(serial, encrypted).commit();
    }
}
