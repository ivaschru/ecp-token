package ru.ravelin_ai.ecptoken;

import androidx.biometric.BiometricPrompt;
import androidx.biometric.BiometricManager;
import androidx.test.core.app.ActivityScenario;
import androidx.test.core.app.ApplicationProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import java.security.*;
import java.util.*;
import java.util.concurrent.*;
import javax.crypto.Cipher;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

/** Интеграционный тест на эмуляторе с зарегистрированным отпечатком.
 * Дважды требуется приложить тестовый палец. Ни файлов, ни ключа ЭЦП,
 * ни токена для этого сценария не нужно. */
@RunWith(AndroidJUnit4.class)
public class SavedPinDeviceTest {
    private void authorize(ActivityScenario<MainActivity> activity, Cipher cipher, String title)
            throws Exception {
        var result = new CompletableFuture<Cipher>();
        activity.onActivity(host -> {
            var prompt = new BiometricPrompt(host, new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult response) {
                    result.complete(response.getCryptoObject().getCipher());
                }
                @Override public void onAuthenticationError(int code, CharSequence reason) {
                    result.completeExceptionally(new AssertionError("BiometricPrompt " + code));
                }
            });
            prompt.authenticate(new BiometricPrompt.PromptInfo.Builder().setTitle(title)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButtonText("Отмена").build(), new BiometricPrompt.CryptoObject(cipher));
        });
        assertSame(cipher, result.get(60, TimeUnit.SECONDS));
    }

    private void denied(SavedPin vault, String serial) throws Exception {
        // Новый Cipher не должен пользоваться авторизацией прошлого запроса.
        try {
            vault.open(vault.prepare(serial, false), serial);
            fail("Ключ разрешил чтение без отдельного подтверждения");
        } catch (GeneralSecurityException | ProviderException | IllegalStateException expected) {
            // В зависимости от версии Android отказ возможен в updateAAD или doFinal.
        }
    }

    @Test public void biometricRoundTrip() throws Exception {
        var context = ApplicationProvider.getApplicationContext();
        assertTrue("Добавьте отпечаток в эмуляторе", SavedPin.available(context));
        var vault = new SavedPin(context);
        String serial = "test-" + UUID.randomUUID();
        byte[] value = new byte[16];
        new SecureRandom().nextBytes(value);
        try (var activity = ActivityScenario.launch(MainActivity.class)) {
            Cipher encrypt = vault.prepare(serial, true);
            authorize(activity, encrypt, "Проверка сохранения");
            String encrypted = SavedPin.seal(encrypt, serial, value);
            assertFalse(vault.contains(serial));
            // Отказ входа не записывает даже уже зашифрованный PIN.
            var deniedLogin = new Rutoken.Access(false);
            deniedLogin.rejected = true;
            assertTrue(vault.finish(serial, deniedLogin, encrypted));
            assertFalse(vault.contains(serial));
            var accepted = new Rutoken.Access(false);
            accepted.accepted = true;
            assertTrue(vault.finish(serial, accepted, null));
            assertFalse(vault.contains(serial));
            assertTrue(vault.finish(serial, accepted, encrypted));
            assertTrue(vault.serials().contains(serial));
            denied(vault, serial);
            Cipher decrypt = vault.prepare(serial, false);
            authorize(activity, decrypt, "Проверка чтения");
            assertTrue(Arrays.equals(value, vault.open(decrypt, serial)));
            denied(vault, serial);
            var saved = new Rutoken.Access(true);
            assertTrue(vault.finish(serial, saved, null));
            assertTrue(vault.contains(serial));
            saved.rejected = true;
            assertTrue(vault.finish(serial, saved, null));
            assertFalse(vault.contains(serial));
        } finally {
            Arrays.fill(value, (byte)0);
            assertTrue(vault.forget(serial));
            assertFalse(vault.contains(serial));
        }
    }
}
