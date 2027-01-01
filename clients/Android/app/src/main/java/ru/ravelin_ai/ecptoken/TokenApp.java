package ru.ravelin_ai.ecptoken;

import android.app.Application;
import ru.rutoken.rtpcscbridge.RtPcscBridge;

public final class TokenApp extends Application {
    @Override public void onCreate() {
        super.onCreate();
        Document.discardCache(this);
        // Инициализируем мост до загрузки librtpkcs11ecp. ComponentActivity
        // передаёт NFC-интенты в SDK, запрос доступа к USB выполняет сам SDK.
        RtPcscBridge.setAppContext(this);
        RtPcscBridge.getTransportExtension().attachToLifecycle(this, true);
    }
}
