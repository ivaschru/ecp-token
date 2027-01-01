package ru.ravelin_ai.ecptoken;

import android.content.*;
import android.net.Uri;
import android.provider.OpenableColumns;
import android.util.Base64;
import org.json.JSONObject;
import java.io.*;
import java.util.*;
import java.nio.file.*;

/** Снимок нужен для совпадения просмотра, подписи и пересылки. У провайдера
 * (например, облачного диска) за это время уже может появиться другая версия. */
final class Document {
    final Uri uri;
    final Path file;
    final String name;
    final long size;
    final String hash;

    Document(Context c, Uri source, boolean signature) throws Exception {
        uri = source;
        var resolver = c.getContentResolver();
        String column = OpenableColumns.DISPLAY_NAME;
        try (var cursor = resolver.query(uri, new String[]{column}, null, null, null)) {
            if (cursor == null || !cursor.moveToFirst()) throw new FileNotFoundException();
            name = cursor.getString(0);
        }
        checkName(name, signature);
        Path root = c.getCacheDir().toPath().resolve("exchange");
        var folder = Files.createTempDirectory(Files.createDirectories(root), "doc");
        file = folder.resolve(name);
        try (InputStream input = resolver.openInputStream(uri)) {
            if (input == null) throw new FileNotFoundException();
            Files.copy(input, file);
        }
        size = Files.size(file);
        hash = Base64.encodeToString(Cades.sha256(file), Base64.NO_WRAP);
    }
    static void checkName(String name, boolean signature) {
        // Имя от стороннего провайдера не должно менять каталог сохранения.
        if (name == null || name.isEmpty() || name.contains("/") || name.equals(".") || name.equals(".."))
            throw new Rutoken.Problem("Провайдер не передал корректное имя файла.");
        if (name.toLowerCase(Locale.ROOT).endsWith(".sig") != signature)
            throw new Rutoken.Problem(signature ? "Выберите файл подписи .sig." :
                "Файлы .sig можно выбрать для проверки подписи.");
    }

    static SharedPreferences history(Context c) { return c.getSharedPreferences("history", 0); }
    void record(Context c) throws Exception {
        // Разрешение только на чтение, и только после успеха. История остаётся
        // доступной и у провайдеров, отзывающих доступ после завершения сеанса.
        try { c.getContentResolver().takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION); }
        catch (SecurityException ignored) {}
        String item = new JSONObject().put("name", name).put("uri", uri.toString())
            .put("time", System.currentTimeMillis()).put("hash", hash).toString();
        history(c).edit().putString(UUID.randomUUID().toString(), item).apply();
    }

    static void clearHistory(Context c) {
        history(c).edit().clear().apply();
        // Постоянные разрешения в приложении нужны только этому журналу.
        for (var permission : c.getContentResolver().getPersistedUriPermissions()) {
            try { c.getContentResolver().releasePersistableUriPermission(permission.getUri(),
                Intent.FLAG_GRANT_READ_URI_PERMISSION); }
            catch (SecurityException ignored) {}
        }
    }

    static void discardCache(Context c) {
        File root = new File(c.getCacheDir(), "exchange");
        File[] dirs = root.listFiles();
        if (dirs == null) return;
        for (File folder : dirs) {
            File[] files = folder.listFiles();
            if (files != null) for (File file : files) file.delete();
            folder.delete();
        }
    }
}
