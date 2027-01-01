package ru.ravelin_ai.ecptoken;

import android.content.*;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.*;
import android.text.TextUtils;
import android.widget.*;
import androidx.core.content.FileProvider;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import javax.crypto.Cipher;
import java.io.*;
import java.util.*;
import java.nio.file.*;
import java.text.DateFormat;
import java.util.function.*;
import org.bouncycastle.cert.X509CertificateHolder;
import org.json.JSONObject;

/** Один запуск выбора файлов соответствует одной операции подписи. При повторном
 * открытии приложения нельзя продолжить незавершённую команду без подтверждения. */
public final class MainActivity extends Screen {
    private static final int PICK = 1, SAVE = 2;
    private SavedPin vault;
    private boolean usb, attached, hardware;
    private Consumer<List<Document>> selection;
    private boolean selectingSignature;
    private Path export;
    private final List<Document> docs = new ArrayList<>();
    private Rutoken.Details info;
    private X509CertificateHolder selected;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        vault = new SavedPin(this);
        usb = !getPackageManager().hasSystemFeature(PackageManager.FEATURE_NFC);
        home();
    }

    private void home() {
        docs.clear();
        info = null;
        selected = null;
        attached = hardware = false;
        show("ЭЦП Токен", null);
        var icon = add(new ImageView(this));
        icon.setImageResource(R.drawable.token);
        icon.setScaleType(ImageView.ScaleType.FIT_START);
        // Родитель растягивает строки на всю ширину. Без ограничения высоты
        // квадратная иконка занимает почти весь экран и прячет основные действия.
        icon.setAdjustViewBounds(true);
        icon.setMaxHeight(Math.round(84 * getResources().getDisplayMetrics().density));
        note("Электронная подпись для ИП и ООО\nРутокен ЭЦП 3.0 · NFC или USB");
        button("Подписать файлы", true, () -> choose(false, true, files -> {
            docs.addAll(files);
            review();
        }));
        button("Проверить подпись", false, () -> choose(true, false, files -> verify(files.get(0), null)));
        button("Мой Рутокен", false, this::device);
        button("История", false, this::history);
        button("Справка", false, this::help);
        note("© ООО «Равелин ИИ» · ravelin-ai.ru");
    }

    private void help() {
        show("Справка", this::home);
        label("Как подписать");
        note("Выберите документы и сертификат. PIN вводится один раз для всего пакета. Для NFC приложите Рутокен при чтении и при подписании. Удерживайте его до конца операции.");
        note("На совместимом телефоне при подписании можно сохранить PIN. Подтвердите сохранение биометрией. Для каждого следующего пакета потребуется новая проверка или ручной ввод PIN.");
        label("Что отправлять");
        note("По умолчанию подпись хранится отдельно. Получателю нужны исходный файл и его .sig. Если исходник у него уже есть, отправьте только подпись. В присоединённой подписи исходник помещается внутрь .sig.");
        label("Что проверяет приложение");
        note("Приложение сверяет байты файла, подпись и сертификат подписанта. Цепочка доверия и отзыв не проверяются. Результат сам по себе не подтверждает статус УКЭП.");
        label("Где хранятся данные");
        note("Для просмотра и отправки используются временные копии в закрытом кеше Android. История содержит имя, адрес, время и SHA-256 файла. Просмотр через другое приложение предоставляет ему доступ к выбранному файлу.");
        // Информация доступна без подключения к сети и без Рутокена.
        // Ссылку на полную политику открывает браузер только по явному нажатию.
        button("Конфиденциальность", false, this::privacy);
        button("Лицензии библиотек", false, this::licenses);
    }

    private void privacy() {
        show("Конфиденциальность", this::help);
        note("ООО «Равелин ИИ» не получает ваши документы, подписи, сведения о сертификатах и PIN. Приложение работает локально, без учётной записи. Закрытый ключ остаётся на Рутокене. По вашему выбору PIN сохраняется на этом устройстве в зашифрованном виде. Доступ к нему подтверждается биометрией Android. Удалить запись можно в «Мой Рутокен», даже если токена нет под рукой.");
        note("Приложение хранит временные копии в закрытом кеше до следующего запуска процесса. При просмотре, отправке или сохранении выбранные файлы получают указанные вами приложения и хранилища.");
        note("Чтобы удалить имена, адреса, время и контрольные суммы файлов, откройте «История» и нажмите «Очистить историю». Срок и отпечаток сертификата для напоминаний можно удалить в разделе «Мой Рутокен». Сохранённые отдельно файлы останутся на месте.");
        note("Вопросы о данных – info@ravelin-ai.ru");
        button("Политика конфиденциальности", false, () -> {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW,
                    Uri.parse("https://ravelin-ai.ru/digital-signature/privacy/android/")));
            } catch (ActivityNotFoundException noBrowser) {
                note("Откройте в браузере ravelin-ai.ru/digital-signature/privacy/android/");
            }
        });
    }

    private void licenses() {
        show("Лицензии библиотек", this::help);
        // Уведомления поставляются вместе с APK. Не открываем сторонние сайты
        // и не запрашиваем у пользователя доступ к файловой системе.
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                getAssets().open("ThirdPartyNotices.txt"), java.nio.charset.StandardCharsets.UTF_8))) {
            note(reader.lines().collect(java.util.stream.Collectors.joining("\n")));
        } catch (IOException error) {
            note("Не удалось открыть текст лицензий.");
        }
    }

    private void choose(boolean signature, boolean many, Consumer<List<Document>> done) {
        selection = done;
        selectingSignature = signature;
        var intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE)
            .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, many)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION);
        startActivityForResult(intent, PICK);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null) return;
        if (requestCode == SAVE && export != null && data.getData() != null) {
            Path source = export;
            Uri target = data.getData();
            // Облачный провайдер может надолго задержать запись. Сохраняем
            // доступ к результатам и возможность выбрать другой адрес при отказе.
            var context = getApplicationContext();
            new Thread(() -> {
                String message;
                try {
                    try (OutputStream out = context.getContentResolver().openOutputStream(target, "wt")) {
                        if (out == null) throw new IOException();
                        Files.copy(source, out);
                    }
                    message = "Файл сохранён";
                } catch (Exception e) { message = problem(e); }
                String result = message;
                runOnUiThread(() -> error(result));
            }, "Export").start();
        }
        if (requestCode != PICK || selection == null) return;
        var uris = new LinkedHashSet<Uri>();
        if (data.getData() != null) uris.add(data.getData());
        if (data.getClipData() != null)
            for (int i = 0; i < data.getClipData().getItemCount(); i++)
                uris.add(data.getClipData().getItemAt(i).getUri());
        if (uris.isEmpty()) return;
        var done = selection;
        selection = null;
        run("Открываем файлы", "Готовим копии для просмотра", () -> {
            var files = new ArrayList<Document>();
            for (var uri : uris) {
                if (Thread.interrupted()) throw new InterruptedException();
                files.add(new Document(this, uri, selectingSignature));
            }
            return files;
        }, done, this::failure);
    }

    private void failure(Throwable t) {
        home();
        error(problem(t));
    }

    private void connection() {
        label("Подключение");
        var mode = choice("NFC", "USB", usb);
        mode.setOnCheckedChangeListener((g, id) -> usb = second(g));
    }
    private String connectionHint() {
        return usb ? "Подключите Рутокен по USB и разрешите доступ." :
            "Приложите Рутокен к NFC-антенне телефона и удерживайте до завершения.";
    }
    private void read(Consumer<Rutoken.Details> done) {
        if (!usb) {
            var adapter = android.nfc.NfcAdapter.getDefaultAdapter(this);
            if (adapter == null || !adapter.isEnabled()) { error("Включите NFC или выберите USB."); return; }
        }
        run("Чтение Рутокена", connectionHint(),
            () -> Rutoken.perform(usb, false, Rutoken::read), done, this::failure);
    }
    private String describe(X509CertificateHolder cert) {
        return Cades.owner(cert) + "\nДействует до " + DateFormat.getDateInstance().format(cert.getNotAfter())
            + "\n№ " + cert.getSerialNumber().toString(16).toUpperCase(Locale.ROOT);
    }

    private void review() {
        show("Подписание", this::home);
        for (var doc : docs) {
            var open = viewer(doc.file);
            String line = doc.name + "\n" + android.text.format.Formatter.formatFileSize(this, doc.size);
            if (open == null) note(line);
            else button(line + "  ·  Открыть", false, () -> view(open));
        }
        connection();
        label("Обработка файла");
        var where = choice("На телефоне", "На Рутокене", hardware);
        var detail = text("", 15, false);
        Runnable explain = () -> detail.setText(hardware ?
            "Передача всего файла на Рутокен может занять много времени." :
            "Телефон вычислит хеш. Ключ и операция подписи остаются на Рутокене.");
        explain.run();
        where.setOnCheckedChangeListener((g,id) -> { hardware = second(g); explain.run(); });
        label("Для каждого документа");
        var format = choice("Два файла", "Один файл", attached);
        var hint = text("", 15, false);
        Runnable explainFormat = () -> hint.setText(attached ? "Оригинал внутри .sig" :
            "Оригинал и отдельная подпись .sig");
        explainFormat.run();
        format.setOnCheckedChangeListener((g,id) -> { attached = second(g); explainFormat.run(); });
        button("Прочитать сертификат", true, () -> read(result -> {
            info = result;
            show("Сертификат", this::review);
            if (info.left == 0) { note("PIN заблокирован."); return; }
            if (info.certs.isEmpty()) note("Сертификаты ГОСТ 2012/256 для подписи не найдены.");
            for (var cert : info.certs) {
                if (cert.isValidOn(new Date()))
                    button(describe(cert), false, () -> { selected = cert; confirm(); });
                else note(describe(cert) + "\nСейчас вне срока действия");
            }
        }));
    }
    private void confirm() {
        show("Подтверждение", this::review);
        note(describe(selected));
        label("Файлов для подписания · " + docs.size());
        for (var doc : docs) note(doc.name);
        note((usb ? "USB" : "NFC") + (hardware ? " · Хеш на Рутокене" : " · Хеш на телефоне")
            + (attached ? "\nОригинал внутри .sig" : "\nОтдельная подпись для каждого файла"));
        button("Далее", true, this::pin);
        button("Отмена", false, this::home);
    }

    private void pin() {
        if (info.canUseSavedPin() && vault.contains(info.serial) && SavedPin.available(this)) {
            show("Подтверждение подписи", this::confirm);
            note(Cades.owner(selected) + "\nФайлов для подписания · " + docs.size());
            note("Подтвердите подписание с сохранённым PIN Рутокена.");
            button("Подписать с биометрией", true, () -> authenticate(null));
            button("Ввести PIN вручную", false, this::manualPin);
            button("Отмена", false, this::home);
        } else manualPin();
    }

    private void manualPin() {
        show("PIN Рутокена", this::confirm);
        note(Cades.owner(selected) + "\nОсталось попыток · " + info.left);
        if (info.left == 1) note("Последняя попытка. Ошибка заблокирует PIN.");
        var field = secret("PIN пользователя");
        var remember = new CheckBox(this);
        if (info.identifiable() && !vault.contains(info.serial) && SavedPin.available(this)) {
            remember.setText("Сохранить PIN и использовать биометрию");
            remember.setSaveEnabled(false);
            // Во время генерации ключа форма ещё открыта. Отзыв согласия
            // отменяет запрос, даже если Keystore уже готов показать диалог.
            remember.setOnCheckedChangeListener((v, checked) -> { if (!checked) cancelPrompt(); });
            add(remember);
        }
        Button sign = button("Подписать", true, () -> {
            if (remember.isChecked()) authenticate(field);
            else sign(take(field), false, null);
        });
        whenFilled(sign, field);
        button("Отмена", false, this::home);
        field.requestFocus();
    }

    // Один запрос принадлежит одной открытой форме. Даже если старый диалог
    // завершился после «Назад» или сворачивания, запуск подписи уже невозможен.
    private PinPrompt pending;
    private void cancelPrompt() {
        PinPrompt previous = pending;
        pending = null;
        if (previous != null && previous.dialog != null) previous.dialog.cancelAuthentication();
    }
    @Override void show(String title, Runnable previous) {
        cancelPrompt();
        super.show(title, previous);
    }
    @Override protected void onStop() {
        cancelPrompt();
        super.onStop();
    }

    private void authenticate(EditText entry) {
        if (pending != null) return;
        pending = new PinPrompt(entry);
        pending.start();
    }

    private final class PinPrompt extends BiometricPrompt.AuthenticationCallback {
        final EditText entry;
        final String serial = info.serial;
        BiometricPrompt dialog;
        Cipher prepared;
        PinPrompt(EditText entry) { this.entry = entry; }

        void start() {
            // Генерация ключа может занять время. Байты PIN остаются в
            // защищённом поле до успешного ответа на запрос шифрования.
            worker.execute(() -> {
                try {
                    prepared = vault.prepare(serial, entry != null);
                    runOnUiThread(this::ask);
                } catch (Exception failed) { runOnUiThread(this::unavailable); }
            });
        }

        private void ask() {
            if (pending != this) return;
            if (entry != null && entry.length() == 0) { pending = null; return; }
            dialog = new BiometricPrompt(MainActivity.this, this);
            var prompt = new BiometricPrompt.PromptInfo.Builder()
                    .setTitle(entry == null ? "Подтвердите подписание" : "Сохранить PIN и подписать")
                    .setSubtitle("Рутокен № " + serial + " · Файлов для подписания " + docs.size())
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButtonText("Отмена").build();
            dialog.authenticate(prompt, new BiometricPrompt.CryptoObject(prepared));
        }

        private void unavailable() {
            if (pending != this) return;
            pending = null;
            manualPin();
            note(entry == null ? "Не удалось открыть PIN. Удалите запись в «Мой Рутокен», чтобы сохранить PIN заново."
                               : "Не удалось сохранить PIN. Можно подписать без сохранения.");
        }

        @Override public void onAuthenticationError(int code, CharSequence message) {
            if (pending != this) return;
            pending = null;
            // Отмена диалога не расходует попытку. Переход к ручному вводу
            // всегда требует нового явного нажатия кнопки «Подписать».
            error("Подписание не подтверждено. Повторите проверку или введите PIN вручную.");
        }

        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
            if (pending != this) return;
            var authorized = result.getCryptoObject();
            if (authorized == null || authorized.getCipher() != prepared) { unavailable(); return; }
            byte[] pin = null;
            String encrypted = null;
            try {
                if (entry == null) pin = vault.open(prepared, serial);
                else {
                    pin = take(entry);
                    encrypted = SavedPin.seal(prepared, serial, pin);
                }
            } catch (Exception failed) {
                if (pin != null) Arrays.fill(pin, (byte)0);
                unavailable();
                return;
            }
            pending = null;
            sign(pin, entry == null, encrypted);
        }
    }

    private void sign(byte[] pin, boolean saved, String encrypted) {
        var access = new Rutoken.Access(saved);
        var completed = new ArrayList<Document>();
        run("Подписание", connectionHint(), () -> {
            try {
                var files = new ArrayList<Path>();
                for (var d : docs) files.add(d.file);
                Rutoken.perform(usb, false, token -> {
                    token.sign(info.serial, selected, files, attached, !hardware, pin, access,
                        file -> completed.add(docs.get(completed.size())),
                        message -> update(message + "\n" + connectionHint()));
                    return null;
                });
                return completed;
            } finally {
                Arrays.fill(pin, (byte)0);
                // Сохранение и удаление не вызывают повторный вход. Даже при
                // сбое локальной записи выдаём уже проверенные подписи.
                boolean updated = vault.finish(info.serial, access, encrypted);
                if (!updated) runOnUiThread(() -> error("Не удалось обновить сохранённый PIN."));
                else if (access.saved && access.rejected)
                    runOnUiThread(() -> error("Рутокен отклонил сохранённый PIN. Запись удалена."));
                if (!completed.isEmpty()) {
                    try {
                        Expiry.remember(this, Expiry.fingerprint(selected), selected.getNotAfter().getTime());
                        for (var doc : completed) doc.record(this);
                    } catch (Exception e) { runOnUiThread(() -> error("История сохранена не полностью.")); }
                }
            }
        }, files -> results(files, null), t -> results(completed, t));
    }

    private void results(List<Document> signed, Throwable error) {
        show("Подписано " + signed.size() + " из " + docs.size(), this::home);
        if (error != null) {
            note(problem(error));
            note("Операция остановлена. Повторных запросов к токену не было.");
        }
        if (signed.isEmpty()) return;
        note("Подпись каждого готового файла проверена.");
        if (!attached) button("Отправить комплект", true, () -> send(signed, true));
        button(attached ? "Отправить контейнеры .sig" : "Отправить только .sig", attached,
            () -> send(signed, false));
        for (var doc : signed) {
            Path path = Rutoken.signature(doc.file);
            label(doc.name);
            button("Сохранить .sig", false, () -> save(path));
            if (signed.size() > 1) {
                if (!attached) button("Отправить комплект", false, () -> send(Collections.singletonList(doc), true));
                button("Отправить .sig", false, () -> send(Collections.singletonList(doc), false));
            }
        }
        button("Готово", false, this::home);
        if (Build.VERSION.SDK_INT >= 33 && !getPreferences(0).getBoolean("asked", false)) {
            getPreferences(0).edit().putBoolean("asked", true).apply();
            requestPermissions(new String[]{android.Manifest.permission.POST_NOTIFICATIONS}, 3);
        }
    }

    private void save(Path path) {
        export = path;
        startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, path.getFileName().toString()), SAVE);
    }
    private Uri uri(Path path) { return FileProvider.getUriForFile(this, getPackageName()+".files", path.toFile()); }
    private Intent viewer(Path path) {
        String name = path.getFileName().toString();
        int dot = name.lastIndexOf('.');
        if (dot < 0) return null;
        String mime = android.webkit.MimeTypeMap.getSingleton().getMimeTypeFromExtension(
            name.substring(dot+1).toLowerCase(Locale.ROOT));
        if (mime == null) return null;
        var intent = new Intent(Intent.ACTION_VIEW).setDataAndType(uri(path), mime)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        return intent.resolveActivity(getPackageManager()) == null ? null : intent;
    }
    private void view(Intent intent) {
        try { startActivity(intent); }
        catch (ActivityNotFoundException e) { error("Нет приложения для просмотра."); }
    }
    private void send(List<Document> files, boolean kit) {
        var items = new ArrayList<Uri>();
        for (var doc : files) {
            if (kit) items.add(uri(doc.file));
            items.add(uri(Rutoken.signature(doc.file)));
        }
        Intent intent = new Intent(items.size() == 1 ? Intent.ACTION_SEND : Intent.ACTION_SEND_MULTIPLE);
        intent.setType("application/octet-stream").addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        if (items.size() == 1) intent.putExtra(Intent.EXTRA_STREAM, items.get(0));
        else intent.putParcelableArrayListExtra(Intent.EXTRA_STREAM, items);
        var clip = ClipData.newRawUri("Подпись", items.get(0));
        for (int i=1; i<items.size(); i++) clip.addItem(new ClipData.Item(items.get(i)));
        intent.setClipData(clip);
        view(Intent.createChooser(intent, "Отправить"));
    }

    private void verify(Document sig, Document original) {
        String name = sig.name.substring(0, sig.name.length()-4);
        if (name.isEmpty() || name.equals(".") || name.equals("..")) name = "Вложение";
        Path extracted = sig.file.resolveSibling(name);
        run("Проверка подписи", sig.name,
            () -> Cades.verify(sig.file, original == null ? null : original.file, extracted, null), result -> {
                show("Подпись верна", this::home);
                note("Подпись соответствует файлу и сертификату подписанта.");
                note(describe(result.cert));
                note("Доверие к издателю и отзыв сертификата не проверялись.");
                if (result.attached) {
                    note("Имя вложения определено по имени контейнера.");
                    button("Сохранить вложение", true, () -> save(extracted));
                }
            }, error -> {
                if (error instanceof Cades.NeedOriginal) {
                    show("Отдельная подпись", this::home);
                    note(sig.name + "\nВыберите исходный файл для проверки.");
                    button("Выбрать оригинал", true, () -> choose(false, false, files -> verify(sig, files.get(0))));
                } else {
                    show("Подпись не подтверждена", this::home);
                    note("Файл отличается, подпись повреждена или её формат не поддерживается. Поддерживается CAdES-BES с одним подписантом ГОСТ 2012/256.");
                }
            });
    }

    private void device() {
        show("Мой Рутокен", this::home);
        connection();
        button("Прочитать сведения", true, () -> read(this::details));
        var serials = vault.serials();
        if (!serials.isEmpty()) label("Сохранённые PIN");
        for (String serial : serials) {
            button("Удалить PIN · № " + serial, false, () ->
                run("Удаление PIN", "Рутокен не нужен", () -> vault.forget(serial), removed -> {
                    device();
                    if (!removed) error("Не удалось удалить сохранённый PIN.");
                }, t -> { device(); error(problem(t)); }));
        }
        label("Использованные сертификаты");
        note("Напоминания за месяц, за 14, 7 и 3 дня и в последний день около 10:00. Android может задержать доставку.");
        if (!getSystemService(android.app.NotificationManager.class).areNotificationsEnabled())
            button("Настроить уведомления", false, () -> view(new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, getPackageName())));
        var saved = Expiry.entries(this).getAll();
        if (saved.isEmpty()) note("После подписания здесь появятся сроки сертификатов.");
        for (var entry : saved.entrySet()) {
            String id = entry.getKey();
            note(id.substring(0,8) + " · до " + DateFormat.getDateInstance().format(new Date((Long)entry.getValue())));
            button("Удалить и отключить напоминания", false, () -> { Expiry.remove(this, id); device(); });
        }
    }
    private void details(Rutoken.Details token) {
        show("Сведения", this::device);
        label(token.model);
        note("№ " + token.serial + "\nПопыток PIN · " + token.left + " из " + token.total);
        if (token.canChange && token.left > 0) button("Сменить PIN пользователя", true, () -> change(token));
        for (var cert : token.certs) note(describe(cert));
    }
    private void change(Rutoken.Details token) {
        show("Смена PIN", this::device);
        note("Для цифр и латинских букв длина от " + token.min + " до " + token.max +
            " символов. Дополнительные правила задаёт сам Рутокен.");
        if (vault.contains(token.serial)) note("Перед сменой PIN сохранённая копия будет удалена с телефона.");
        var old = secret("Текущий PIN");
        var next = secret("Новый PIN");
        var again = secret("Повторите новый PIN");
        var go = button("Изменить PIN", true, () -> {
            if (!TextUtils.equals(next.getText(), again.getText())) { error("PIN не совпадают."); return; }
            again.getText().clear();
            byte[] current = take(old), future = take(next);
            run("Смена PIN", connectionHint(), () -> {
                try {
                    if (!vault.forget(token.serial)) throw new Rutoken.Problem("Не удалось удалить сохранённый PIN. Команда смены не отправлена.");
                    return Rutoken.perform(usb, true, t -> { t.changePin(token.serial, current, future); return true; });
                } finally {
                    Arrays.fill(current, (byte)0);
                    Arrays.fill(future, (byte)0);
                }
            }, ok -> { device(); error("PIN изменён."); }, t -> {
                show("Смена PIN не подтверждена", this::device);
                note(problem(t));
                note("Если связь прервалась при записи, PIN мог измениться. Не подбирайте код.");
            });
        });
        whenFilled(go, old, next, again);
    }

    private void history() {
        show("История", this::home);
        var rows = new ArrayList<JSONObject>();
        for (var value : Document.history(this).getAll().values()) {
            try { rows.add(new JSONObject((String)value)); }
            catch (org.json.JSONException ignored) {}
        }
        if (rows.isEmpty()) { note("Здесь появятся подписанные документы."); return; }
        rows.sort((a,b) -> Long.compare(b.optLong("time"), a.optLong("time")));
        for (var row : rows) {
            String when = DateFormat.getDateTimeInstance().format(new Date(row.optLong("time")));
            button(row.optString("name") + "\n" + when, false, () ->
                run("Сверка с историей", row.optString("name"),
                    () -> new Document(this, Uri.parse(row.getString("uri")), false), doc -> {
                        show(doc.hash.equals(row.optString("hash")) ? "Файл совпадает" : "Файл изменился", this::history);
                        note(doc.name + "\nДата подписания · " + when);
                        Intent open = viewer(doc.file);
                        if (open != null) button("Открыть текущую версию", true, () -> view(open));
                    }, t -> { history(); error("Файл больше недоступен."); }));
        }
        button("Очистить историю", false, () -> { Document.clearHistory(this); history(); });
    }
}
