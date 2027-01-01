package ru.ravelin_ai.ecptoken;

import android.content.res.ColorStateList;
import android.graphics.*;
import android.graphics.drawable.GradientDrawable;
import android.os.*;
import android.text.*;
import android.view.*;
import android.widget.*;
import androidx.activity.*;
import androidx.core.view.*;
import java.util.concurrent.*;
import java.util.function.*;

/** Небольшой набор элементов для одноколоночной навигации. Выбор действий
 * отделён от нативных вызовов. Ни один вызов SDK не выполняется из onClick. */
abstract class Screen extends androidx.fragment.app.FragmentActivity {
    private static final int PAPER = 0xfff5f6f8, INK = 0xff191923, GOLD = 0xffffbb18;
    static final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout content;
    private TextView status;
    private Runnable back;
    private volatile Thread active;
    private volatile boolean cancelled;
    private boolean busy;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getOnBackPressedDispatcher().addCallback(this, new OnBackPressedCallback(true) {
            @Override public void handleOnBackPressed() {
                if (busy) cancel();
                else if (back != null) back.run();
                else finish();
            }
        });
    }

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }
    private GradientDrawable shape(int color) {
        var shape = new GradientDrawable();
        shape.setColor(color);
        shape.setCornerRadius(dp(18));
        return shape;
    }
    void show(String title, Runnable previous) {
        back = previous;
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        var scroll = new ScrollView(this);
        scroll.setBackgroundColor(PAPER);
        ViewCompat.setOnApplyWindowInsetsListener(scroll, (v, insets) -> {
            var gap = insets.getInsets(WindowInsetsCompat.Type.systemBars() | WindowInsetsCompat.Type.ime()
                | WindowInsetsCompat.Type.displayCutout());
            v.setPadding(gap.left, gap.top, gap.right, gap.bottom);
            return insets;
        });
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20),dp(12),dp(20),dp(30));
        scroll.addView(content);
        setContentView(scroll);
        // На первом экране Android 15 создаёт DecorView при установке содержимого.
        // До этого вызова системный контроллер строки состояния обращается к пустому окну.
        WindowCompat.getInsetsController(getWindow(), scroll).setAppearanceLightStatusBars(true);
        if (previous != null) {
            var nav = text("‹   Назад", 17, true);
            nav.setMinHeight(dp(48));
            nav.setGravity(Gravity.CENTER_VERTICAL);
            nav.setOnClickListener(v -> previous.run());
        }
        text(title, 32, true);
    }
    <T extends View> T add(T view) {
        var params = new LinearLayout.LayoutParams(-1, -2);
        params.topMargin = dp(12);
        content.addView(view, params);
        return view;
    }
    TextView text(String value, int size, boolean bold) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setLineSpacing(0, 1.12f);
        t.setTextColor(bold ? INK : 0xff525c6b);
        t.setTypeface(Typeface.DEFAULT, bold ? Typeface.BOLD : Typeface.NORMAL);
        return add(t);
    }
    void note(String value) { text(value, 16, false); }
    void label(String value) { text(value, 20, true); }
    Button button(String value, boolean primary, Runnable click) {
        Button b = new Button(this);
        b.setText(value);
        b.setTextColor(INK);
        b.setTextSize(17);
        b.setAllCaps(false);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setMinHeight(dp(58));
        b.setPadding(dp(14),dp(15),dp(14),dp(15));
        b.setBackground(new android.graphics.drawable.RippleDrawable(
            ColorStateList.valueOf(0x22000000), shape(primary ? GOLD : Color.WHITE), null));
        b.setElevation(0);
        b.setStateListAnimator(null);
        b.setOnClickListener(v -> click.run());
        return add(b);
    }
    RadioGroup choice(String first, String second, boolean isSecond) {
        var group = new RadioGroup(this);
        group.setOrientation(LinearLayout.HORIZONTAL);
        group.setBackground(shape(Color.WHITE));
        for (String option : new String[]{first, second}) {
            var item = new RadioButton(this);
            item.setId(View.generateViewId());
            item.setText(option);
            item.setTextSize(15);
            item.setTextColor(INK);
            item.setMinHeight(dp(52));
            item.setButtonTintList(ColorStateList.valueOf(0xff9a5c00));
            group.addView(item, new RadioGroup.LayoutParams(0,-2,1));
        }
        group.check(group.getChildAt(isSecond ? 1 : 0).getId());
        return add(group);
    }
    boolean second(RadioGroup group) { return group.getCheckedRadioButtonId() == group.getChildAt(1).getId(); }

    EditText secret(String hint) {
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        var e = new EditText(this);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD |
            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        e.setSingleLine();
        e.setSaveEnabled(false);
        e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        e.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        e.setHint(hint);
        e.setTextColor(INK);
        e.setMinHeight(dp(56));
        return add(e);
    }
    static byte[] take(EditText e) {
        Editable input = e.getText();
        var buffer = java.nio.charset.StandardCharsets.UTF_8.encode(java.nio.CharBuffer.wrap(input));
        byte[] value = new byte[buffer.remaining()];
        buffer.get(value);
        if (buffer.hasArray()) java.util.Arrays.fill(buffer.array(), (byte)0);
        input.clear();
        return value;
    }
    void whenFilled(Button b, EditText... fields) {
        TextWatcher listener = new TextWatcher() {
            public void beforeTextChanged(CharSequence s,int start,int count,int after) {}
            public void onTextChanged(CharSequence s,int start,int before,int count) {}
            public void afterTextChanged(Editable s) {
                boolean ready = true;
                for (var field : fields) if (field.length() == 0) ready = false;
                b.setEnabled(ready);
                b.setAlpha(ready ? 1f : .45f);
            }
        };
        for (var field : fields) field.addTextChangedListener(listener);
        listener.afterTextChanged(null);
    }

    void update(String message) {
        runOnUiThread(() -> { if (busy && !cancelled) status.setText(message); });
    }
    private synchronized void cancel() {
        cancelled = true;
        if (active != null) active.interrupt();
        status.setText("Завершаем текущую операцию…");
    }
    @Override protected void onDestroy() {
        if (busy) cancel();
        super.onDestroy();
    }
    void error(String reason) { Toast.makeText(this, reason, Toast.LENGTH_LONG).show(); }
    static String problem(Throwable error) {
        if (error instanceof Rutoken.Problem) return error.getMessage();
        if (error instanceof InterruptedException) return "Операция остановлена.";
        if (error instanceof LinkageError) return "Не удалось загрузить библиотеку Рутокена.";
        if (error instanceof java.io.IOException || error instanceof SecurityException)
            return "Проверьте доступ к файлу и свободное место.";
        return "Не удалось выполнить операцию.";
    }
    <T> void run(String title, String hint, Callable<T> operation, Consumer<T> done, Consumer<Throwable> fail) {
        if (busy) return;
        busy = true;
        cancelled = false;
        show(title, null);
        status = text(hint, 17, false);
        add(new ProgressBar(this));
        button("Остановить", false, this::cancel);
        worker.execute(() -> {
            synchronized (this) {
                active = Thread.currentThread();
                if (cancelled) active.interrupt();
            }
            Runnable callback;
            try {
                T value = operation.call();
                callback = () -> done.accept(value);
            } catch (Exception | LinkageError e) {
                callback = () -> fail.accept(e);
            } finally {
                synchronized (this) {
                    active = null;
                    Thread.interrupted();
                }
            }
            Runnable finish = callback;
            runOnUiThread(() -> {
                busy = false;
                if (!isDestroyed() && !isFinishing()) finish.run();
            });
        });
    }
}
