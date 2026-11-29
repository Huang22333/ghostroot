package com.ghostroot;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.TextUtils;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import rikka.shizuku.Shizuku;

/**
 * GhostRoot —— 小米15 / HyperOS 4（CVE-2026-98260）临时 root。
 *
 * v1.3 的三处关键修正：
 *  1. khleak 用 setsid 脱离 App 生命周期（TaskRunner），App 只读文件 ——
 *     之前挂在 Shizuku remoteProcess 上，杀 App 会连带杀 khleak → panic。
 *  2. 成败判定看 khleak 的判据行（已变 Permissive / 目标已被修改），
 *     不再只看退出码（ShizukuRemoteProcess 的 exitValue 行为不守规范，曾整片误报失败）。
 *  3. 日志区改成能自己吞手势的内层滚动视图，外层页面不再抢拖动。
 *
 * v1.8 界面精简 + 日志落盘：
 *  1. 步骤卡只留两个入口（一键 Root / 探测），其余单步入口删掉，功能并入自动流程。
 *  2. 日志双写：屏内 LogPanel（内存态，重启即丢）+ 落盘文件（实时追加，扛 panic）。
 *     落盘在主线程之外的单线程队列里做，写失败立刻静默关闭，不影响提权。
 */
public class MainActivity extends Activity {

    private static final String KMI_DEFAULT = "android15-6.6";
    private static final String[] KMI_CHOICES = {
            "android15-6.6", "android15-6.1", "android14-6.1", "android14-5.15"};
    private static final int REQ_CODE = 1001;

    /** 落盘日志：单文件上限 2MB，超了就滚动成 .partN，最多留 2 份旧文件 */
    private static final long LIVE_MAX_BYTES = 2L * 1024 * 1024;
    private static final int LIVE_MAX_PARTS = 2;
    /** 每写 N 行强制 fsync 一次（每行都 sync 太慢，会拖慢刷日志） */
    private static final int LIVE_SYNC_EVERY = 10;
    /** 最短 fsync 间隔，避免短时间爆量时 sync 次数过多 */
    private static final long LIVE_SYNC_MS = 500;

    private static final int C_TEXT     = 0xFF17181C;
    private static final int C_TEXT_SUB = 0xFF8A8D95;
    private static final int C_ORANGE   = 0xFFF5A623;
    private static final int C_GREEN    = 0xFF2FAE5E;
    private static final int C_BLUE     = 0xFF3B82F6;
    private static final int C_LOG_CMD  = 0xFF1A73E8;
    private static final int C_LOG_ERR  = 0xFFD93025;
    private static final int C_LOG_OK   = 0xFF188038;
    private static final int C_LOG_TXT  = 0xFF3C4043;

    private enum State { WARN, RUN, OK, BAD }

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final StringBuilder logBuf = new StringBuilder();

    private ShizukuBridge shizuku;
    private TaskRunner runner;
    private String khleakPath;
    private String kmi = KMI_DEFAULT;
    private boolean autoRetry = true;
    private boolean autoClean = true;
    private volatile boolean busy = false;
    private volatile boolean selfLocked = false;
    private volatile boolean envChecked = false;   // 自动环境自检只跑一次
    private String lockedReason = "";

    // ── 可调参数（持久化，用于适配不同机型）──
    private static final String PFX = "gr_";
    private int pSelAttempts = 2;      // plant --target selinux --attempts
    private int pCredAttempts = 4;     // plant --target cred --attempts
    private boolean pSweep = true;     // --sweep 自动扫相位
    private boolean pSafeMode = false; // --safe 不武装 timer（结构上不会自锁）
    private int pCredRetryRounds = 3;  // 自动重跑轮数
    private String pExtra = "";        // 追加的原始参数（高级）

    private TextView bannerTitle, bannerDesc;
    private ImageView bannerIcon;
    private LinearLayout banner;
    private TextView shizukuVal, deviceVal, socVal, kernelVal, kmiVal;
    private TextView primaryBtn;
    private TextView liveVal;
    private Switch retrySwitch, cleanSwitch, phaseSwitch, safeSwitch;
    private LogPanel logPanel;

    // ── 落盘日志（独立线程，绝不阻塞主流程）──
    private ExecutorService diskExec;
    private ScheduledExecutorService diskTimer;
    private File liveDir;                 // 落盘目录（优先 /sdcard）
    private File liveBase;                // 本批日志的主文件，滚动后的基准名
    private final AtomicInteger livePart = new AtomicInteger(0);
    private final Object liveLock = new Object();
    private volatile FileOutputStream liveOut;   // 只在 diskExec 线程里改
    private volatile boolean liveOn = false;     // 当前是否在写
    private volatile boolean liveDead = false;   // 已放弃写盘（不再重试）
    private long liveBytes = 0;                  // 当前文件已写字节数
    private int liveLines = 0;                   // 已落笔行数（只在 diskExec 线程里改）
    private String liveAt = "—";                 // 屏内显示用

    private final Shizuku.OnBinderReceivedListener binderRecv = () -> {
        log("Shizuku binder 已连接");
        ensurePermission();
    };
    private final Shizuku.OnRequestPermissionResultListener permResult = (code, grant) -> {
        log(grant == android.content.pm.PackageManager.PERMISSION_GRANTED ? "已授权" : "授权被拒");
        refreshEnv();
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        loadPrefs();
        setContentView(buildUi());
        shizuku = new ShizukuBridge(this);
        runner = new TaskRunner(shizuku, tasksDir());
        khleakPath = new File(getApplicationInfo().nativeLibraryDir, "libkhleak.so").getAbsolutePath();

        Shizuku.addBinderReceivedListenerSticky(binderRecv);
        Shizuku.addRequestPermissionResultListener(permResult);

        startLiveLog();

        log("GhostRoot v1.10 · CVE-2026-98260");
        if (selfLocked) {
            log("");
            log("！！上次运行已熔断（" + lockedReason + "）");
            log("   请先长按电源键硬重启手机，再使用本工具");
            setStatus(State.BAD, "已熔断，需硬重启", lockedReason);
        }
        log("载荷 " + khleakPath);
        refreshEnv();
        // 检查环境不再是按钮：启动后自动跑一次（等首帧画完，别挡启动）。
        // 此刻若 Shizuku 还没连上，checkEnv 会跳过；5s 后再补一次，
        // 覆盖「用户刚点允许授权」的情形。
        ui.postDelayed(this::checkEnv, 600);
        ui.postDelayed(this::checkEnv, 5000);
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeBinderReceivedListener(binderRecv);
        Shizuku.removeRequestPermissionResultListener(permResult);
        // 注意：这里【不】终止 khleak —— 它跑在独立会话里，
        // 强行杀会 panic（见 ShizukuBridge 注释）。
        stopLiveLog();
        super.onDestroy();
    }

    private void loadPrefs() {
        android.content.SharedPreferences sp = getSharedPreferences("gr", MODE_PRIVATE);
        pSelAttempts = sp.getInt(PFX + "sel_attempts", 2);
        pCredAttempts = sp.getInt(PFX + "cred_attempts", 4);
        pSweep = sp.getBoolean(PFX + "sweep", true);
        pSafeMode = sp.getBoolean(PFX + "safe", false);
        selfLocked = sp.getBoolean(PFX + "locked", false);
        lockedReason = sp.getString(PFX + "locked_reason", "");
        pCredRetryRounds = sp.getInt(PFX + "retry_rounds", 3);
        pExtra = sp.getString(PFX + "extra", "");
    }

    private void savePrefs() {
        getSharedPreferences("gr", MODE_PRIVATE).edit()
                .putInt(PFX + "sel_attempts", pSelAttempts)
                .putInt(PFX + "cred_attempts", pCredAttempts)
                .putBoolean(PFX + "sweep", pSweep)
                .putBoolean(PFX + "safe", pSafeMode)
                .putInt(PFX + "retry_rounds", pCredRetryRounds)
                .putString(PFX + "extra", pExtra)
                .putBoolean(PFX + "locked", selfLocked)
                .putString(PFX + "locked_reason", lockedReason)
                .apply();
    }

    /** khleak root 一条命令 + 可调参数 */
    private String[] rootCmd() {
        java.util.List<String> list = new java.util.ArrayList<>();
        list.add(khleakPath);
        list.add("root");
        list.add("--len");
        list.add("8000");
        // 让「高级设置」里的轮数真正生效（文档实测：attempts 加大是唯一有效的失败补救）
        list.add("--attempts");
        list.add(String.valueOf(Math.max(1, pCredAttempts)));
        list.add("--selinux-attempts");
        list.add(String.valueOf(Math.max(1, pSelAttempts)));
        // ★ 必须 --daemon（不 exec sh，改为拉起常驻 rootd）
        //   只给 --spawn-rootd 不够：root 子命令默认走「进入 root shell」路径，
        //   提权成功后进程变成 root shell 而不是常驻 khleak-rootd，
        //   后续 pidof khleak-rootd 查不到 → 加载 KernelSU 失败。
        list.add("--daemon");
        if (pSweep) list.add("--sweep");
        if (pSafeMode) list.add("--safe");
        for (String a : pExtra.trim().split("\\s+")) {
            if (!a.isEmpty()) list.add(a);
        }
        return list.toArray(new String[0]);
    }

    private File tasksDir() {
        File base = getExternalFilesDir(null);
        if (base == null) base = getFilesDir();
        File d = new File(base, "tasks");
        if (!d.exists()) d.mkdirs();
        return d;
    }

    // ══════════════════════ UI ══════════════════════

    private View buildUi() {
        ScrollView page = new ScrollView(this);
        page.setFillViewport(true);
        page.setBackgroundColor(Color.parseColor("#F2F2F4"));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(20), dp(28), dp(20), dp(28));
        page.addView(root);

        TextView title = new TextView(this);
        title.setText("GhostRoot");
        title.setTextSize(33);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(C_TEXT);
        title.setLetterSpacing(-0.02f);
        root.addView(title);

        TextView sub = new TextView(this);
        sub.setText("CVE-2026-98260 · 临时 Root · 重启即失效");
        sub.setTextSize(12);
        sub.setTextColor(C_TEXT_SUB);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        slp.setMargins(2, dp(2), 0, dp(18));
        root.addView(sub, slp);

        root.addView(buildBanner());
        gap(root, 10);

        LinearLayout info = card(root);
        deviceVal = infoRow(info, "设备", Build.MODEL, false);
        String soc = (Build.SOC_MANUFACTURER + " " + Build.SOC_MODEL).trim();
        socVal = infoRow(info, "芯片", soc.isEmpty() ? Build.BOARD : soc, false);
        kernelVal = infoRow(info, "内核", System.getProperty("os.version", ""), true);
        gap(root, 10);

        LinearLayout env = card(root);
        shizukuVal = infoRow(env, "Shizuku 通道", "检测中…", true);
        kmiVal = infoRow(env, "KMI 目标", kmi, true);
        kmiVal.setTextColor(C_TEXT);
        kmiVal.setOnClickListener(v -> cycleKmi());
        retrySwitch = toggleRow(env, "竞态自动重试",
                "只在窗口没开过时才自动重跑", autoRetry);
        cleanSwitch = toggleRow(env, "完成后自动清理",
                "清探针、rootd 残留与临时文件", autoClean);
        gap(root, 14);

        // ── 主入口：一键 Root（唯一核心动作，做最大一块）──
        primaryBtn = new TextView(this);
        primaryBtn.setText("一键 Root");
        primaryBtn.setTextSize(19);
        primaryBtn.setTypeface(Typeface.DEFAULT_BOLD);
        primaryBtn.setTextColor(Color.WHITE);
        primaryBtn.setGravity(Gravity.CENTER);
        primaryBtn.setLetterSpacing(0.01f);
        primaryBtn.setBackground(resDrawable("bg_btn_primary"));
        primaryBtn.setPadding(0, dp(24), 0, dp(24));
        primaryBtn.setOnClickListener(v -> runAll());
        root.addView(primaryBtn, matchWrap());

        TextView primaryHint = new TextView(this);
        primaryHint.setText("提权 → 加载 KernelSU → 验证 → 清理，一条命令跑完");
        primaryHint.setTextSize(11);
        primaryHint.setTextColor(C_TEXT_SUB);
        primaryHint.setGravity(Gravity.CENTER);
        primaryHint.setPadding(0, dp(8), 0, 0);
        root.addView(primaryHint, matchWrap());
        gap(root, 12);

        LinearLayout actions = card(root);
        stepRow(actions, "探测（零风险）", "khleak task · 只读，进程与 slide 校验",
                this::runProbe);
        stepRow(actions, "补救：只拉起 KernelSU",
                "rootd 还活着时不必重跑 root，直接补加载 ksud",
                this::rescueKsu);
        gap(root, 12);

        root.addView(buildAdvancedCard(), matchWrap());
        gap(root, 12);

        root.addView(buildLogCard(), matchWrap());

        TextView foot = new TextView(this);
        foot.setText("GhostRoot v1.10 · 不改分区 · 重启后失效");
        foot.setTextSize(10);
        foot.setTextColor(C_TEXT_SUB);
        foot.setGravity(Gravity.CENTER);
        foot.setPadding(0, dp(14), 0, 0);
        root.addView(foot, matchWrap());

        return page;
    }

    /** 高级设置：可调参数，用于适配不同机型/内核差异 */
    private View buildAdvancedCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(resDrawable("bg_card"));
        card.setPadding(dp(20), dp(6), dp(20), dp(10));

        // 标题行（点击折叠）
        LinearLayout titleRow = new LinearLayout(this);
        titleRow.setOrientation(LinearLayout.HORIZONTAL);
        titleRow.setGravity(Gravity.CENTER_VERTICAL);
        titleRow.setPadding(0, dp(14), 0, dp(12));
        TextView t = new TextView(this);
        titleStyle(t);
        t.setText("高级设置");
        titleRow.addView(t, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView hint = new TextView(this);
        hint.setText("点开");
        hint.setTextSize(12);
        hint.setTextColor(C_TEXT_SUB);
        titleRow.addView(hint);
        card.addView(titleRow, matchWrap());
        divider(card);

        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setVisibility(View.GONE);

        numRow(body, "SELinux 尝试轮数", String.valueOf(pSelAttempts), v -> {
            pSelAttempts = v; savePrefs();
        });
        numRow(body, "提权尝试轮数", String.valueOf(pCredAttempts), v -> {
            pCredAttempts = v; savePrefs();
        });
        numRow(body, "自动重跑轮数", String.valueOf(pCredRetryRounds), v -> {
            pCredRetryRounds = v; savePrefs();
        });
        phaseSwitch = toggleRow(body, "自动扫相位 --sweep",
                "抢页总是 MISS 时打开（默认开）", pSweep);
        phaseSwitch.setOnCheckedChangeListener((v, c) -> { pSweep = c; savePrefs(); });
        safeSwitch = toggleRow(body, "安全模式 --safe",
                "不武装 timer，结构上不会自锁；但看不到真实 del/tq", pSafeMode);
        safeSwitch.setOnCheckedChangeListener((v, c) -> { pSafeMode = c; savePrefs(); });
        textRow(body, "追加参数", pExtra, "如 --phase 7 --len 8000", v -> {
            pExtra = v; savePrefs();
        });

        TextView note = new TextView(this);
        note.setText("提示：--lockers 超过 3、连续多核 mprotect 超 90 秒会触发 watchdog 死机，不要乱加。");
        note.setTextSize(11);
        note.setTextColor(C_TEXT_SUB);
        note.setPadding(0, dp(10), 0, dp(8));
        body.addView(note);

        card.addView(body, matchWrap());

        titleRow.setOnClickListener(v -> {
            boolean show = body.getVisibility() != View.VISIBLE;
            body.setVisibility(show ? View.VISIBLE : View.GONE);
            hint.setText(show ? "收起" : "点开");
        });
        return card;
    }

    /** 数字输入行 */
    private void numRow(LinearLayout parent, String label, String value, IntSetter setter) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(10), 0, dp(10));

        TextView t = new TextView(this);
        titleStyle(t);
        t.setText(label);
        row.addView(t, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        android.widget.EditText et = new android.widget.EditText(this);
        et.setText(value);
        et.setTextSize(14);
        et.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        et.setGravity(Gravity.END);
        et.setBackground(null);
        et.setPadding(dp(8), dp(4), dp(8), dp(4));
        et.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence c, int a, int b, int d) {}
            public void onTextChanged(CharSequence c, int a, int b, int d) {}
            public void afterTextChanged(android.text.Editable e) {
                try { setter.set(Integer.parseInt(e.toString().trim())); } catch (Throwable ignored) {}
            }
        });
        row.addView(et, new LinearLayout.LayoutParams(dp(72), ViewGroup.LayoutParams.WRAP_CONTENT));
        parent.addView(row, matchWrap());
        divider(parent);
    }

    /** 文本输入行 */
    private void textRow(LinearLayout parent, String label, String value, String hint, StrSetter setter) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setPadding(0, dp(10), 0, dp(10));

        TextView t = new TextView(this);
        titleStyle(t);
        t.setText(label);
        row.addView(t);

        android.widget.EditText et = new android.widget.EditText(this);
        et.setText(value);
        et.setHint(hint);
        et.setTextSize(13);
        et.setSingleLine();
        et.setBackground(null);
        et.setPadding(0, dp(6), 0, dp(4));
        et.addTextChangedListener(new android.text.TextWatcher() {
            public void beforeTextChanged(CharSequence c, int a, int b, int d) {}
            public void onTextChanged(CharSequence c, int a, int b, int d) {}
            public void afterTextChanged(android.text.Editable e) {
                setter.set(e.toString().trim());
            }
        });
        row.addView(et, matchWrap());
        parent.addView(row, matchWrap());
        divider(parent);
    }

    private interface IntSetter { void set(int v); }
    private interface StrSetter { void set(String v); }

    private View buildLogCard() {
        LinearLayout logCard = new LinearLayout(this);
        logCard.setOrientation(LinearLayout.VERTICAL);
        logCard.setBackground(resDrawable("bg_card"));
        logCard.setPadding(dp(20), dp(14), dp(20), dp(18));

        LinearLayout head = new LinearLayout(this);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        TextView t = new TextView(this);
        titleStyle(t);
        t.setText("日志");
        head.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        head.addView(logBtn("复制", this::copyLog), sideBtnLp(0));
        head.addView(logBtn("导出", this::exportLog), sideBtnLp(dp(6)));
        head.addView(logBtn("删落盘", this::purgeLiveLog), sideBtnLp(dp(6)));
        logCard.addView(head, matchWrap());

        liveVal = new TextView(this);
        liveVal.setTextSize(10.5f);
        liveVal.setTextColor(C_TEXT_SUB);
        liveVal.setText("落盘 " + liveAt);
        LinearLayout.LayoutParams lvlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lvlp.setMargins(0, dp(6), 0, 0);
        logCard.addView(liveVal, lvlp);
        gap(logCard, 10);

        logPanel = new LogPanel(this);
        logCard.addView(logPanel, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(340)));
        return logCard;
    }

    /** 日志卡右上角的小按钮：一行要放三个，比正文按钮更紧凑 */
    private TextView logBtn(String text, Runnable action) {
        TextView b = new TextView(this);
        b.setText(text);
        b.setTextSize(12f);
        b.setTextColor(C_TEXT);
        b.setBackground(resDrawable("bg_btn_soft"));
        b.setPadding(dp(12), dp(7), dp(12), dp(7));
        b.setOnClickListener(v -> action.run());
        return b;
    }

    /**
     * 日志面板：自己管手势和偏移，不用嵌套 ScrollView。
     *
     * 为什么不用 ScrollView：外层页面已经是 ScrollView，内层再套一个时
     * 内容高度受外层测量约束钳制，滚动范围会被算成 0 —— 表现就是
     * 「拖不动、滚动条消失、永远停在最顶端」。
     * 自己 measure 内容（UNSPECIFIED）再手动平移，行为确定。
     */
    private class LogPanel extends FrameLayout {
        private static final int MAX_LINES = 1500;

        private final LinearLayout content;
        private final View bar;
        private int offset;           // 内容上移量
        private int contentH;         // 内容总高
        private final int slop;
        private float downY, lastY;
        private boolean follow = true; // 是否跟随到底部

        LogPanel(android.content.Context ctx) {
            super(ctx);
            setClipChildren(true);
            setClipToPadding(true);
            slop = android.view.ViewConfiguration.get(ctx).getScaledTouchSlop();

            content = new LinearLayout(ctx);
            content.setOrientation(LinearLayout.VERTICAL);
            content.setBackgroundColor(0xFFF6F6F8);
            content.setPadding(dp(14), dp(12), dp(14), dp(12));
            addView(content, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

            bar = new View(ctx);
            bar.setBackgroundColor(0x33000000);
            addView(bar, new FrameLayout.LayoutParams(dp(3), dp(24)));
        }

        void addLine(CharSequence line) {
            TextView tv = new TextView(getContext());
            tv.setTextSize(11f);
            tv.setTypeface(Typeface.MONOSPACE);
            tv.setTextColor(C_LOG_TXT);
            tv.setText(line);
            tv.setLineSpacing(0, 1.15f);
            content.addView(tv);
            if (content.getChildCount() > MAX_LINES) content.removeViewAt(0);
            requestLayout();
            // 内容变高后若在底部附近，保持贴底
            post(() -> {
                if (follow) scrollToBottom();
                else clampAndApply();
            });
        }

        void scrollToBottom() {
            offset = Math.max(0, contentH - getHeight());
            follow = true;
            applyOffset();
        }

        private void clampAndApply() {
            int max = Math.max(0, contentH - getHeight());
            offset = Math.max(0, Math.min(offset, max));
            follow = offset >= max - dp(4);
            applyOffset();
        }

        private void applyOffset() {
            content.layout(0, -offset, getWidth(), -offset + contentH);
            updateBar();
        }

        private void updateBar() {
            int h = getHeight();
            int max = Math.max(0, contentH - h);
            if (max <= 0 || h <= 0) {
                bar.setVisibility(GONE);
                return;
            }
            bar.setVisibility(VISIBLE);
            int barH = Math.max(dp(24), (int) ((float) h * h / contentH));
            int top = (int) ((float) (h - barH) * offset / max);
            bar.layout(getWidth() - dp(3), top, getWidth(), top + barH);
        }

        @Override
        protected void onMeasure(int wSpec, int hSpec) {
            int w = MeasureSpec.getSize(wSpec);
            int h = MeasureSpec.getSize(hSpec);
            // 关键：用 UNSPECIFIED 量内容，否则会被面板高度钳住
            content.measure(MeasureSpec.makeMeasureSpec(w, MeasureSpec.EXACTLY),
                    MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED));
            contentH = content.getMeasuredHeight();
            setMeasuredDimension(w, h);
        }

        @Override
        protected void onLayout(boolean changed, int l, int t, int r, int b) {
            int h = b - t;
            int max = Math.max(0, contentH - h);
            if (follow) offset = max;
            offset = Math.max(0, Math.min(offset, max));
            applyOffset();
        }

        @Override
        public boolean onTouchEvent(MotionEvent ev) {
            switch (ev.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    downY = lastY = ev.getY();
                    getParent().requestDisallowInterceptTouchEvent(true);
                    return true;
                case MotionEvent.ACTION_MOVE:
                    if (Math.abs(ev.getY() - downY) > slop) {
                        offset += (int) (lastY - ev.getY());
                        lastY = ev.getY();
                        int max = Math.max(0, contentH - getHeight());
                        offset = Math.max(0, Math.min(offset, max));
                        follow = offset >= max - dp(4);
                        applyOffset();
                    }
                    return true;
                case MotionEvent.ACTION_UP:
                case MotionEvent.ACTION_CANCEL:
                    getParent().requestDisallowInterceptTouchEvent(false);
                    return true;
            }
            return true;
        }
    }

    private View buildBanner() {
        banner = new LinearLayout(this);
        banner.setOrientation(LinearLayout.HORIZONTAL);
        banner.setGravity(Gravity.CENTER_VERTICAL);
        banner.setBackground(resDrawable("bg_banner_warn"));
        banner.setPadding(dp(22), dp(18), dp(14), dp(18));

        LinearLayout left = new LinearLayout(this);
        left.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        bannerTitle = new TextView(this);
        titleStyle(bannerTitle);
        bannerTitle.setTextSize(21);
        bannerTitle.setText("检测中…");
        bannerDesc = new TextView(this);
        bannerDesc.setTextSize(13);
        bannerDesc.setTextColor(C_TEXT_SUB);
        bannerDesc.setMaxLines(2);
        left.addView(bannerTitle);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        dlp.setMargins(0, dp(4), 0, 0);
        left.addView(bannerDesc, dlp);
        banner.addView(left, llp);

        bannerIcon = new ImageView(this);
        bannerIcon.setImageResource(R.drawable.ic_status_warn);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(dp(78), dp(78));
        ilp.leftMargin = dp(10);
        banner.addView(bannerIcon, ilp);
        return banner;
    }

    // ══════════════════════ UI 工具 ══════════════════════

    private LinearLayout card(LinearLayout parent) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(resDrawable("bg_card"));
        c.setPadding(dp(20), dp(6), dp(20), dp(6));
        parent.addView(c, matchWrap());
        return c;
    }

    private TextView infoRow(LinearLayout parent, String label, String value, boolean wrap) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(13), 0, dp(13));

        TextView t = new TextView(this);
        titleStyle(t);
        t.setText(label);
        row.addView(t);

        TextView v = new TextView(this);
        v.setText(value);
        v.setTextSize(13.5f);
        v.setTextColor(C_TEXT_SUB);
        v.setGravity(Gravity.END);
        if (wrap) {
            v.setMaxLines(3);
        } else {
            v.setSingleLine();
            v.setEllipsize(TextUtils.TruncateAt.END);
        }
        row.addView(v, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        parent.addView(row, matchWrap());
        divider(parent);
        return v;
    }

    private void stepRow(LinearLayout parent, String label, String desc, Runnable action) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(15), 0, dp(15));
        row.setClickable(true);
        row.setOnClickListener(v -> action.run());

        LinearLayout left = new LinearLayout(this);
        left.setOrientation(LinearLayout.VERTICAL);
        TextView t = new TextView(this);
        titleStyle(t);
        t.setText(label);
        TextView d = new TextView(this);
        d.setTextSize(11.5f);
        d.setTextColor(C_TEXT_SUB);
        d.setText(desc);
        left.addView(t);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        dlp.setMargins(0, dp(2), 0, 0);
        left.addView(d, dlp);
        row.addView(left, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        ImageView chev = new ImageView(this);
        chev.setImageResource(R.drawable.ic_chevron);
        row.addView(chev, new LinearLayout.LayoutParams(dp(18), dp(18)));
        parent.addView(row, matchWrap());
        divider(parent);
    }

    private Switch toggleRow(LinearLayout parent, String label, String desc, boolean on) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(12), 0, dp(12));

        LinearLayout left = new LinearLayout(this);
        left.setOrientation(LinearLayout.VERTICAL);
        TextView t = new TextView(this);
        titleStyle(t);
        t.setText(label);
        TextView d = new TextView(this);
        d.setTextSize(11.5f);
        d.setTextColor(C_TEXT_SUB);
        d.setText(desc);
        left.addView(t);
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        dlp.setMargins(0, dp(2), 0, 0);
        left.addView(d, dlp);
        row.addView(left, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Switch sw = new Switch(this);
        sw.setChecked(on);
        sw.setOnCheckedChangeListener((v, checked) -> {
            if (sw == retrySwitch) autoRetry = checked;
            else if (sw == cleanSwitch) autoClean = checked;
        });
        row.addView(sw);
        parent.addView(row, matchWrap());
        divider(parent);
        return sw;
    }

    private LinearLayout.LayoutParams sideBtnLp(int leftMargin) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.leftMargin = leftMargin;
        return lp;
    }

    private void titleStyle(TextView t) {
        t.setTextSize(15.5f);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(C_TEXT);
    }

    private void divider(LinearLayout parent) {
        View d = new View(this);
        d.setBackgroundColor(0x14000000);
        parent.addView(d, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
    }

    private void gap(LinearLayout parent, int dp) {
        parent.addView(new View(this), new LinearLayout.LayoutParams(1, dp(dp)));
    }

    private LinearLayout.LayoutParams matchWrap() {
        return new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private android.graphics.drawable.Drawable resDrawable(String name) {
        int id = getResources().getIdentifier(name, "drawable", getPackageName());
        return getResources().getDrawable(id, getTheme());
    }

    /**
     * 原子占位 busy（在 UI 线程调用）。
     * 之前 busy 在线程内才置位，双击能并发起两条流程。
     */
    private boolean claimBusy() {
        final boolean[] got = {false};
        Runnable r = () -> {
            if (!busy) { busy = true; got[0] = true; }
        };
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            r.run();
        } else {
            try {
                java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
                ui.post(() -> { r.run(); latch.countDown(); });
                latch.await(1500, java.util.concurrent.TimeUnit.MILLISECONDS);
            } catch (Throwable ignored) { }
        }
        return got[0];
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private void setStatus(State s, String title, String desc) {
        ui.post(() -> {
            bannerTitle.setText(title);
            bannerDesc.setText(desc);
            switch (s) {
                case WARN:
                    banner.setBackground(resDrawable("bg_banner_warn"));
                    bannerIcon.setImageResource(R.drawable.ic_status_warn);
                    bannerTitle.setTextColor(C_ORANGE);
                    break;
                case RUN:
                    banner.setBackground(resDrawable("bg_banner_run"));
                    bannerIcon.setImageResource(R.drawable.ic_status_run);
                    bannerTitle.setTextColor(C_BLUE);
                    break;
                case OK:
                    banner.setBackground(resDrawable("bg_banner_ok"));
                    bannerIcon.setImageResource(R.drawable.ic_status_ok);
                    bannerTitle.setTextColor(C_GREEN);
                    break;
                case BAD:
                    banner.setBackground(resDrawable("bg_banner_bad"));
                    bannerIcon.setImageResource(R.drawable.ic_status_bad);
                    bannerTitle.setTextColor(0xFFD93025);
                    break;
            }
        });
    }

    // ══════════════════════ 日志 ══════════════════════

    private void log(String s) {
        synchronized (logBuf) { logBuf.append(s).append('\n'); }
        // 双写：屏内（内存态）+ 落盘（异步、静默降级）
        liveEnqueue(s);
        warnIfRisky(s);
        ui.post(() -> logPanel.addLine(colorLine(s)));
    }

    /**
     * 对 khleak 输出做告警提示。
     * ⚠ 这里写出的文案会再次经过 log()，所以必须用标志位防止自我递归
     *   （曾经因为新文案里也含 "watchdog 死机" 导致 StackOverflowError）。
     */
    private volatile boolean warningShown = false;

    private void warnIfRisky(String s) {
        if (warningShown) return;
        if (s.contains("再跑会触发 watchdog") || s.contains("watchdog 卡死")
                || s.contains("watchdog 死机")) {
            warningShown = true;
            log("⚠ 本 boot 已多次施压，继续跑有 watchdog 死机风险，建议先重启");
        } else if (s.contains("这不是时序问题")) {
            warningShown = true;
            log("⚠ 相位/平铺对不上（不是运气），已用 --sweep 自动扫相位");
        }
    }

    private CharSequence colorLine(String s) {
        SpannableString sp = new SpannableString(s);
        int color = C_LOG_TXT;
        if (s.startsWith("$ ") || s.startsWith("---")) color = C_LOG_CMD;
        else if (s.startsWith("ERR") || s.startsWith("✗") || s.contains("失败")
                || s.contains("异常") || s.contains("panic")) color = C_LOG_ERR;
        else if (s.startsWith("✓") || s.startsWith("★") || s.startsWith("[rc=0")
                || s.contains("uid=0") || s.contains("完成")
                || s.contains("已变 Permissive") || s.contains("目标已被修改")) color = C_LOG_OK;
        sp.setSpan(new ForegroundColorSpan(color), 0, s.length(), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        return sp;
    }

    private void copyLog() {
        String text;
        synchronized (logBuf) { text = logBuf.toString(); }
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("GhostRoot log", text));
        Toast.makeText(this, "日志已复制", Toast.LENGTH_SHORT).show();
    }

    // ══════════════════════ 落盘日志 ══════════════════════
    //
    // 目的：kernel panic / 进程被强杀之后，仍然能拿到本次运行到哪一步。
    // 因此不能只写应用私有目录（panic 后连 adb pull 都要看运气），
    // 优先 /sdcard/Android/data/<pkg>/files/live/（panic 后可读），
    // 退路 /data/local/tmp（shell 身份可写，App 也能经 Shizuku 读）。
    //
    // 三条硬约束：
    //  1. 全部写盘在 diskExec 单线程里做，主流程只 queue 一行字符串；
    //  2. 每行 flush()，每 10 行或 500ms 才 getFD().sync() —— 每行都 sync 会拖慢刷日志；
    //  3. 任何异常只置 liveOn/liveDead 关掉文件日志，绝不抛出、绝不影响提权。

    /** 起落盘线程 + 定时 sync；目录探测也放在 worker 里，避免主线程碰 IO */
    private void startLiveLog() {
        if (diskExec != null) return;
        diskExec = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "gr-live");
            t.setDaemon(true);
            return t;
        });
        diskTimer = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "gr-live-sync");
            t.setDaemon(true);
            return t;
        });
        // 注意顺序：openLiveLog 是队列里的第一个任务，
        // 所以 onCreate 里紧跟其后的 log() 不会丢（单线程 FIFO）
        diskExec.execute(this::openLiveLog);
        diskTimer.scheduleWithFixedDelay(this::beatLiveLog, LIVE_SYNC_MS, LIVE_SYNC_MS,
                TimeUnit.MILLISECONDS);
    }

    private void openLiveLog() {
        FileOutputStream fos = null;
        try {
            String ts = new SimpleDateFormat("MMdd-HHmmss", Locale.US).format(new Date());
            String name = "ghostroot-live-" + ts + ".log";

            // 首选外部私有目录 → /sdcard/Android/data/com.ghostroot/files/live/
            // 选它的原因：panic / 强杀之后仍在，且 adb pull、文件管理器都能读
            File dir = null;
            File ext = getExternalFilesDir("live");
            if (ext != null) {
                if (!ext.exists()) ext.mkdirs();
                if (ext.isDirectory() && ext.canWrite()) dir = ext;
            }
            File f = null;
            if (dir != null) {
                File cand = new File(dir, name);
                try {
                    fos = new FileOutputStream(cand, true);
                    f = cand;
                } catch (Throwable ignored) {
                    closeQuietly(fos);
                    fos = null;
                }
            }
            // 退路：/data/local/tmp（shell 身份可写，App 也能经 Shizuku 读）
            if (fos == null) {
                File tmp = new File("/data/local/tmp/ghostroot-live.log");
                try {
                    fos = new FileOutputStream(tmp, true);
                    dir = tmp.getParentFile();
                    f = tmp;
                } catch (Throwable ignored) {
                    closeQuietly(fos);
                    fos = null;
                }
            }
            if (fos == null) {
                liveDead = true;
                liveAt = "关闭（目录不可写）";
                return;
            }

            liveDir = dir;
            liveBase = f;
            liveBytes = f.length();
            liveOut = fos;
            liveOn = true;
            liveAt = f.getAbsolutePath();
            writeRaw("# GhostRoot live log · "
                    + new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date())
                    + " · " + Build.MODEL);
        } catch (Throwable t) {
            liveDead = true;
            liveAt = "关闭（" + t.getClass().getSimpleName() + "）";
        } finally {
            ui.post(this::refreshLiveLine);
        }
    }

    /** 定时器里跑：每 500ms 把缓冲 fsync 一次，扛住 panic。绝不抛。 */
    private void beatLiveLog() {
        try {
            flushLive(true);
        } catch (Throwable ignored) { }
    }

    /** 排一行进写盘队列（任意线程调用，只做字符串拼接，不做 IO） */
    private void liveEnqueue(String line) {
        if (line == null || liveDead || diskExec == null) return;
        final String s = line;
        try {
            // 队列无界（LinkedBlockingQueue），execute 不会阻塞调用线程
            diskExec.execute(() -> appendLive(s));
        } catch (Throwable ignored) { }   // 线程池已关：静默丢弃，屏内日志不受影响
    }

    /** 真正写文件，只在 diskExec 线程里执行 */
    private void appendLive(String line) {
        if (!liveOn) return;
        FileOutputStream out = liveOut;
        if (out == null) return;
        try {
            String ts = new SimpleDateFormat("HH:mm:ss.SSS", Locale.US).format(new Date());
            byte[] b = (ts + " " + line + "\n").getBytes(StandardCharsets.UTF_8);
            synchronized (liveLock) {
                out.write(b);
                out.flush();                 // 每行 flush：进程被强杀也不丢已 flush 的部分
                liveBytes += b.length;
                if (liveBytes > LIVE_MAX_BYTES) rollLive();
            }
            // 每 N 行硬 sync 一次（定时器还会每 500ms 兜一次）
            if (++liveLines % LIVE_SYNC_EVERY == 0) flushLive(true);
        } catch (Throwable t) {
            // 任何写盘问题都静默降级：关掉文件日志，不许冒泡影响提权流程
            liveOn = false;
            liveDead = true;
            closeQuietly(out);
            liveOut = null;
            liveAt = "已停写（" + t.getClass().getSimpleName() + "）";
            ui.post(this::refreshLiveLine);
        }
    }

    /** 落盘用的系统级 fsync，保证 panic 后能读到 */
    private void flushLive(boolean sync) {
        FileOutputStream out = liveOut;
        if (out == null) return;
        try {
            synchronized (liveLock) {
                out.flush();
                if (sync) out.getFD().sync();
            }
            if (sync) mirrorToDownload();
        } catch (Throwable t) {
            liveOn = false;
            liveDead = true;
            closeQuietly(out);
            liveOut = null;
        }
    }

    private volatile long lastMirrorAt = 0;

    /**
     * 把当前落盘日志镜像一份到 /sdcard/Download/。
     *
     * 为什么需要：主落盘目录 /sdcard/Android/data/<pkg>/files/ 在 Android 11+
     * 对 adb pull 是受限的，而 panic 后 App 已死、只能靠外部取数。
     * /sdcard/Download 是确定可读的（exportLog 一直用它）。
     * 2 秒节流，避免频繁 cp 干扰提权时序。
     */
    private void mirrorToDownload() {
        long now = System.currentTimeMillis();
        if (now - lastMirrorAt < 2000) return;
        lastMirrorAt = now;
        final String src = liveAt;
        if (src == null || src.startsWith("已停写")) return;
        final int idx = src.indexOf("/sdcard/Android/data");
        if (idx != 0) return;
        final String name = "ghostroot-live-mirror.log";
        diskExec.execute(() -> {
            try {
                shizuku.exec(new String[]{"sh", "-c",
                        "cp -f '" + src + "' /sdcard/Download/" + name + " 2>/dev/null"}, line -> { });
            } catch (Throwable ignored) { }
        });
    }

    /** 超过 2MB：关掉当前文件，换 .partN 继续写，最多留 LIVE_MAX_PARTS 份旧文件 */
    private void rollLive() {
        FileOutputStream old = liveOut;
        liveOut = null;
        liveBytes = 0;
        closeQuietly(old);
        if (liveBase == null) { liveOn = false; liveDead = true; return; }
        int part = livePart.incrementAndGet();
        String base = liveBase.getAbsolutePath();
        File next = new File(base + ".part" + part);
        try {
            // 超出保留份数就丢最老的分片，避免无限堆积
            if (part > LIVE_MAX_PARTS) {
                File drop = new File(base + ".part" + (part - LIVE_MAX_PARTS));
                if (drop.exists()) drop.delete();
            }
            FileOutputStream fos = new FileOutputStream(next, true);
            liveOut = fos;
            liveBytes = next.length();
            writeRaw("# —— 上一份到 2MB，接着写 " + next.getName() + " ——");
            liveAt = next.getAbsolutePath();
        } catch (Throwable t) {
            liveOn = false;
            liveDead = true;
            liveAt = "已停写（滚动失败）";
        }
        ui.post(this::refreshLiveLine);
    }

    /** 写一行不带时间戳的原样文本（内部用，必须已持有 or 即将设置 liveOut） */
    private void writeRaw(String line) {
        FileOutputStream out = liveOut;
        if (out == null) return;
        try {
            byte[] b = (line + "\n").getBytes(StandardCharsets.UTF_8);
            synchronized (liveLock) {
                out.write(b);
                out.flush();
                liveBytes += b.length;
            }
        } catch (Throwable ignored) { }
    }

    private void closeQuietly(FileOutputStream fos) {
        if (fos == null) return;
        try { fos.flush(); } catch (Throwable ignored) { }
        try { fos.getFD().sync(); } catch (Throwable ignored) { }
        try { fos.close(); } catch (Throwable ignored) { }
    }

    /** App 退出：把队列排空再关文件（panic 时走不到这里，但正常退出要收尾） */
    private void stopLiveLog() {
        try {
            if (diskTimer != null) diskTimer.shutdownNow();
            if (diskExec != null) {
                diskExec.execute(() -> {
                    flushLive(true);
                    closeQuietly(liveOut);
                    liveOut = null;
                    liveOn = false;
                });
                diskExec.shutdown();
                diskExec.awaitTermination(800, TimeUnit.MILLISECONDS);
            }
        } catch (Throwable ignored) { }
    }

    /** 下载落的日志在哪（日志卡上实时显示） */
    private void refreshLiveLine() {
        if (liveVal != null) liveVal.setText("落盘 " + liveAt);
    }

    /**
     * 删除落盘日志（验收通过后用）。
     *
     * 两个坑：
     *  1. 先停写再删，否则删完当前句柄又会把新行写进同名/新建文件；
     *  2. /data/local/tmp 那份是 shell 身份的文件，App 的 File.delete 删不掉，
     *     必须借 Shizuku 的 rm。
     * 屏内日志（logBuf / LogPanel）不动 —— 用户要求删盘不删屏。
     */
    private void purgeLiveLog() {
        liveOn = false;          // 立刻停写：后续 appendLive 全部空转
        // 收尾动作排到写盘线程上做 —— 和 appendLive 同一条线程，天然不打架
        ExecutorService exec = diskExec;
        if (exec == null) return;
        try {
            exec.execute(() -> {
                flushLive(true);
                FileOutputStream old = liveOut;
                liveOut = null;
                closeQuietly(old);

                int n = 0;
                try {
                    if (liveDir != null && liveDir.isDirectory()) {
                        File[] fs = liveDir.listFiles();
                        if (fs != null) for (File f : fs) {
                            if (f.getName().startsWith("ghostroot-live") && f.delete()) n++;
                        }
                    }
                    File tmp = new File("/data/local/tmp/ghostroot-live.log");
                    if (tmp.exists() && tmp.delete()) n++;
                } catch (Throwable ignored) { }

                // 删完立刻开一份新文件继续记 —— 否则验收中途点一次「删落盘」
                // 后面整轮都没有落盘记录，反而丢证据。
                liveDead = false;
                liveOn = false;
                openLiveLog();
                final int deleted = n;
                log("已删除落盘日志 " + deleted + " 个文件");
                ui.post(() -> {
                    refreshLiveLine();
                    Toast.makeText(this,
                            "已删除 " + deleted + " 个落盘日志", Toast.LENGTH_SHORT).show();
                });

                // shell 身份写的那份 App 删不掉，另起线程借 Shizuku 的 rm
                if (shizuku != null && shizuku.isRunning() && shizuku.isGranted()) {
                    new Thread(() -> {
                        try {
                            shizuku.exec(new String[]{"sh", "-c",
                                    "rm -f /data/local/tmp/ghostroot-live.log"}, line -> { });
                        } catch (Throwable ignored) { }
                    }).start();
                }
            });
        } catch (Throwable ignored) { }
    }

    private void exportLog() {
        String text;
        synchronized (logBuf) { text = logBuf.toString(); }
        String ts = new SimpleDateFormat("MMdd-HHmmss", Locale.US).format(new Date());
        String name = "ghostroot-" + ts + ".log";
        final byte[] data = text.getBytes(StandardCharsets.UTF_8);

        String privTmp;
        try {
            File dir = getExternalFilesDir(null);
            if (dir == null) dir = getFilesDir();
            File f = new File(dir, name);
            try (FileOutputStream fos = new FileOutputStream(f)) { fos.write(data); }
            privTmp = f.getAbsolutePath();
        } catch (Throwable t) {
            privTmp = "(无)";
            log("本地备份失败: " + t);
        }
        final String privPath = privTmp;

        // 顺手把落盘文件路径也带上，方便运维直接去取
        if (liveBase != null) log("落盘文件：" + liveAt);
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("GhostRoot log", text));

        if (shizuku.isRunning() && shizuku.isGranted()) {
            log("导出 → /sdcard/Download/" + name);
            new Thread(() -> {
                int rc = shizuku.execWithStdin(
                        new String[]{"sh", "-c", "cat > /sdcard/Download/" + name},
                        data, line -> { });
                if (rc == 0) {
                    log("已导出 /sdcard/Download/" + name);
                    ui.post(() -> Toast.makeText(this,
                            "已导出 Download/" + name, Toast.LENGTH_LONG).show());
                } else {
                    log("写 Download 失败，备份在 " + privPath);
                }
            }).start();
        } else {
            log("Shizuku 未连接，备份在 " + privPath + "（已复制到剪贴板）");
        }
    }

    // ══════════════════════ 逻辑 ══════════════════════

    private void ensurePermission() {
        try {
            if (!Shizuku.pingBinder()) return;
            if (Shizuku.isPreV11()) { log("Shizuku 版本过低（需 v11+）"); return; }
            if (Shizuku.checkSelfPermission()
                    != android.content.pm.PackageManager.PERMISSION_GRANTED) {
                log("申请 Shizuku 授权…");
                Shizuku.requestPermission(REQ_CODE);
            }
        } catch (Throwable t) {
            log("申请授权异常: " + t);
        }
    }

    private void refreshEnv() {
        if (!shizuku.isInstalled()) {
            shizukuVal.setText("未安装");
            setStatus(State.WARN, "未安装 Shizuku", "先安装 Shizuku");
            return;
        }
        if (!shizuku.isRunning()) {
            shizukuVal.setText("未连接");
            setStatus(State.WARN, "Shizuku 未运行", "打开 Shizuku 启动服务");
            return;
        }
        int uid = shizuku.serverUid();
        if (uid == 0) {
            shizukuVal.setText("root 模式");
            setStatus(State.WARN, "Shizuku 是 root 模式", "已有 root，不需要本工具");
            return;
        }
        if (!shizuku.isGranted()) {
            shizukuVal.setText("等待授权");
            setStatus(State.WARN, "等待授权", "在 Shizuku 弹窗中允许");
            ensurePermission();
            return;
        }
        shizukuVal.setText("已连接 (shell uid=" + uid + ")");
        if (!selfLocked) {
            setStatus(State.OK, "就绪", "已连接 Shizuku");
        }
        new Thread(() -> shizuku.exec(new String[]{"sh", "-c",
                "getprop ro.product.marketname; uname -r"},
                line -> ui.post(() -> {
                    if (line.contains("-android") || line.contains("-generic")) {
                        kernelVal.setText(line.trim());
                    } else if (!line.trim().isEmpty()) {
                        deviceVal.setText(line.trim());
                    }
                }))).start();
    }

    /**
     * 环境自检。已不是按钮 —— onCreate 后自动跑一次（见 onCreate 的 postDelayed）。
     * Shizuku 还没连上时不硬跑：等 binder 到了由 binderRecv → refreshEnv 后再补一次。
     */
    private void checkEnv() {
        if (isFinishing() || isDestroyed()) return;
        if (envChecked) return;
        if (busy) { log("正在执行，跳过环境自检"); return; }
        if (!shizuku.isRunning() || !shizuku.isGranted()) {
            log("通道未通，环境自检等授权后再跑");
            return;
        }
        envChecked = true;
        busy = true;
        log("");
        log("--- 检查环境（自动）---");
        setStatus(State.RUN, "检查环境", "selinux / seccomp / tracefs");
        new Thread(() -> {
            try {
                int rc = shizuku.exec(new String[]{"sh", "-c",
                        "id; cat /proc/self/attr/current;"
                      + "grep Seccomp /proc/self/status;"
                      + "ls -ldZ /sys/kernel/tracing 2>/dev/null;"
                      + "test -w /sys/kernel/tracing/kprobe_events && echo tracefs_kprobe=可写 || echo tracefs_kprobe=不可写;"
                      + "uname -r"}, this::log);
                log("[rc=" + rc + "]");
            } finally {
                busy = false;
            }
            ui.post(this::refreshEnv);
        }).start();
    }

    /**
     * 补救：只拉起 KernelSU，不重跑 root。
     *
     * 何时用：一键 Root 提权成功但 KernelSU 没加载上（比如 ksud 那步出错、
     * 或当时网络/文件没就绪），此时 rootd 通常还活着 —— root 通道仍在，
     * 只需补跑 ksud late-load 一步，完全不必再冒一次 UAF 提权的风险。
     *
     * 为什么不能指望 khleak 自己跳过：实测二进制里没有任何
     * "已 root/已加载就跳过"的逻辑，`root` 每次都重跑完整 UAF 链。
     */
    private void rescueKsu() {
        if (!claimBusy()) { log("正在执行，等它跑完"); return; }
        if (!tryUnlockByReboot()) { busy = false; return; }
        log("");
        log("--- 补救：只拉起 KernelSU ---");
        setStatus(State.RUN, "补救中", "拉起 KernelSU");
        new Thread(() -> {
            try {
                if (checkKsuLoaded()) {
                    log("kernelsu 已经在跑，无需补救");
                    setStatus(State.OK, "KernelSU 已加载", "重启后失效");
                    return;
                }
                if (!rootChannelUp()) {
                    log("✗ root 通道已失效（rootd 不在了），补救不了");
                    log("  这种情况只能重跑「一键 Root」");
                    setStatus(State.WARN, "补救不了", "rootd 不在，需重跑一键 Root");
                    return;
                }
                log("root 通道可用，直接补加载 ksud …");
                if (loadKsuInternal()) {
                    setStatus(State.OK, "KernelSU 已加载", "补救成功，重启后失效");
                    log("✓ 补救成功");
                } else {
                    setStatus(State.WARN, "补救失败", "看日志；rootd 还在，可反复重试");
                    log("✗ 补救失败（rootd 还在，可再点一次）");
                }
            } finally {
                busy = false;
            }
        }).start();
    }

    /** 探测：只读，零风险。唯一的非主按钮入口 */
    private void runProbe() {
        if (!claimBusy()) { log("正在执行，等它跑完"); return; }
        if (!tryUnlockByReboot()) { busy = false; return; }
        if (!noConcurrentInstance()) { busy = false; return; }
        log("");
        log("--- 探测（只读）---");
        setStatus(State.RUN, "探测中", "khleak task");
        new Thread(() -> {
            try {
                TaskRunner.Result r = runner.run(new String[]{khleakPath, "task"}, this::log, null);
                if (r.selfLocked) { onSelfLock(); return; }
                if (r.rc == 0) setStatus(State.OK, "探测完成", "只读，没改内核");
                else setStatus(State.WARN, "探测没通过", "看日志，可直接重跑");
            } finally {
                busy = false;
            }
        }).start();
    }

    /** 记录熔断时的 boot_id，用于判断是否真的重启过 */
    private String bootId() {
        try {
            java.io.File f = new java.io.File("/proc/sys/kernel/random/boot_id");
            byte[] b = new byte[64];
            try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
                int n = in.read(b);
                if (n > 0) return new String(b, 0, n).trim();
            }
        } catch (Throwable ignored) { }
        return "";
    }

    /**
     * 熔断后若检测到 boot_id 已变（真的重启过），自动解锁。
     * 这比让用户手动点"我已重启"更可靠 —— 没真重启就不会解锁。
     */
    private boolean tryUnlockByReboot() {
        if (!selfLocked) return true;
        String now = bootId();
        String saved = getSharedPreferences("gr", MODE_PRIVATE).getString(PFX + "boot_id", "");
        if (now.isEmpty() || saved.isEmpty() || !now.equals(saved)) {
            selfLocked = false;
            lockedReason = "";
            getSharedPreferences("gr", MODE_PRIVATE).edit()
                    .putBoolean(PFX + "locked", false)
                    .putString(PFX + "locked_reason", "")
                    .putString(PFX + "boot_id", now).apply();
            log("检测到已重启（boot_id 变化），熔断已解除");
            setStatus(State.OK, "已重启", "熔断已解除");
            return true;
        }
        log("上次熔断后还没重启，拒绝执行。请先长按电源键硬重启");
        setStatus(State.BAD, "已熔断，需硬重启", lockedReason + " · 没重启不能跑");
        return false;
    }

    /**
     * 并发实例闸门（panic 复盘后新增）。
     *
     * 为什么必须有：khleak 用固定名字的 kprobe 组和固定 abstract socket
     * （khleak.rootd.98260）。若已有 rootd 常驻、或上一个实例还没退，
     * 再跑一次 plant 会让两个实例操作同一批探针/同一块内核内存 → 必然 panic。
     * 实测证据：曾观测到两次 rootd 启动并存。
     */
    private boolean noConcurrentInstance() {
        final StringBuilder sb = new StringBuilder();
        // 只认真实的 khleak 进程（cmdline 以它开头或以它为主程序），
        // 避免把路径里含 khleak 字样的无关进程（比如本检查自身）算进来
        // 拦的是「正在跑 UAF 的实例」和「危险残留」：
        //   khleak root / plant / task / khleak-park / khl-task-* / khl-holder / khl-locker / khrkill
        // 不拦（期望存在、且不碰内核的）：
        //   khleak rootd（常驻 root 守护）/ khleak su（瞬时客户端）/ rootd-stop
        shizuku.exec(new String[]{"sh", "-c",
                "ps -A -o PID,ARGS 2>/dev/null"
              + " | grep -E 'khleak|khl-task|khl-holder|khl-locker|khrkill'"
              + " | grep -vE 'grep|ps -A|noConcurrent|rootd|su -c'"},
                line -> sb.append(line).append('\n'));
        String found = sb.toString().trim();
        if (!found.isEmpty()) {
            log("！检测到已有 khleak 实例/残留在跑，本次拒绝执行：");
            for (String l : found.split("\n")) if (!l.trim().isEmpty()) log("   " + l.trim());
            log("  两个 UAF 实例同时操作同一批 kprobe / 同一块内核内存会 panic");
            log("  若是 khleak-park（自锁）：只能硬重启；若是普通残留：可先重启手机");
            setStatus(State.WARN, "已有实例在跑", "重启手机后再试");
            return false;
        }
        return true;
    }

    private void runAll() {
        if (!claimBusy()) { log("正在执行，等它跑完"); return; }
        if (!tryUnlockByReboot()) { busy = false; return; }
        if (selfLocked) { busy = false; return; }
        log("");
        log("=== 一键 Root ===");
        setStatus(State.RUN, "正在提权", "khleak root");
        new Thread(() -> {
            busy = true;
            try {
                // ⓪-1 并发实例闸门：两个实例同时操作 kprobe/内核内存必 panic
                if (!noConcurrentInstance()) { busy = false; return; }

                // ⓪ 先清残留探针：脏 boot 里 kprobe 删不掉会让后续抢页全部 MISS
                log("$ " + khleakPath + " purge");
                runner.run(new String[]{khleakPath, "purge"}, this::log, null);

                // ⓪' 确认漏洞仍可用（patch 三态；探针异常不能当成"已修"）
                log("$ " + khleakPath + " patch");
                TaskRunner.Result pt = runner.run(new String[]{khleakPath, "patch"}, this::log, null);
                if (containsMarker(pt.lines, "修复已回移植")) {
                    setStatus(State.BAD, "漏洞已修", "这台机器打不了了");
                    log("✗ patch 判定：98260 已被回移植，停止");
                    return;
                }
                if (containsMarker(pt.lines, "探针环境异常")) {
                    setStatus(State.WARN, "探针环境异常", "不是漏洞已修，是 tracefs/kprobe 有问题");
                    log("✗ 探针异常 ≠ 已修；先修环境再跑");
                    return;
                }

                // ★ 用 khleak root 一条命令完成全部（不要拆成两步 plant！）
                //
                // 为什么必须一条命令（与手动流程一致、实测可成的唯一方式）：
                //   khleak root 的流程是：关 SELinux → slide → task → plant(cred) → 拉 rootd
                //   中间的状态（已泄漏的 slide/task、"基础设施就绪（页+SIGKILL）"）是跨阶段共享的。
                //   拆成两次独立进程就全丢了，而且第一次留下的 kprobe 会干扰第二次
                //   （日志里那些「删旧探针 kd/del 失败 rc=-16」就是这么来的），
                //   最终在 selinux 阶段就撞「窗口开+抢页失败」自锁。
                log("$ " + String.join(" ", rootCmd()));
                TaskRunner.Result root = runner.run(rootCmd(), this::log, null);
                if (root.selfLocked) { onSelfLock(); return; }

                boolean gotRoot = okOf(root, "REAL_CRED_ACTIVE")
                        || containsMarker(root.lines, "提权成功")
                        || containsMarker(root.lines, "rootd 已在 uid=0");
                if (!gotRoot) {
                    int v = verdict(root.lines);
                    if (v == V_FUSE || v == V_UNSUPPORTED) {
                        fuse("提权阶段：" + verdictText(v));
                    } else {
                        failResult("提权失败（" + verdictText(v) + "）");
                    }
                    return;
                }
                log("✓ 提权成功，rootd 已在 uid=0 + FULLCAP 下常驻");

                // 立刻加载 KernelSU（rootd 只在本次开机有效）
                loadKsuInternal();
                if (verifyRootInternal()) {
                    setStatus(State.OK, "已获取 root", "重启后失效");
                    log("全流程完成");
                } else {
                    setStatus(State.WARN, "su 验证没过", "看日志确认 ksud late-load 输出");
                }
                // ★ 没加载成功 kernelsu 之前，绝不动 rootd（清理会杀 rootd，等于白跑）
                if (checkKsuLoaded()) {
                    if (autoClean) cleanupInternal();
                } else {
                    log("⚠ kernelsu 未加载，跳过清理：保留 rootd 作为补救通道");
                    log("  → 点「补救：只拉起 KernelSU」即可，不必重跑 root");
                }
            } finally {
                busy = false;
                ui.post(this::refreshEnv);
            }
        }).start();
    }

    /**
     * 熔断：命中 L1–L8 即禁止一切后续操作。
     * khleak 报告 §5 明确要求「命中即禁用所有按钮，只留硬重启提示」。
     */
    private void fuse(String reason) {
        selfLocked = true;
        lockedReason = reason;
        getSharedPreferences("gr", MODE_PRIVATE).edit()
                .putString(PFX + "boot_id", bootId()).apply();
        savePrefs();          // 落盘：重进 App 也不能再跑
        runner.requestStop();
        log("");
        log("！！熔断：" + reason);
        log("   这个状态下再做任何操作都可能触发 kernel panic");
        log("   唯一安全做法：长按电源键硬重启");
        log("   重启后建议先跑一次清理：khleak clean");
        setStatus(State.BAD, "已熔断，必须硬重启", reason + " · 长按电源键重启");
    }

    private void onSelfLock() {
        selfLocked = true;
        lockedReason = "khleak-park 自锁挂起";
        getSharedPreferences("gr", MODE_PRIVATE).edit()
                .putString(PFX + "boot_id", bootId()).apply();
        savePrefs();
        runner.requestStop();
        log("");
        log("！！khleak 已自锁挂起（khleak-park），窗口开但没写中");
        log("   不要 kill 它、不要杀本 App（杀 App 会连带杀进程 → panic）");
        log("   只能长按电源键硬重启");
        setStatus(State.BAD, "已挂起，必须硬重启",
                "khleak-park 不能杀，长按电源键强制重启");
    }

    /** 判据成功：rc==0 或输出里出现判据行 */
    /**
     * 成败判定。
     *
     * ⚠ 有 marker 时**只认 marker**，绝不用 rc==0 兜底：
     *   khleak 的退出码不代表成功（报告 §5 [L13] 是「且」不是「或」）。
     *   用 rc 兜底会把「跑完但没提权」判成成功 → 跳过熔断 → 往半成品内核态上
     *   做 pkill rootd / 写 tracefs，是最危险的一类 bug。
     * 只有明确不需要 marker 的场景（如 purge/clean 这类清理命令）才传 null。
     */
    private boolean okOf(TaskRunner.Result r, String marker) {
        if (r == null) return false;
        if (marker != null) return containsMarker(r.lines, marker);
        return r.rc == 0;
    }

    private boolean containsMarker(List<String> lines, String marker) {
        if (lines == null) return false;
        for (String l : lines) if (l.contains(marker)) return true;
        return false;
    }

    /**
     * 失败处置判定（依据 khleak 静态分析报告 §5 决策树 L0–L14）。
     * 返回：FUSE=熔断必须硬重启 / RETRY=可同 boot 重跑 / UNSUPPORTED=机型不支持 / UNKNOWN
     */
    private static final int V_FUSE = 0, V_RETRY = 1, V_UNSUPPORTED = 2, V_UNKNOWN = 3;

    private int verdict(List<String> lines) {
        if (lines == null) return V_UNKNOWN;
        // 多行拼接，便于跨行匹配
        StringBuilder all = new StringBuilder();
        for (String l : lines) all.append(l).append('\n');
        String t = all.toString();

        // L0 机型不支持（重跑无意义）
        if (t.contains("没有对应的 profile") || t.contains("profile 自检失败")) return V_UNSUPPORTED;

        // L1 自锁挂起家族
        if (t.contains("khleak-park") || t.contains("不回收、不退出")
                || t.contains("【已停止】抢页失败")) return V_FUSE;

        // L2 悬挂节点已存在
        if (t.contains("现在必须【重启手机】") || t.contains("重启后一切清空")
                || t.contains("危险残留：窗口打开了")
                || t.contains("写入未生效且留下悬挂节点")) return V_FUSE;

        // L4 窗口已开但没写中 → 高危
        if (t.contains("窗口【已打开】")) return V_FUSE;
        // L7 guard 停车
        if (t.contains("窗口已打开，不回收僵尸")) return V_FUSE;
        // L5 负载账本超限（唯一必死）
        if (t.contains("再跑会触发 watchdog") || t.contains("达到上限")) return V_FUSE;
        // L6 预算告警
        if (t.contains("现在最好【重启手机】")) return V_FUSE;
        // L8 统计行「窗口开未写中 N」——字段名恒定存在，必须解析数值！
        //     N>0 = 窗口真的开过却没写中 → 高危；N==0 = 纯竞态，可重跑
        int openedNotWritten = statValue(t, "窗口开未写中");
        int notOpened = statValue(t, "窗口没开");
        if (openedNotWritten > 0) return V_FUSE;

        // L9 明确没写内核 → 可安全重跑（注意"窗口没开"也只能看数值）
        if (t.contains("一个字节都没写") || t.contains("可以直接重跑")
                || t.contains("无法建立 holder") || t.contains("holder 已消失")
                || t.contains("cred 地址泄露失败")) return V_RETRY;
        if (notOpened > 0 && openedNotWritten == 0) return V_RETRY;

        // L12 环境问题（不是漏洞已修）
        if (t.contains("探针环境异常") || t.contains("trace 不可读")) return V_RETRY;

        return V_UNKNOWN;
    }

    /** 解析 khleak 统计行里 "字段名 数字" 的数值；找不到返回 -1 */
    private int statValue(String text, String field) {
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile(java.util.regex.Pattern.quote(field) + "\\s*(\\d+)").matcher(text);
        if (m.find()) {
            try { return Integer.parseInt(m.group(1)); } catch (Throwable ignored) { }
        }
        return -1;
    }

    private String verdictText(int v) {
        switch (v) {
            case V_FUSE: return "熔断：必须硬重启";
            case V_RETRY: return "可重跑";
            case V_UNSUPPORTED: return "机型不支持";
            default: return "判读不明";
        }
    }

    /**
     * 验证 root：不只看 uid=0。
     * 半成品（--zero-cred 那类）会「uid=0 但无 cap」，必须一起校验：
     *   uid=0 且 上下文 u:r:ksu:s0 或 CapEff 非 0 → 才算真正拿到 root
     */
    private boolean verifyRootInternal() {
        final StringBuilder sb = new StringBuilder();
        // 三条通道依次试：KSU 的 su → 系统 su → khleak 自己的 rootd 代理。
        // 最后一条很关键：只有 khleak root 时系统 su 根本不存在。
        String inner = "id; cat /proc/self/attr/current; grep CapEff /proc/self/status";
        String cmd = "/data/adb/ksu/bin/su -c '" + inner + "' 2>/dev/null"
                   + " || su -c '" + inner + "' 2>/dev/null"
                   + " || '" + khleakPath + "' su -c '" + inner + "' 2>&1";
        log("$ su -c 'id; ...'（KSU su → su → khleak rootd）");
        shizuku.exec(new String[]{"sh", "-c", cmd},
                line -> { sb.append(line).append('\n'); log(line); });
        String out = sb.toString();
        boolean uid0 = out.contains("uid=0");
        boolean ksuCtx = out.contains("u:r:ksu:s0");
        boolean hasCap = false;
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("CapEff:\\s*([0-9a-fA-F]+)").matcher(out);
        if (m.find()) {
            try {
                hasCap = !m.group(1).matches("0+");
            } catch (Throwable ignored) { }
        }
        if (uid0 && !hasCap) log("注意：uid=0 但 CapEff 为空，可能是半成品（无 cap）");
        return uid0 && (ksuCtx || hasCap);
    }

    /** 校验 kernelsu 模块是否已加载（比 ksud 的退出码可靠） */
    private boolean checkKsuLoaded() {
        final StringBuilder sb = new StringBuilder();
        shizuku.exec(new String[]{"sh", "-c", "grep -i kernelsu /proc/modules"},
                line -> sb.append(line).append('\n'));
        boolean ok = sb.toString().toLowerCase().contains("kernelsu");
        log(ok ? "✓ kernelsu 已加载" : "✗ /proc/modules 无 kernelsu");
        return ok;
    }

    /** /data/adb/ksud 是否存在（shell 无权直接 ls，用 test 探） */
    private boolean probeHasAdbKsud() {
        final StringBuilder sb = new StringBuilder();
        shizuku.exec(new String[]{"sh", "-c",
                "test -x /data/adb/ksud && echo yes || echo no"}, line -> sb.append(line));
        return sb.toString().contains("yes");
    }

    /**
     * 从 KernelSU 管理器的 lib/arm64-v8a/libksud.so 提取到 /data/local/tmp/ksud。
     * 管理器 apk 对 shell 可读，解压出来的 .so 就是 ksud 本体。
     */
    private void extractKsud() {
        final StringBuilder out = new StringBuilder();
        shizuku.exec(new String[]{"sh", "-c",
                "APK=$(pm path me.weishu.kernelsu 2>/dev/null | head -1 | cut -d: -f2);"
              + " if [ -z \"$APK\" ]; then echo NO_APK; exit 1; fi;"
              + " rm -rf /data/local/tmp/ksu_x; mkdir -p /data/local/tmp/ksu_x;"
              + " cd /data/local/tmp/ksu_x && unzip -o \"$APK\" 'lib/arm64-v8a/libksud.so' >/dev/null 2>&1;"
              + " if [ -f lib/arm64-v8a/libksud.so ]; then"
              + "   cp lib/arm64-v8a/libksud.so /data/local/tmp/ksud && chmod 755 /data/local/tmp/ksud;"
              + "   echo EXTRACT_OK; else echo EXTRACT_FAIL; fi;"
              + " cd /; rm -rf /data/local/tmp/ksu_x"},
                line -> { out.append(line).append(' '); log(line); });
        if (out.toString().contains("EXTRACT_OK")) {
            log("✓ 已提取 ksud 到 /data/local/tmp/ksud");
        } else {
            log("✗ 提取 ksud 失败（KernelSU 管理器未安装或 apk 不可读）");
        }
    }

    /**
     * 加载 KernelSU。
     *
     * 关键约束（实测得出）：
     *  1. ksud 在 /data/adb/ksud，该目录需 uid=0；此时系统 su 还不存在（root 就是 khleak 给的）
     *     ⇒ 必须走 khleak 自己的 rootd 通道：`khleak su -c "..."`，不能用 su。
     *  2. rootd 是**临时**的，重启即消失 ⇒ 必须在提权成功后、同一次开机内立刻加载。
     *  3. 若 /data/adb/ksud 不存在，退到 /data/local/tmp/ksud（需先从 KSU 管理器取 libksud.so）。
     */
    private boolean loadKsuInternal() {
        // 先探测 ksud 在哪、rootd 在不在
        final StringBuilder probe = new StringBuilder();
        shizuku.exec(new String[]{"sh", "-c",
                // ★ rootd 的进程名是 NAME=khleak / ARGS="khleak rootd"，
                //   不是 khleak-rootd —— 用 pidof khleak-rootd 永远查不到。
                "'" + khleakPath + "' su -c 'echo CHANNEL_OK' 2>/dev/null | grep -q CHANNEL_OK"
              + " && echo rootd=up || echo rootd=down;"
              + " ls /data/local/tmp/ksud >/dev/null 2>&1 && echo tmp=yes || echo tmp=no"},
                line -> { probe.append(line).append(' '); log(line); });

        boolean rootdUp = probe.toString().contains("rootd=up");
        boolean tmpKsud = probe.toString().contains("tmp=yes");

        // 先看 KSU 是不是已经加载过了（可能上一轮就加载成功，rootd 已自行退出）
        if (checkKsuLoaded()) {
            log("kernelsu 已经在跑，无需重复加载");
            setStatus(State.OK, "KernelSU 已加载", "重启后失效");
            return true;
        }
        if (!rootdUp) {
            log("✗ khleak rootd 不在 → 没有 root 通道，无法加载 KernelSU");
            log("  KernelSU 由「一键 Root」内部自动加载；手动跑的话要先提权");
            setStatus(State.WARN, "没有 root 通道", "先跑一键 Root");
            return false;
        }

        String ksud = tmpKsud ? "/data/local/tmp/ksud" : "/data/adb/ksud";

        // 两处都没有 ksud 时，从 KernelSU 管理器的 libksud.so 提取一份
        if (!tmpKsud && !probeHasAdbKsud()) {
            log("未找到 ksud，尝试从 KernelSU 管理器提取…");
            extractKsud();
            ksud = "/data/local/tmp/ksud";
        }
        String inner = ksud + " late-load --kmi " + kmi;
        log("$ " + khleakPath + " su -c \"" + inner + "\"");

        // 经 rootd 通道执行（这是唯一在"只有 khleak root"时可用 root 的路径）
        TaskRunner.Result r = runner.run(
                new String[]{khleakPath, "su", "-c", inner}, this::log, null);
        if (r.selfLocked) { onSelfLock(); return false; }

        // ksud 加载是异步的，等一下再校验（实测加载后 su 会立刻可用）
        boolean loaded = false;
        for (int i = 0; i < 10 && !loaded; i++) {
            loaded = checkKsuLoaded();
            if (!loaded) {
                try { Thread.sleep(400); } catch (InterruptedException ignored) { }
            }
        }
        if (!loaded) {
            log("ksud 加载失败。rootd 还在的话点「补救：只拉起 KernelSU」重试");
            log("  仍不行则检查 ksud：" + khleakPath + " su -c \"ls -l /data/local/tmp/ksud\"");
            setStatus(State.WARN, "KernelSU 未加载", "看日志确认 ksud 路径");
        } else {
            log("su 通道已切换到 KernelSU（/system/bin/su 出现后不再需要 rootd）");
            setStatus(State.OK, "KernelSU 已加载", "重启后失效");
        }
        return loaded;
    }


    /**
     * rootd 检测（精确版）。
     *
     * ⚠ 两个坑都要躲：
     *  1. 进程名是 NAME=khleak + ARGS="khleak rootd"，不是 khleak-rootd
     *  2. 检测命令自身的 cmdline 里含 "khleak rootd" 字面量，会被自己的 grep 匹配到
     *     → 必须排除 NAME=sh / NAME=grep 的 wrapper
     */
    /**
     * rootd 存活检测。
     * ⚠ 不要用 ps 猜进程名：rootd 是 NAME=khleak + ARGS="khleak rootd"，
     *   awk 里 $2 是 "khleak"（argv[0]）不是 "rootd"（曾经因此永远误报 down，白跑一轮）。
     * 最可靠的判据是**直接试通道**：khleak su -c 成功 = rootd 活着。
     */
    private boolean rootChannelUp() {
        final StringBuilder sb = new StringBuilder();
        shizuku.exec(new String[]{"sh", "-c",
                "'" + khleakPath + "' su -c 'echo CHANNEL_OK' 2>/dev/null"},
                line -> sb.append(line).append('\n'));
        return sb.toString().contains("CHANNEL_OK");
    }

    /**
     * khleak rootd 是否还在跑。
     * ⚠ 进程名是 NAME=khleak + ARGS="khleak rootd"，不是 khleak-rootd。
     *   khleak 自己也警告过：「pkill -f khleak-rootd 会零匹配：rootd 的 cmdline 是 "khleak rootd"」
     */
    private boolean rootdAlive() {
        return rootChannelUp();
    }

    /** 系统 su 是否真的可用（KSU 的 su 而非 khleak rootd 代理） */
    private boolean checkSuUsable() {
        final StringBuilder sb = new StringBuilder();
        shizuku.exec(new String[]{"sh", "-c",
                "(/data/adb/ksu/bin/su -c id 2>/dev/null || su -c id 2>/dev/null) | head -1"},
                line -> sb.append(line));
        return sb.toString().contains("uid=0");
    }

    private void cleanupInternal() {
        // ★ 守卫：kernelsu 没加载成功就绝不清理。
        //   khleak clean 会 rootd-stop —— rootd 是此时唯一的 root 通道，
        //   杀了就白跑（实测踩过：检测误报 rootd=down → 清理把 rootd 停了）。
        if (!checkKsuLoaded()) {
            log("⚠ kernelsu 未加载，跳过清理（khleak clean 会停掉 rootd，那是唯一补救通道）");
            log("  要清理：先加载 KernelSU，或直接重启手机");
            return;
        }
        // 1) 先 restore 恢复 /data/local/tmp（0777 是持久修改，早恢复早安全）
        log("$ khleak restore");
        TaskRunner.Result r1 = runner.run(new String[]{khleakPath, "restore"}, this::log, null);
        if (!okOf(r1, null)) log("（restore 未成功，最后会用 su chmod 兜底）");

        // 2) clean 清探针（依赖 rootd，必须在杀 rootd 之前）
        log("$ khleak clean");
        runner.run(new String[]{khleakPath, "clean"}, this::log, null);

        // 3) 收尾 rootd。注意 khleak clean 自己会做 rootd-stop，可能已经退出，
        //    所以先查还在不在；只有确实还在、且 su 不可用时才保留它。
        if (rootdAlive()) {
            if (checkSuUsable()) {
                // 用 khleak 自带的 rootd-stop（它走 socket 让 rootd 自杀，比 pkill 稳）；
                // 没有 socket 时再退到按 ARGS 精确 kill。
                log("$ khleak rootd-stop");
                shizuku.exec(new String[]{"sh", "-c",
                        "'" + khleakPath + "' rootd-stop 2>&1 | tail -3; sleep 0.5;"
                      + " ps -A -o NAME=,ARGS= 2>/dev/null"
                      + " | awk '$1==\"khleak\" && $2==\"rootd\" {f=1} END{print (f?\"rootd 仍在\":\"rootd 已清\")}'"},
                        this::log);
            } else {
                log("保留 khleak rootd：KSU 的 su 还不可用，它是当前唯一的 root 通道");
                log("  （要彻底清理：先让 su 可用，或重启手机）");
            }
        } else {
            log("rootd 已退出，无需处理");
        }

        log("$ 兜底收尾");
        shizuku.exec(new String[]{"sh", "-c",
                "(su -c 'chmod 0771 /data/local/tmp' 2>/dev/null"
              + " || /data/adb/ksu/bin/su -c 'chmod 0771 /data/local/tmp' 2>/dev/null"
              + " || echo 无 root，跳过) &&"
              + " for e in /sys/kernel/tracing/events/*/*/enable; do"
              + " test -w \"$e\" && echo 0 > \"$e\" 2>/dev/null; done; echo 清理结束"},
                this::log);
    }

    private void failResult(String msg) {
        setStatus(State.BAD, "失败", msg);
        log("✗ " + msg);
    }

    private void cycleKmi() {
        int idx = 0;
        for (int i = 0; i < KMI_CHOICES.length; i++)
            if (KMI_CHOICES[i].equals(kmi)) idx = i;
        kmi = KMI_CHOICES[(idx + 1) % KMI_CHOICES.length];
        kmiVal.setText(kmi);
        log("KMI 切换为 " + kmi);
    }
}
