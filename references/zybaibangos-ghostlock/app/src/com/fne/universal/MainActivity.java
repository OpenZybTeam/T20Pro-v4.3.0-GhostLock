package com.fne.universal;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewParent;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * GhostLock 4.19 提权专版（MT6771）。
 *
 * 这个 App 本身不含任何设备物料：没有内置 e、没有内置 sh。
 * 唯一入口是「导入完整 .frp 包」，导入后所有物料从 active_pkg/payload 读取。
 * 界面刻意不提供「单独替换 e / 单独替换 sh」，因为二者与 ko/符号表/偏移互相写死。
 *
 * v2.7：外观参照 ghostlock-app 的状态卡片 + 醒目主按钮层级，
 * 但功能与校验链完全不变（不引入 conf/profile 导入，仍只认整包 .frp）；
 * 另新增「日志自定义放置目录」——把屏幕日志追加写入用户指定目录。
 */
public class MainActivity extends Activity implements OnlineHelper.DetailHost {

    // v3.0：配色对齐上游 LSPrivilege / ghostlock-app（浅灰底 + 蓝强调 + 三态状态卡）
    private static final int BG = 0xFFF2F3F5, CARD = 0xFFFFFFFF, STROKE = 0x1A000000;
    private static final int ACCENT = 0xFF0D84FF, MINT = 0xFF36D167, WARN = 0xFFF5A623;
    private static final int TEXT = 0xFF17181A, DIM = 0xFF8A8E99, RED = 0xFFF72727;
    private static final int CARD_OK = 0xFFDFFAE4, CARD_WARN = 0xFFFFF0DB, CARD_ERR = 0xFFFEE2E2;
    private static final int CARD_OK_ICON = 0xFF36D167, CARD_WARN_ICON = 0xFFF5A623, CARD_ERR_ICON = 0xFFF72727;
    private static final int LOG_BG = 0xFF0B1220, LOG_TEXT = 0xFFD6DEEB, LOG_DIM = 0xFF6B7A90;
    private static final String PREF = "fne_ui";
    private static final String KEY_LOG_DIR = "log_dir";
    private static final String KEY_MANAGER = "manager_pkg";   // v3.0：选中的 KSU 管理器包名
    private static final String LOG_FILE = "fne_app_log.txt";
    private static final String BUILTIN_FRP = "MT6771-4.19.191.frp";  // assets/ 内置包（纯 4.19 专版）
    private static final int REQ_SHIZUKU = 1001;
    /** 屏幕日志最多保留行数，超出裁剪前半，避免提权脚本长输出把 TextView 撑到 OOM。 */
    private static final int MAX_LOG_LINES = 2000;
    private static final int KEEP_LOG_LINES = 1200;

    private TextView status, logView, logDirView, statusIcon, managerSummaryView;
    private LinearLayout pkgList;
    private View statusCard;
    /** v3.4：根容器（液态玻璃光斑背景层）+ 二级界面浮层 + 页签滑块。 */
    private FrameLayout rootFrame, detailOverlay;
    private View tabIndicator;
    private TextView detailBody;   // 二级详情页正文（供「复制」按钮取文本）
    /** v3.2 多层界面：4 个页面（主页/包管理/设置/日志）+ 底部页签栏切换显隐。 */
    private View[] pages;
    private TextView[] tabLabels;
    private int currentTab = 0;
    private boolean uiReady = false;   // 首次 build 期间切页不播动画
    private String managerLabel = "自动匹配";
    private ScrollView logScroll;
    private File selected = null;
    private final Handler ui = new Handler(Looper.getMainLooper());
    /** v3.9：二级页动画令牌。每次开/关页自增，延时动画回调只对最新令牌生效，
     *  防止「关页动画未结束就开新页」时旧回调把新页 removeAllViews 清空。 */
    private int detailAnimToken = 0;
    private File filesDir;
    private SharedPreferences prefs;
    private String logDir = null;              // null = 只显示不落盘
    private boolean logToFileFailed = false;   // 落盘失败只提示一次，不刷屏、不影响主流程
    private int logLineCount = 0;
    /** 一键提权流水的重入锁：防止连点/授权回调重复触发导致提权脚本跑多遍。 */
    private final AtomicBoolean flowRunning = new AtomicBoolean(false);
    /** v3.9：一键提权的整个前置阶段（自动拉起 Shizuku / 等 binder / 请求授权）也加锁。
     *  此前只有 runPrivilegedFlow 有锁，连点主按钮会起多个线程并发拉起授权弹窗。 */
    private final AtomicBoolean oneClickRunning = new AtomicBoolean(false);
    private final AtomicBoolean builtinInstalling = new AtomicBoolean(false);
    /** v4.0：双档包（4.19）precheck 通过后、等待二次确认期间置位，
     *  防止用户在确认框弹出期间重复点一键提权。live 结束或取消时清除。 */
    private final AtomicBoolean pendingLiveConfirm = new AtomicBoolean(false);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        filesDir = getFilesDir();
        prefs = getSharedPreferences(PREF, MODE_PRIVATE);
        String saved = prefs.getString(KEY_LOG_DIR, null);
        if (saved != null && new File(saved).isDirectory()) logDir = saved;
        setContentView(buildLayout());
        applyFullscreen();   // v3.2：透明状态栏 + 内容延伸到顶（头部按状态栏高度留白）
        // 第七轮：Shizuku 官方库 PERMISSION_LISTENERS 是 java.util.List + List.add（不去重）。
        // 全生命周期只在这里注册一次，onDestroy 里移除；绝不能在每次点击时 add，
        // 否则一次授权会被分发 N 次 → 一键提权流水跑 N 遍 → 污染累积 fne_run.log。
        ShizukuHelper.removeRequestPermissionResultListener(shizukuPermListener);
        ShizukuHelper.addRequestPermissionResultListener(shizukuPermListener);
        updateLogDirView();
        updateManagerView();
        log("GhostLock · 4.19 专版 v1.0 已启动（MT6771 / 液态玻璃 UI / precheck+二次确认）");
        log("内置 MT6771-4.19.191 物料包 —— 首次启动自动校验就位；提权属概率事件、live 有 panic 风险");
        log("仅供自有设备安全研究；一键提权先跑 precheck 门控，确认后才 live");
        if (logDir != null) log("日志落盘: " + logDir + "/" + LOG_FILE);
        if (!hasAllFilesAccess()) {
            log("⚠ 未获得「所有文件访问权限」—— 点状态卡片或「⚙ 授权」开启，否则扫描不到 .frp");
        }
        if (!ShizukuHelper.available())
            log("ℹ Shizuku 未运行 —— 「一键提权」需要先激活 Shizuku（无线调试）");
        else if (!ShizukuHelper.permissionGranted())
            log("ℹ Shizuku 未授权 —— 点「一键提权」会弹出授权请求");
        refreshStatus();
        scan();
        autoInstallBuiltin();   // 后台就位内置包，完成后自刷状态（已激活则跳过，手动导入优先）
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshStatus();   // 从系统授权页返回时立即刷新状态
    }

    /**
     * 首次启动自动就位内置 .frp（纯 4.19 专版 APK 自带 MT6771-4.19.191 物料包）。
     * 走与手动导入完全相同的 {@link Frp#install} 校验链 —— 不因为「内置」就跳过任何检查。
     * 已有激活包时跳过：手动导入优先，不覆盖用户自己选的包。
     *
     * 并发/清理（第八轮 A1/A2）：
     * - builtinInstalling 守卫：Activity 重建（旋转屏等）不会双开本流程；
     * - tmp 名带 nanoTime 唯一化：即便并发也不会互踩同一个文件；
     * - finally 必删 tmp：写盘中断/校验异常不给 cacheDir 留 9MB 残渣。
     */
    private void autoInstallBuiltin() {
        if (Frp.hasActive(filesDir)) return;
        if (!builtinInstalling.compareAndSet(false, true)) return;   // 已有一次在跑
        log("正在就位内置包 " + BUILTIN_FRP + " …（自动校验导入，约 1 秒）");
        new Thread(new Runnable() {
            public void run() {
                java.io.InputStream in = null;
                java.io.OutputStream out = null;
                File tmp = null;
                try {
                    tmp = new File(getCacheDir(), "builtin-" + System.nanoTime() + ".frp");
                    in = getAssets().open(BUILTIN_FRP);
                    out = new java.io.FileOutputStream(tmp);
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                    out.close();
                    out = null;
                    final Frp.Result r = Frp.install(tmp, filesDir);
                    ui.post(new Runnable() {
                        public void run() {
                            for (String l : r.lines) log(l);
                            log(r.ok
                                    ? "✓ 内置包已自动就位 —— 可直接点「▶ 一键提权」"
                                    : "✗ 内置包校验未通过（APK 可能损坏）—— 可手动导入 .frp");
                            refreshStatus();
                        }
                    });
                } catch (Throwable t) {
                    final String m = t.getClass().getSimpleName()
                            + " " + (t.getMessage() == null ? "" : t.getMessage());
                    ui.post(new Runnable() {
                        public void run() {
                            log("✗ 内置包就位失败: " + m);
                            log("  可手动导入 .frp（放到 /sdcard/Download/ 后「扫描包 → 导入完整包」）");
                            refreshStatus();
                        }
                    });
                } finally {
                    try { if (in != null) in.close(); } catch (Throwable ignored) {}
                    try { if (out != null) out.close(); } catch (Throwable ignored) {}
                    if (tmp != null) { try { tmp.delete(); } catch (Throwable ignored) {} }
                    builtinInstalling.set(false);
                }
            }
        }).start();
    }

    @Override
    protected void onDestroy() {
        // 静态 List 会持有本 Activity，销毁时必须解绑，避免泄漏与「界面已关仍在后台跑提权」
        ShizukuHelper.removeRequestPermissionResultListener(shizukuPermListener);
        super.onDestroy();
    }

    // ------------------------------------------------------------------ 权限

    /** Android 11+ 需要用户手动开启「所有文件访问权限」，只声明在 Manifest 里不够。 */
    private boolean hasAllFilesAccess() {
        if (Build.VERSION.SDK_INT < 30) return true;
        try {
            return android.os.Environment.isExternalStorageManager();
        } catch (Throwable t) {
            // 部分 ROM 在未授权时 /sdcard/Download 的 canRead() 也会返回 true，
            // 不能据此判定已授权；宁可按未授权提示，让用户去系统设置页确认
            return false;
        }
    }

    private void requestAllFiles() {
        try {
            Intent it = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:" + getPackageName()));
            startActivity(it);
        } catch (Throwable t) {
            try {
                startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
            } catch (Throwable t2) {
                toast("请在 设置→应用→本应用→权限 手动开启「所有文件访问权限」");
            }
        }
    }

    // ------------------------------------------------------------------ UI

    private View buildLayout() {
        rootFrame = new FrameLayout(this);
        // v3.4 液态玻璃：彩色光斑背景层（KSU 3.3.0 liquid/vibrancy 思路）
        rootFrame.addView(new Glass.Blobs(this), new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(0x00000000);   // 光斑背景透出来

        // ---- 顶栏：大标题（Miuix 顶栏风格）----
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.VERTICAL);
        header.setPadding(dp(20), dp(18) + statusBarHeight(), dp(20), dp(12));
        TextView title = new TextView(this);
        title.setText("GhostLock");
        title.setTextColor(TEXT);
        title.setTextSize(26);
        title.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        header.addView(title);
        TextView sub = new TextView(this);
        sub.setText("MT6771 · 4.19.191 提权专版");
        sub.setTextColor(DIM);
        sub.setTextSize(13);
        header.addView(sub);
        root.addView(header);

        // ---- v3.2 多层界面：内容区 5 页叠放，底部页签切换（不再一页全堆）----
        FrameLayout content = new FrameLayout(this);
        LinearLayout.LayoutParams lpc = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        pages = new View[5];
        pages[0] = buildHomePage();
        pages[1] = buildPkgPage();
        pages[2] = buildSettingsPage();
        pages[3] = buildLogPage();
        pages[4] = buildAboutPage();
        for (View p : pages) {
            p.setVisibility(View.GONE);
            content.addView(p);
        }
        pages[0].setVisibility(View.VISIBLE);
        root.addView(content, lpc);

        // ---- 底部页签栏（Miuix 底部导航）----
        root.addView(buildTabBar());
        rootFrame.addView(root, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        // ---- v3.4 二级界面浮层：结果展示页（替代弹窗），从右侧滑入 ----
        detailOverlay = new FrameLayout(this);
        detailOverlay.setVisibility(View.GONE);
        detailOverlay.setBackgroundColor(0xCCEDF1F7);   // 玻璃蒙层
        rootFrame.addView(detailOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        return rootFrame;
    }

    // ==================================================== v3.2 多层界面：页面构建

    /** 主页：三态状态卡 + 设备信息卡 + Run 大按钮。 */
    private View buildHomePage() {
        ScrollView sv = new ScrollView(this);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.VERTICAL);
        top.setPadding(dp(16), dp(8), dp(16), dp(16));
        statusCard = buildStatusCard();
        top.addView(statusCard);
        top.addView(buildDeviceInfoCard());
        top.addView(btnPrimary("运行", ACCENT, new View.OnClickListener() {
            public void onClick(View v) { doOneClick(); }
        }));
        sv.addView(top);
        return sv;
    }

    /** 包管理页：扫描 / 导入 / 释放 / 包信息 + 可导入 .frp 列表。 */
    private View buildPkgPage() {
        ScrollView sv = new ScrollView(this);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.VERTICAL);
        top.setPadding(dp(16), dp(8), dp(16), dp(16));
        LinearLayout tools = card();
        tools.addView(prefRow("从包库获取 .frp", "在线选包 → 自动下载 → 自动导入", new View.OnClickListener() {
            public void onClick(View v) { fetchFromRepo(); }
        }));
        tools.addView(divider());
        tools.addView(prefRow("扫描 .frp 包", "找本地可导入的完整包", new View.OnClickListener() {
            public void onClick(View v) { scan(); }
        }));
        tools.addView(divider());
        tools.addView(prefRow("导入完整包", "校验后激活", new View.OnClickListener() {
            public void onClick(View v) { doImport(); }
        }));
        tools.addView(divider());
        tools.addView(prefRow("释放物料", "10 项落盘", new View.OnClickListener() {
            public void onClick(View v) { doRelease(); }
        }));
        tools.addView(divider());
        tools.addView(prefRow("包信息", "二级页查看激活包详情", new View.OnClickListener() {
            public void onClick(View v) { doInfo(); }
        }));
        top.addView(tools);

        TextView listTitle = new TextView(this);
        listTitle.setText("可导入的 .frp 包");
        listTitle.setTextColor(DIM);
        listTitle.setTextSize(13);
        listTitle.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(18); lp.bottomMargin = dp(8);
        top.addView(listTitle, lp);
        pkgList = new LinearLayout(this);
        pkgList.setOrientation(LinearLayout.VERTICAL);
        top.addView(pkgList);
        sv.addView(top);
        return sv;
    }

    /** 设置页：Root 管理器 / Shizuku 状态（弹窗）/ 授权 / 复制命令（弹窗）/ 日志目录。 */
    private View buildSettingsPage() {
        ScrollView sv = new ScrollView(this);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.VERTICAL);
        top.setPadding(dp(16), dp(8), dp(16), dp(16));
        LinearLayout settings = card();
        settings.addView(prefRow("Root 管理器", managerLabel, new View.OnClickListener() {
            public void onClick(View v) { showManagerPicker(); }
        }, managerSummaryView = new TextView(this)));
        settings.addView(divider());
        settings.addView(prefRow("Shizuku 状态", "二级页查看通道状态", new View.OnClickListener() {
            public void onClick(View v) { showShizukuStatus(); }
        }));
        settings.addView(divider());
        settings.addView(prefRow("授权文件访问", "导入/释放需要", new View.OnClickListener() {
            public void onClick(View v) {
                if (!hasAllFilesAccess()) requestAllFiles();
                else {
                    refreshStatus();
                    toast("✓ 已有「所有文件访问」权限，状态已刷新");
                }
            }
        }));
        settings.addView(divider());
        settings.addView(prefRow("复制搬运命令", "二级页预览 + 复制到剪贴板", new View.OnClickListener() {
            public void onClick(View v) { doCopyMove(); }
        }));
        settings.addView(divider());
        settings.addView(prefRow("复制执行命令", "二级页预览 + 复制到剪贴板", new View.OnClickListener() {
            public void onClick(View v) { doExec(); }
        }));
        settings.addView(divider());
        settings.addView(prefRow("日志目录", "选择屏幕日志落盘目录", new View.OnClickListener() {
            public void onClick(View v) { chooseLogDir(); }
        }));
        top.addView(settings);
        sv.addView(top);
        return sv;
    }

    /** 日志页：深色日志面板（只留执行过程）+ 清空 + 落盘目录。 */
    private View buildLogPage() {
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(12), dp(8), dp(12), dp(12));

        LinearLayout logPanel = new LinearLayout(this);
        logPanel.setOrientation(LinearLayout.VERTICAL);
        logPanel.setPadding(dp(16), dp(10), dp(16), dp(12));
        // v3.4 深色玻璃日志面板（大圆角 + 内高光边）
        android.graphics.drawable.GradientDrawable lg =
                new android.graphics.drawable.GradientDrawable();
        lg.setColor(LOG_BG);
        lg.setCornerRadius(dp(20));
        lg.setStroke(dp(1), 0x22FFFFFF);
        logPanel.setBackgroundDrawable(lg);
        LinearLayout.LayoutParams lpLogPanel = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        logPanel.setLayoutParams(lpLogPanel);

        LinearLayout logHeader = new LinearLayout(this);
        logHeader.setOrientation(LinearLayout.HORIZONTAL);
        TextView logTitle = new TextView(this);
        logTitle.setText("运行日志（执行过程）");
        logTitle.setTextColor(LOG_DIM);
        logTitle.setTextSize(13);
        logTitle.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams lhp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        logHeader.addView(logTitle, lhp);
        TextView clearLog = new TextView(this);
        clearLog.setText("清空");
        clearLog.setTextColor(LOG_DIM);
        clearLog.setTextSize(12);
        clearLog.setPadding(dp(10), 0, 0, 0);
        clearLog.setClickable(true);
        clearLog.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { logView.setText(""); logLineCount = 0; }
        });
        logHeader.addView(clearLog);
        logPanel.addView(logHeader);
        logDirView = new TextView(this);
        logDirView.setTextColor(LOG_DIM);
        logDirView.setTextSize(10);
        logPanel.addView(logDirView);

        logView = new TextView(this);
        logView.setTextColor(LOG_TEXT);
        logView.setTextSize(11);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        logView.setPadding(0, dp(6), 0, 0);
        logScroll = new ScrollView(this);
        logScroll.addView(logView);
        LinearLayout.LayoutParams lp3 = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        logScroll.setMinimumHeight(dp(180));
        logPanel.addView(logScroll, lp3);
        page.addView(logPanel);
        return page;
    }

    /** 关于页：软件信息 / 功能概览 / 使用声明 / 仓库链接。 */
    private View buildAboutPage() {
        ScrollView sv = new ScrollView(this);
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.VERTICAL);
        top.setPadding(dp(16), dp(8), dp(16), dp(16));

        LinearLayout c1 = card();
        c1.addView(deviceInfoItem("GhostLock · 4.19 专版", "MT6771 · 4.19.191 · 内核竞态提权"));
        c1.addView(deviceInfoItem("版本", appVersionInfo() + " · 多页签 UI"));
        c1.addView(deviceInfoItem("包名", "com.edge.Jinglian.fne419"));
        top.addView(c1);

        LinearLayout c2 = card();
        addCardMargin(c2, 12);
        c2.addView(deviceInfoItem("内置物料包", BUILTIN_FRP));
        c2.addView(deviceInfoItem("支持", "整包 .frp 导入 · Shizuku 一键提权 · 多版本 KSU（KernelSU/Next · SukiSU Nova/Ultra · APatch…）"));
        top.addView(c2);

        LinearLayout c3 = card();
        addCardMargin(c3, 12);
        c3.addView(deviceInfoItem("使用声明",
                "仅供安全研究与自有设备测试使用。提权依赖内核竞态（CVE-2026-43499），\n"
                + "属概率性事件，可能触发设备重启；请自行承担风险。\n"
                + "fne_local.sh / e 为预编译物料，App 只负责搬运与执行，\n"
                + "不保证特定内核版本必然提权成功。"));
        top.addView(c3);

        LinearLayout c4 = card();
        addCardMargin(c4, 12);
        c4.addView(deviceInfoItem("开源仓库", "github.com/caodaxian007/zybaibangos-ghostlock"));
        c4.addView(deviceInfoItem("界面风格", "参照 GhostLock 1.2（Miuix / HyperOS）"));
        top.addView(c4);

        LinearLayout c5 = card();
        addCardMargin(c5, 12);
        c5.addView(prefRow("检查更新", "从 GitHub Release 检测新版并安装", new View.OnClickListener() {
            public void onClick(View v) {
                OnlineHelper.checkUpdate(MainActivity.this, new OnlineHelper.Sink() {
                    public void log(String line) { MainActivity.this.log(line); }
                });
            }
        }));
        c5.addView(divider());
        c5.addView(prefRow("打开发布页", "浏览器查看 GitHub Releases", new View.OnClickListener() {
            public void onClick(View v) {
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW,
                            Uri.parse("https://github.com/caodaxian007/zybaibangos-ghostlock/releases")));
                } catch (Throwable t) { toast("无法打开浏览器"); }
            }
        }));
        top.addView(c5);

        sv.addView(top);
        return sv;
    }

    /** 底部页签栏：主页 / 包 / 设置 / 日志 / 关于（v3.4 玻璃底 + 弹簧滑块）。 */
    private View buildTabBar() {
        FrameLayout wrap = new FrameLayout(this);
        wrap.setBackgroundColor(0xEFFFFFFF);   // v3.4 半透明玻璃底（放在容器上，避免挡住滑块）
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setBackgroundColor(0x00000000);   // 文字层透明，滑块才能从底下透出来
        bar.setPadding(0, dp(6), 0, dp(8));
        LinearLayout.LayoutParams bp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bar.setLayoutParams(bp);

        // 弹簧滑块：圆角胶囊，随页签左右滑动（动画参数 KSU 3.3.0 PagerNavigationSpring）
        // 图层顺序（FrameLayout 后加者在上）：滑块 → 文字 → 顶部高光线
        tabIndicator = new View(this);
        android.graphics.drawable.GradientDrawable pg =
                new android.graphics.drawable.GradientDrawable();
        pg.setColor(0x220D84FF);
        pg.setCornerRadius(dp(12));
        tabIndicator.setBackgroundDrawable(pg);
        FrameLayout.LayoutParams ip = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(32));
        ip.gravity = Gravity.TOP | Gravity.LEFT;
        safeAddView(wrap, tabIndicator, ip);
        tabIndicator.setAlpha(0f);   // 首帧量完宽度后再显示

        String[] titles = {"主页", "包", "设置", "日志", "关于"};
        tabLabels = new TextView[titles.length];
        for (int i = 0; i < titles.length; i++) {
            final int idx = i;
            TextView t = new TextView(this);
            t.setText(titles[i]);
            t.setTextSize(12);
            t.setGravity(Gravity.CENTER);
            t.setPadding(0, dp(8), 0, dp(8));
            t.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) { switchTab(idx); }
            });
            pressFeedback(t);
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            bar.addView(t, p);
            tabLabels[i] = t;
        }
        // bar 只能 addView 一次（重复 addView 会抛 IllegalStateException → 启动闪退）
        // 显式传 FrameLayout.LayoutParams，避免 LinearLayout 参数被隐式转换后坐标系漂移
        safeAddView(wrap, bar, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // 顶部高光线（最后加入盖在最上层）
        View hair = new View(this);
        hair.setBackgroundColor(0x14000000);
        FrameLayout.LayoutParams hl = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        safeAddView(wrap, hair, hl);

        wrap.post(new Runnable() {
            public void run() { moveIndicator(currentTab, false); }
        });
        switchTab(0);
        return wrap;
    }

    /** 滑块跟随页签：带弹簧插值的平移（isUser=false 时不播动画直接落位）。 */
    /** 滑块跟随页签：以标签实际坐标对齐（x/y/宽高都跟文字走），避免「滑块钉在顶部、和文字错位」。 */
    private void moveIndicator(int idx, boolean animate) {
        if (tabIndicator == null || tabLabels == null || idx >= tabLabels.length) return;
        View target = tabLabels[idx];
        int w = target.getWidth(), h = target.getHeight();
        if (w <= 0 || h <= 0) return;
        View bar = (View) target.getParent();
        if (bar == null) return;
        int padX = dp(8), padY = dp(2);
        // 标签坐标 → wrap 坐标（target 在 bar 内，bar 在 wrap 内；bar 的 getLeft/Top 也要算上）
        float x = bar.getLeft() + target.getLeft() - padX / 2f;
        int top = bar.getTop() + target.getTop() - padY;
        FrameLayout.LayoutParams ip =
                (FrameLayout.LayoutParams) tabIndicator.getLayoutParams();
        ip.width = w + padX;
        ip.height = h + padY * 2;
        ip.gravity = Gravity.TOP | Gravity.LEFT;
        ip.topMargin = Math.max(0, top);
        tabIndicator.setLayoutParams(ip);
        if (animate) {
            tabIndicator.animate().translationX(x).setDuration(260)
                    .setInterpolator(new Glass.Spring()).start();
        } else {
            tabIndicator.setTranslationX(x);
        }
        tabIndicator.setAlpha(1f);
    }

    /** 页签切换：5 页显隐 + 左右滑入/淡出动画 + 滑块弹簧跟随；进日志页平滑滚到底。 */
    private void switchTab(int idx) {
        final int old = currentTab;
        currentTab = idx;
        for (int i = 0; i < tabLabels.length; i++) {
            boolean sel = i == idx;
            tabLabels[i].setTextColor(sel ? ACCENT : DIM);
            tabLabels[i].setTypeface(sel ? android.graphics.Typeface.DEFAULT_BOLD
                    : android.graphics.Typeface.DEFAULT);
        }
        moveIndicator(idx, uiReady && old != idx);   // v3.4 滑块弹簧跟随
        boolean animate = uiReady && old != idx;
        boolean forward = idx > old;
        for (int i = 0; i < pages.length; i++) {
            if (i == idx) continue;
            if (animate && i == old && pages[i].getVisibility() == View.VISIBLE) {
                final View out = pages[i];
                out.animate().translationX(forward ? -dp(48) : dp(48)).alpha(0f)
                        .setDuration(180).withEndAction(new Runnable() {
                            public void run() {
                                out.setVisibility(View.GONE);
                                out.setTranslationX(0f);
                                out.setAlpha(1f);
                            }
                        }).start();
            } else {
                pages[i].setVisibility(View.GONE);
            }
        }
        View in = pages[idx];
        in.setVisibility(View.VISIBLE);
        if (animate) {
            in.setTranslationX(forward ? dp(64) : -dp(64));
            in.setAlpha(0f);
            in.animate().translationX(0f).alpha(1f).setDuration(300)
                    .setInterpolator(new Glass.Spring()).start();
        }
        if (idx == 3 && logScroll != null) {
            logScroll.post(new Runnable() {
                public void run() { logScroll.smoothScrollTo(0, Math.max(0, logView.getBottom())); }
            });
        }
        uiReady = true;
    }

    /** v3.2 全屏沉浸：透明状态栏 + 内容延伸到顶；头部按状态栏高度留白不遮字。 */
    private void applyFullscreen() {
        try {
            if (Build.VERSION.SDK_INT >= 21) getWindow().setStatusBarColor(0x00000000);
            if (Build.VERSION.SDK_INT >= 23) {
                getWindow().getDecorView().setSystemUiVisibility(
                        View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                                | View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
            }
        } catch (Throwable ignored) {}
    }

    private int statusBarHeight() {
        try {
            int id = getResources().getIdentifier("status_bar_height", "dimen", "android");
            return id > 0 ? getResources().getDimensionPixelSize(id) : dp(24);
        } catch (Throwable t) { return dp(24); }
    }

    /** 动态版本串：显示永远与实际打包版本一致（修「上面版本号忘了更新」类问题）。 */
    private String appVersionInfo() {
        try {
            android.content.pm.PackageInfo pi =
                    getPackageManager().getPackageInfo(getPackageName(), 0);
            return pi.versionName + " · versionCode " + pi.versionCode;
        } catch (Throwable t) {
            return "3.8 · versionCode 38";
        }
    }

    /** 按压反馈动画：轻缩放 + 弹性回弹（v3.4 释放用回弹插值，手感更接近液态玻璃）。 */
    private void pressFeedback(View v) {
        v.setOnTouchListener(new View.OnTouchListener() {
            public boolean onTouch(View t, android.view.MotionEvent ev) {
                switch (ev.getAction()) {
                    case android.view.MotionEvent.ACTION_DOWN:
                        t.animate().scaleX(0.95f).scaleY(0.95f).alpha(0.88f)
                                .setDuration(80).setInterpolator(null).start();
                        break;
                    case android.view.MotionEvent.ACTION_UP:
                    case android.view.MotionEvent.ACTION_CANCEL:
                        t.animate().scaleX(1f).scaleY(1f).alpha(1f)
                                .setDuration(240).setInterpolator(new Glass.Spring()).start();
                        break;
                }
                return false;
            }
        });
    }

    /**
     * v3.4 二级界面：结果类信息不再弹窗，改为从右侧滑入的详情页（带返回箭头）。
     * 动画沿用主人认可的左右翻页手感，弹簧参数同 KSU 3.3.0 PagerNavigationSpring。
     */
    private void showResultDialog(String title, String message) {
        showDetail(title, message);
    }

    /** 打开二级详情页：玻璃标题栏 + 可滚动正文 + 复制按钮；再点返回键/箭头滑出。 */
    @Override
    public void showDetail(String title, String message) {
        TextView body = new TextView(this);
        body.setText(message == null ? "" : message);
        body.setTextColor(TEXT);
        body.setTextSize(12);
        body.setTypeface(android.graphics.Typeface.MONOSPACE);
        body.setTextIsSelectable(true);
        body.setPadding(dp(16), dp(12), dp(16), dp(12));
        showDetailPage(title, body, "复制", new View.OnClickListener() {
            public void onClick(View v) {
                copy(detailBody == null ? "" : detailBody.getText().toString());
            }
        }, null, null);
    }

    /** v3.4：确认型二级页（正/副两个动作按钮），替代 AlertDialog 确认框。 */
    @Override
    public void showDetailConfirm(String title, String message, String posLabel, final Runnable posAction) {
        TextView body = new TextView(this);
        body.setText(message == null ? "" : message);
        body.setTextColor(TEXT);
        body.setTextSize(12);
        body.setTypeface(android.graphics.Typeface.MONOSPACE);
        body.setTextIsSelectable(true);
        body.setPadding(dp(16), dp(12), dp(16), dp(12));
        showDetailPage(title, body, posLabel, new View.OnClickListener() {
            public void onClick(View v) {
                closeDetail();
                if (posAction != null) posAction.run();
            }
        }, "稍后", null);
    }

    /** v3.10：下载进度二级页——不关页、实时百分比 + 进度条 + 字节数。
     *  进度回调在后台线程触发，统一 ui.post 回主线程刷新（避免跨线程改 View）。 */
    @Override
    public void startDownload(final String title, final String url, final String tag,
                              final OnlineHelper.Sink sink) {
        final LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(16), dp(18), dp(16), dp(16));

        final TextView pctText = new TextView(this);
        pctText.setTextColor(ACCENT);
        pctText.setTextSize(36);
        pctText.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        pctText.setText("0%");

        final ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        bar.setProgress(0);
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        blp.topMargin = dp(16);
        bar.setLayoutParams(blp);

        final TextView hint = new TextView(this);
        hint.setTextColor(TEXT);
        hint.setTextSize(12);
        hint.setTypeface(android.graphics.Typeface.MONOSPACE);
        hint.setText("准备下载（代理站优先，失败自动回退直连）…");
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hlp.topMargin = dp(12);
        hint.setLayoutParams(hlp);

        body.addView(pctText);
        body.addView(bar);
        body.addView(hint);
        // 底部只留「返回」——下载在后台继续，用户可随时退出本页，回来进度还在走
        showDetailPage(title, body, "返回（后台继续下载）", new View.OnClickListener() {
            public void onClick(View v) { closeDetail(); }
        }, null, null);

        OnlineHelper.ProgressSink ps = new OnlineHelper.ProgressSink() {
            public void log(String line) { MainActivity.this.log(line); }
            public void onProgress(final int pct, final long done, final long total) {
                ui.post(new Runnable() {
                    public void run() {
                        pctText.setText(pct + "%");
                        bar.setProgress(pct);
                        if (total > 0) {
                            hint.setText(fmtBytes(done) + " / " + fmtBytes(total) + "（" + pct + "%）");
                        } else {
                            hint.setText("已下载 " + fmtBytes(done) + " …");
                        }
                    }
                });
            }
            public void onDone(final File f) {
                ui.post(new Runnable() {
                    public void run() {
                        pctText.setText("100%");
                        bar.setProgress(100);
                        hint.setText("✓ 下载完成，正在拉起安装器 …\n" + f.getName());
                    }
                });
            }
            public void onFail(final String msg) {
                ui.post(new Runnable() {
                    public void run() { hint.setText("✗ " + msg + "\n可回「设置 → 打开发布页」手动下载"); }
                });
            }
        };
        OnlineHelper.startUpdateDownload(MainActivity.this, url, tag, sink, ps);
    }

    private static String fmtBytes(long b) {
        if (b >= 1024L * 1024L) return (b / 1048576) + "." + ((b % 1048576) / 100000) + " MB";
        if (b >= 1024L) return (b / 1024) + " KB";
        return b + " B";
    }

    /** 表单型二级页：正文区可替换（如 EditText），底部可挂 1~2 个动作按钮。 */
    void showDetailPage(String title, final View body,
                        String btn1Label, View.OnClickListener btn1,
                        String btn2Label, View.OnClickListener btn2) {
        // v3.9：开新页即作废旧页的延时清理回调（否则 closeDetail 的 200ms
        // withEndAction 会在新页显示后触发，把新页 removeAllViews 掉）。
        detailAnimToken++;
        detailOverlay.animate().cancel();
        detailOverlay.removeAllViews();
        detailBody = (body instanceof TextView) ? (TextView) body : null;
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(16), dp(12) + statusBarHeight(), dp(16), dp(16));

        // 标题栏：‹ 返回 + 标题
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        TextView back = new TextView(this);
        back.setText("‹");
        back.setTextSize(28);
        back.setTextColor(ACCENT);
        back.setPadding(dp(6), dp(4), dp(12), dp(4));
        back.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { closeDetail(); }
        });
        pressFeedback(back);
        bar.addView(back);
        TextView t = new TextView(this);
        t.setText(title == null ? "" : title);
        t.setTextColor(TEXT);
        t.setTextSize(20);
        t.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        bar.addView(t, new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        page.addView(bar);

        // 玻璃正文卡
        if (body.getPaddingLeft() == 0) body.setPadding(dp(16), dp(12), dp(16), dp(12));
        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.setBackgroundDrawable(Glass.card(this, dp(20)));
        safeAddView(wrap, body);
        ScrollView sv = new ScrollView(this);
        safeAddView(sv, wrap);
        LinearLayout.LayoutParams svl = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f);
        svl.topMargin = dp(10);
        page.addView(sv, svl);

        // 底部动作按钮（可选）
        if (btn1Label != null || btn2Label != null) {
            LinearLayout acts = new LinearLayout(this);
            acts.setOrientation(LinearLayout.HORIZONTAL);
            LinearLayout.LayoutParams al = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(46));
            al.topMargin = dp(10);
            acts.setLayoutParams(al);
            if (btn1Label != null) {
                Button b1 = new Button(this);
                b1.setText(btn1Label);
                b1.setTextColor(0xFFFFFFFF);
                b1.setTextSize(14);
                b1.setAllCaps(false);
                b1.setBackgroundDrawable(Glass.button(this, dp(22), ACCENT));
                b1.setOnClickListener(btn1);
                pressFeedback(b1);
                LinearLayout.LayoutParams p1 = new LinearLayout.LayoutParams(0,
                        ViewGroup.LayoutParams.MATCH_PARENT, btn2Label == null ? 1f : 1f);
                if (btn2Label != null) p1.rightMargin = dp(8);
                acts.addView(b1, p1);
            }
            if (btn2Label != null) {
                Button b2 = new Button(this);
                b2.setText(btn2Label);
                b2.setTextColor(ACCENT);
                b2.setTextSize(14);
                b2.setAllCaps(false);
                b2.setBackgroundDrawable(Glass.button(this, dp(22), 0xFFEAF2FF));
                b2.setOnClickListener(btn2 != null ? btn2 : new View.OnClickListener() {
                    public void onClick(View v) { closeDetail(); }
                });
                pressFeedback(b2);
                acts.addView(b2, new LinearLayout.LayoutParams(0,
                        ViewGroup.LayoutParams.MATCH_PARENT, 1f));
            }
            page.addView(acts);
        }

        safeAddView(detailOverlay, page, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        detailOverlay.setVisibility(View.VISIBLE);
        // 右侧滑入 + 弹簧回弹（与页签翻页同手感）
        int w = getResources().getDisplayMetrics().widthPixels;
        detailOverlay.setTranslationX(w * 0.35f);
        detailOverlay.setAlpha(0f);
        detailOverlay.animate().translationX(0f).alpha(1f)
                .setDuration(280).setInterpolator(new Glass.Spring()).start();
    }

    /** 关闭二级详情页：向右滑出。 */
    private void closeDetail() {
        if (detailOverlay == null || detailOverlay.getVisibility() != View.VISIBLE) return;
        final int token = ++detailAnimToken;   // v3.9：本次关闭的令牌
        int w = getResources().getDisplayMetrics().widthPixels;
        detailOverlay.animate().translationX(w * 0.35f).alpha(0f)
                .setDuration(200).withEndAction(new Runnable() {
                    public void run() {
                        // v3.9：若期间又开了新页（令牌已变），绝不能清理新页。
                        if (token != detailAnimToken) return;
                        detailOverlay.setVisibility(View.GONE);
                        detailOverlay.removeAllViews();
                    }
                }).start();
    }

    /**
     * v3.4 二级选择页：选项列表（替代 AlertDialog 单选/列表弹窗）。
     * 点选一行即回调并滑出；checkedIndex 高亮当前项。
     */
    private void showChoiceDetail(String title, String[] items, int checkedIndex,
                                  final OnPickListener onPick) {
        detailAnimToken++;
        detailOverlay.animate().cancel();
        detailOverlay.removeAllViews();
        LinearLayout page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(16), dp(12) + statusBarHeight(), dp(16), dp(16));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        TextView back = new TextView(this);
        back.setText("‹");
        back.setTextSize(28);
        back.setTextColor(ACCENT);
        back.setPadding(dp(6), dp(4), dp(12), dp(4));
        back.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { closeDetail(); }
        });
        pressFeedback(back);
        bar.addView(back);
        TextView t = new TextView(this);
        t.setText(title == null ? "" : title);
        t.setTextColor(TEXT);
        t.setTextSize(20);
        t.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        bar.addView(t);
        page.addView(bar);

        ScrollView sv = new ScrollView(this);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setBackgroundDrawable(Glass.card(this, dp(20)));
        list.setPadding(dp(6), dp(6), dp(6), dp(6));
        for (int i = 0; i < items.length; i++) {
            final int idx = i;
            final String label = items[i];
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(14), dp(14), dp(14), dp(14));
            row.setClickable(true);
            final boolean checked = (i == checkedIndex);
            row.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) {
                    closeDetail();
                    if (onPick != null) onPick.onPick(idx, label);
                }
            });
            TextView mark = new TextView(this);
            mark.setText(checked ? "●" : "○");
            mark.setTextSize(14);
            mark.setTextColor(checked ? ACCENT : DIM);
            LinearLayout.LayoutParams ml = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            ml.rightMargin = dp(10);
            row.addView(mark, ml);
            TextView lab = new TextView(this);
            lab.setText(label);
            lab.setTextSize(14);
            lab.setTextColor(checked ? ACCENT : TEXT);
            row.addView(lab, new LinearLayout.LayoutParams(0,
                    ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            pressFeedback(row);
            list.addView(row);
            if (i < items.length - 1) list.addView(divider());
        }
        safeAddView(sv, list);
        page.addView(sv, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        safeAddView(detailOverlay, page, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        detailOverlay.setVisibility(View.VISIBLE);
        int w = getResources().getDisplayMetrics().widthPixels;
        detailOverlay.setTranslationX(w * 0.35f);
        detailOverlay.setAlpha(0f);
        detailOverlay.animate().translationX(0f).alpha(1f)
                .setDuration(280).setInterpolator(new Glass.Spring()).start();
    }

    /** 二级选择页的点选回调。 */
    private interface OnPickListener { void onPick(int index, String label); }

    @Override
    public void onBackPressed() {
        if (detailOverlay != null && detailOverlay.getVisibility() == View.VISIBLE) {
            closeDetail();   // 二级界面优先消费返回键
            return;
        }
        super.onBackPressed();
    }

    /** 三态激活状态卡：1.2 签名元素——彩色底 + 右下角超大图标 + 标题/副标题。 */
    private View buildStatusCard() {
        FrameLayout frame = new FrameLayout(this);
        LinearLayout.LayoutParams fp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        fp.bottomMargin = dp(12);
        frame.setLayoutParams(fp);
        // 右下角超大装饰图标（1.2: size 110dp, offset x27 y31）
        statusIcon = new TextView(this);
        statusIcon.setText("✓");
        statusIcon.setTextSize(64);
        statusIcon.setTextColor(CARD_OK_ICON);
        statusIcon.setGravity(Gravity.RIGHT);
        FrameLayout.LayoutParams ip = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ip.gravity = Gravity.BOTTOM | Gravity.RIGHT;
        ip.rightMargin = dp(10); ip.bottomMargin = dp(-6);
        frame.addView(statusIcon, ip);
        // 前景内容
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(16), dp(14), dp(72), dp(14));
        status = new TextView(this);
        status.setTextColor(TEXT);
        status.setTextSize(13);
        status.setLineSpacing(dp(3), 1.1f);
        content.addView(status);
        FrameLayout.LayoutParams cp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        frame.addView(content, cp);
        // 可点击（点卡片：授权/刷新）
        frame.setClickable(true);
        frame.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) {
                if (!hasAllFilesAccess()) requestAllFiles();
                else { refreshStatus(); toast("状态已刷新"); }
            }
        });
        return frame;
    }

    /** 设备信息卡：1.2 DeviceInfoCard，标题 18sp Medium + 副标题 14sp 68% 透明度。 */
    private LinearLayout buildDeviceInfoCard() {
        LinearLayout c = card();
        addCardMargin(c, 12);
        String kv;
        try { kv = System.getProperty("os.version", "unknown"); }
        catch (Throwable t) { kv = "unknown"; }
        c.addView(deviceInfoItem("目标设备", "MT6771 / Android 12 / 4.19.191"));
        c.addView(deviceInfoItem("内核", kv));
        c.addView(deviceInfoItem("版本", appVersionInfo()));
        return c;
    }

    private LinearLayout deviceInfoItem(String title, String value) {
        LinearLayout item = new LinearLayout(this);
        item.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams ip = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ip.bottomMargin = dp(14);
        item.setLayoutParams(ip);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(TEXT);
        t.setTextSize(18);
        t.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        item.addView(t);
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextColor(DIM);
        v.setTextSize(14);
        v.setPadding(0, dp(2), 0, 0);
        item.addView(v);
        return item;
    }

    /** ArrowPreference 设置行：标题 + 副标题 + 右箭头。 */
    private View prefRow(String title, String summary, View.OnClickListener l) {
        return prefRow(title, summary, l, null);
    }

    private View prefRow(String title, String summary, View.OnClickListener l, TextView summaryHolder) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(4), dp(13), dp(4), dp(13));
        row.setClickable(true);
        row.setOnClickListener(l);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        TextView t = new TextView(this);
        t.setText(title);
        t.setTextColor(TEXT);
        t.setTextSize(15);
        col.addView(t);
        TextView s = summaryHolder != null ? summaryHolder : new TextView(this);
        s.setText(summary);
        s.setTextColor(DIM);
        s.setTextSize(12);
        s.setPadding(0, dp(2), 0, 0);
        col.addView(s);
        row.addView(col, cp);
        TextView arrow = new TextView(this);
        arrow.setText("›");
        arrow.setTextColor(DIM);
        arrow.setTextSize(20);
        row.addView(arrow);
        pressFeedback(row);
        return row;
    }

    private View divider() {
        View d = new View(this);
        d.setBackgroundColor(STROKE);
        LinearLayout.LayoutParams dp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        dp.leftMargin = dp(4);
        d.setLayoutParams(dp);
        return d;
    }

    private void addCardMargin(View v, int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(top);
        v.setLayoutParams(p);
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(16), dp(12), dp(16), dp(12));
        // v3.4 液态玻璃卡：半透渐变面 + 外缘微阴影 + 大圆角
        c.setBackgroundDrawable(Glass.card(this, dp(20)));
        return c;
    }

    private LinearLayout row() {
        LinearLayout r = new LinearLayout(this);
        r.setOrientation(LinearLayout.HORIZONTAL);
        r.setPadding(0, dp(6), 0, 0);
        return r;
    }

    private Button btn(String text, int color, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(0xFFFFFFFF);
        b.setTextSize(12);
        b.setAllCaps(false);
        android.graphics.drawable.GradientDrawable g =
                new android.graphics.drawable.GradientDrawable();
        g.setColor(color); g.setCornerRadius(dp(8));
        b.setBackgroundDrawable(g);
        b.setOnClickListener(l);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        p.setMargins(dp(3), 0, dp(3), 0);
        b.setLayoutParams(p);
        return b;
    }

    /** 借鉴 ghostlock-app 的全宽醒目执行按钮（v3.4 玻璃渐变 + 胶囊圆角）。 */
    private Button btnPrimary(String text, int color, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(0xFFFFFFFF);
        b.setTextSize(15);
        b.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        b.setAllCaps(false);
        b.setBackgroundDrawable(Glass.button(this, dp(24), color));
        b.setOnClickListener(l);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(48));
        p.topMargin = dp(12); p.bottomMargin = dp(4);
        b.setLayoutParams(p);
        pressFeedback(b);
        return b;
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    /**
     * v3.5：防御性挂载——若 child 已挂在别的父节点上，先摘下来再挂。
     * 真机（HONOR 70 / MagicOS 8.0 / Android 14）onCreate 曾因
     * 「同一 View 被 addView 两次」抛 IllegalStateException: The specified child
     * already has a parent 直接闪退；这里兜底，杜绝同类崩溃。
     */
    private static void safeAddView(ViewGroup parent, View child) {
        if (child == null || parent == null) return;
        ViewParent p = child.getParent();
        if (p instanceof ViewGroup) ((ViewGroup) p).removeView(child);
        parent.addView(child);
    }

    private static void safeAddView(ViewGroup parent, View child, ViewGroup.LayoutParams lp) {
        if (child == null || parent == null) return;
        ViewParent p = child.getParent();
        if (p instanceof ViewGroup) ((ViewGroup) p).removeView(child);
        parent.addView(child, lp);
    }

    /** shell 参数加单引号，防包名/路径含空格或特殊字符。 */
    private static String shellQuote(String s) {
        return "'" + String.valueOf(s).replace("'", "'\\''") + "'";
    }

    // ---------------------------------------------------- 日志自定义放置目录

    private void chooseLogDir() {
        LinearLayout form = new LinearLayout(this);
        form.setOrientation(LinearLayout.VERTICAL);
        form.setPadding(dp(16), dp(12), dp(16), dp(12));
        TextView tip = new TextView(this);
        tip.setText("留空或点「关闭落盘」则只在屏幕显示。\n目录不存在会自动创建；界面日志按时间追加写入 <目录>/" + LOG_FILE + "。");
        tip.setTextColor(DIM);
        tip.setTextSize(12);
        form.addView(tip);
        final EditText et = new EditText(this);
        et.setHint("/sdcard/Download/fne_logs");
        et.setText(logDir == null ? "" : logDir);
        et.setSingleLine(true);
        et.setPadding(0, dp(10), 0, dp(6));
        form.addView(et);
        showDetailPage("日志放置目录", form,
                "保存并启用", new View.OnClickListener() {
                    public void onClick(View v) {
                        setLogDir(et.getText().toString());
                        closeDetail();
                    }
                },
                "关闭落盘", new View.OnClickListener() {
                    public void onClick(View v) {
                        setLogDir("");
                        closeDetail();
                    }
                });
    }

    private void setLogDir(String dir) {
        String d = dir == null ? "" : dir.trim();
        if (d.isEmpty()) {
            logDir = null;
            prefs.edit().remove(KEY_LOG_DIR).apply();
            logToFileFailed = false;
            updateLogDirView();
            log("日志落盘已关闭（仅屏幕显示）");
            return;
        }
        try {
            File f = new File(d);
            if (!f.isDirectory() && !f.mkdirs() && !f.isDirectory())
                throw new java.io.IOException("无法创建目录");
            // 先探针式写一行，确认目录真的可写，避免启用后每行都失败
            File probe = new File(f, LOG_FILE);
            appendLine(probe, "=== 日志落盘已启用 " + ts() + " ===");
            logDir = f.getAbsolutePath();
            prefs.edit().putString(KEY_LOG_DIR, logDir).apply();
            logToFileFailed = false;
            updateLogDirView();
            log("日志落盘目录: " + logDir + "/" + LOG_FILE);
        } catch (Throwable t) {
            toast("目录不可用: " + t.getClass().getSimpleName());
            log("✗ 日志目录不可用: " + d + " (" + t.getMessage() + ")");
        }
    }

    private void updateLogDirView() {
        if (logDirView == null) return;
        logDirView.setText("落盘: " + (logDir == null ? "未开启（仅屏幕）" : logDir + "/" + LOG_FILE));
    }

    private void appendLine(File f, String line) throws java.io.IOException {
        FileOutputStream fo = new FileOutputStream(f, true);
        OutputStreamWriter w = new OutputStreamWriter(fo, "UTF-8");
        try {
            w.write(line + "\n");
            w.flush();
        } finally {
            w.close();
            fo.close();
        }
    }

    private String ts() {
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
    }

    // ------------------------------------------------------------------ logic

    private void refreshStatus() {
        StringBuilder s = new StringBuilder();
        boolean noPerm = !hasAllFilesAccess();
        String kv;
        try { kv = System.getProperty("os.version", "unknown"); }
        catch (Throwable t) { kv = "unknown"; }
        s.append("内核    ").append(kv).append("\n");
        s.append("授权    ").append(noPerm ? "✗ 未授予（点此卡片开启）" : "✓ 所有文件访问权限").append("\n");
        boolean sz = ShizukuHelper.available();
        s.append("Shizuku ").append(sz
                ? (ShizukuHelper.permissionGranted() ? "✓ 已授权，可一键提权" : "● 在跑，未授权（点一键提权弹授权）")
                : "✗ 未运行（一键提权需先激活）").append("\n");
        boolean active = Frp.hasActive(filesDir);
        boolean shizukuReady = sz && ShizukuHelper.permissionGranted();
        // 三态状态卡：绿=全就绪，黄=待配置，红=缺关键条件（1.2 ActivationStatusCard）
        int cardBg, iconColor;
        String iconGlyph;
        if (active && shizukuReady && !noPerm) {
            cardBg = CARD_OK; iconColor = CARD_OK_ICON; iconGlyph = "✓";
        } else if (!active || noPerm) {
            cardBg = CARD_ERR; iconColor = CARD_ERR_ICON; iconGlyph = "✕";
        } else {
            cardBg = CARD_WARN; iconColor = CARD_WARN_ICON; iconGlyph = "!";
        }
        // v3.4：三态玻璃卡（着色渐变 + 圆角 20）
        statusCard.setBackgroundDrawable(
                Glass.card(this, dp(20), Glass.mixWhite(cardBg, 0.75f), cardBg));
        statusCard.invalidate();
        statusIcon.setText(iconGlyph);
        statusIcon.setTextColor(iconColor);
        if (active) {
            status.setTextColor(TEXT);
            s.append("激活包  ✓ 已激活\n").append(Frp.info(filesDir));
        } else {
            status.setTextColor(TEXT);
            s.append("激活包  ✗ 无（内置包就位中/失败，看日志）\n也可把 .frp 放到 /sdcard/Download/ 手动导入覆盖");
        }
        status.setText(s.toString());
    }

    private void scan() {
        pkgList.removeAllViews();
        if (!hasAllFilesAccess())
            log("⚠ 未获得「所有文件访问权限」，可能扫不到 .frp；点「⚙ 授权文件访问」开启");
        final List<File> fs = Frp.scan();
        if (fs.isEmpty()) {
            TextView t = new TextView(this);
            t.setText("  未发现 .frp。可用 adb push 或文件管理器放到 /sdcard/Download/");
            t.setTextColor(DIM); t.setTextSize(11);
            pkgList.addView(t);
            selected = null;
            return;
        }
        for (int i = 0; i < fs.size(); i++) {
            final File f = fs.get(i);
            Button b = new Button(this);
            b.setText((i + 1) + ". " + f.getName() + "  (" + (f.length() / 1024) + " KB)");
            b.setTextColor(TEXT); b.setTextSize(11); b.setAllCaps(false);
            android.graphics.drawable.GradientDrawable g =
                    new android.graphics.drawable.GradientDrawable();
            g.setColor(0xF2FFFFFF); g.setCornerRadius(dp(14)); g.setStroke(dp(1), 0x22000000);
            b.setBackgroundDrawable(g);
            b.setOnClickListener(new View.OnClickListener() {
                public void onClick(View v) {
                    selected = f;
                    log("已选中: " + f.getAbsolutePath());
                    toast("已选中整包，点「导入完整包」");
                }
            });
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            p.topMargin = dp(4);
            b.setLayoutParams(p);
            pkgList.addView(b);
        }
        log("扫描到 " + fs.size() + " 个 .frp，点列表选中后导入");
    }

    private void doImport() {
        if (selected == null) { toast("请先扫描并点选一个 .frp"); return; }
        final File f = selected;
        log("=== 导入 " + f.getName() + " ===");
        new Thread(new Runnable() {
            public void run() {
                Frp.Result rr;
                try { rr = Frp.install(f, filesDir); }
                catch (Throwable t) {
                    rr = new Frp.Result();
                    rr.ok = false;
                    rr.lines.add("导入异常（已拦截）: " + t.getClass().getName());
                }
                final Frp.Result r = rr;
                ui.post(new Runnable() {
                    public void run() {
                        refreshStatus();
                        StringBuilder sb = new StringBuilder();
                        for (String l : r.lines) sb.append(l).append("\n");
                        log(r.ok ? "✓ 整包导入成功（详情见二级页）" : "✗ 拒绝导入：校验未通过（详情见二级页）");
                        showResultDialog(r.ok ? "导入成功" : "导入被拒绝",
                                sb.toString().trim().length() == 0
                                        ? (r.ok ? "校验通过，激活包已就位。" : "校验未通过。")
                                        : sb.toString().trim());
                    }
                });
            }
        }).start();
    }

    private void doRelease() {
        if (!Frp.hasActive(filesDir)) { toast("请先导入完整包"); return; }
        log("=== 释放物料 ===");
        new Thread(new Runnable() {
            public void run() {
                Frp.Result rr;
                try { rr = Frp.release(filesDir); }
                catch (Throwable t) {
                    rr = new Frp.Result();
                    rr.ok = false;
                    rr.lines.add("释放异常（已拦截）: " + t.getClass().getName());
                }
                final Frp.Result r = rr;
                ui.post(new Runnable() {
                    public void run() {
                        StringBuilder sb = new StringBuilder();
                        for (String l : r.lines) sb.append(l).append("\n");
                        log(r.ok ? "✓ 释放完成（详情见二级页）" : "✗ 释放有问题（详情见二级页）");
                        showResultDialog(r.ok ? "释放完成" : "释放失败",
                                sb.toString().trim().length() == 0
                                        ? (r.ok ? "10 项物料已写入中转目录。" : "释放失败。")
                                        : sb.toString().trim());
                    }
                });
            }
        }).start();
    }

    private void doInfo() {
        String info = Frp.info(filesDir);
        log("→ 包信息（二级页展示）");
        showResultDialog("包信息", info == null || info.length() == 0 ? "无激活包" : info);
    }

    private void doCopyMove() {
        String cmd = Frp.copyCommand();
        copy(cmd);
        log("→ 搬运命令已复制（二级页预览）");
        showResultDialog("搬运命令（已复制到剪贴板）",
                cmd + "\n\n用途：把中转目录 10 项物料搬进 " + Frp.WORKDIR + "\n在 adb shell 下执行即可。");
    }

    private void doExec() {
        if (!Frp.hasActive(filesDir)) { toast("请先导入完整包"); return; }
        String cmd = Frp.execCommand();
        copy(cmd);
        log("→ 执行命令已复制（二级页预览）");
        showResultDialog("执行命令（已复制到剪贴板）",
                cmd + "\n\nApp 自身是 untrusted_app uid，不能直接跑提权脚本；\n"
                        + "请用 adb / Shizuku / 已有 root 执行。\n"
                        + "判定：offsets matched / child is root! / grep kernelsu /proc/modules");
    }

    // ------------------------------------------------------------ v3.2 在线包库

    /** 包库：列 GitHub Release 里的 .frp → 用户选 → 自动下载 → 走完整校验链导入。 */
    private void fetchFromRepo() {
        log("→ 获取包库列表 …");
        OnlineHelper.fetchPackageList(new OnlineHelper.Sink() {
            public void log(String line) { MainActivity.this.log(line); }
        }, new OnlineHelper.ListCallback() {
            public void onList(final List<OnlineHelper.Pkg> pkgs) {
                ui.post(new Runnable() {
                    public void run() {
                        if (pkgs == null || pkgs.isEmpty()) {
                            showResultDialog("包库为空", "GitHub Release 里没有找到 .frp 物料包。\n（把 .frp 传到任意 Release 附件即可入库）");
                            return;
                        }
                        final String[] names = new String[pkgs.size()];
                        for (int i = 0; i < pkgs.size(); i++) {
                            OnlineHelper.Pkg p = pkgs.get(i);
                            names[i] = p.name + "  (" + (p.size / 1024) + " KB)\n" + p.tag;
                        }
                        showChoiceDetail("选择要下载的提权包", names, -1, new OnPickListener() {
                            public void onPick(int which, String label) {
                                downloadAndImport(pkgs.get(which));
                            }
                        });
                    }
                });
            }
            public void onError(final String msg) {
                ui.post(new Runnable() {
                    public void run() {
                        log("✗ " + msg);
                        showResultDialog("包库获取失败", msg);
                    }
                });
            }
        });
    }

    /** 下载选中 .frp 后自动导入（复用 Frp.install 完整校验链，不因「包库来的」放水）。 */
    private void downloadAndImport(final OnlineHelper.Pkg pkg) {
        log("→ 下载 " + pkg.name + " …");
        OnlineHelper.download(this, pkg, new OnlineHelper.Sink() {
            public void log(String line) { MainActivity.this.log(line); }
        }, new OnlineHelper.FileCallback() {
            public void onFile(final File f) {
                log("✓ 下载完成，开始导入校验 …");
                new Thread(new Runnable() {
                    public void run() {
                        Frp.Result rr;
                        try { rr = Frp.install(f, filesDir); }
                        catch (Throwable t) {
                            rr = new Frp.Result();
                            rr.ok = false;
                            rr.lines.add("导入异常（已拦截）: " + t.getClass().getName());
                        }
                        final Frp.Result r = rr;
                        ui.post(new Runnable() {
                            public void run() {
                                refreshStatus();
                                StringBuilder sb = new StringBuilder();
                                sb.append("来源：").append(pkg.name).append(" · ").append(pkg.tag).append("\n\n");
                                for (String l : r.lines) sb.append(l).append("\n");
                                log(r.ok ? "✓ 包库导入成功" : "✗ 包库导入被拒绝");
                                showResultDialog(r.ok ? "下载并导入成功" : "下载完成但导入被拒绝", sb.toString().trim());
                            }
                        });
                    }
                }).start();
            }
            public void onError(final String msg) {
                ui.post(new Runnable() {
                    public void run() {
                        log("✗ " + msg);
                        showResultDialog("下载失败", msg);
                    }
                });
            }
        });
    }

    // ------------------------------------------------------------ Shizuku 一键提权

    /**
     * v3.0 一键提权：Shizuku 自动拉起 + 自动授权 + 搬运 + 执行。
     * 顺序：① 未运行则自动拉起管理器并等 binder（老 APP 逻辑）② 检查/请求授权
     *       ③ 搬运 10 项到 WORKDIR ④ 替换选中管理器的 ksud（可选）⑤ 执行脚本。
     * 每一步输出全部进日志；任一步失败即停，不冒充成功。
     */
    private void doOneClick() {
        if (!Frp.hasActive(filesDir)) { toast("请先导入完整包"); return; }
        // v4.0：双档包 precheck 已过、等待二次确认期间，不许再起一键提权。
        if (pendingLiveConfirm.get()) {
            toast("请在弹窗里确认或取消 live 提权");
            return;
        }
        // v3.9：前置阶段（拉起/等 binder/请求授权）也要防连点，否则会并发弹多个授权框。
        if (!oneClickRunning.compareAndSet(false, true)) {
            toast("正在准备提权，请勿重复点击");
            return;
        }
        // 自动拉起 + 等 binder 是阻塞操作，放后台线程；UI 只回显日志。
        new Thread(new Runnable() {
            public void run() {
              try {
                if (!ShizukuHelper.available()) {
                    ui.post(new Runnable() {
                        public void run() {
                            log("ℹ Shizuku 未运行 —— 尝试自动拉起管理器…");
                        }
                    });
                    final String launched = ShizukuHelper.launchManager(getPackageManager(), MainActivity.this);
                    if (launched == null) {
                        ui.post(new Runnable() {
                            public void run() {
                                log("✗ 未找到 Shizuku 管理器，无法自动拉起");
                                showResultDialog("无法自动拉起 Shizuku",
                                        "未找到 Shizuku 管理器。\n\n兜底方案：\n① 安装 Shizuku 管理器并用无线调试激活\n② 或用「复制搬运/执行命令」走 adb");
                            }
                        });
                        return;
                    }
                    ui.post(new Runnable() {
                        public void run() { log("  已拉起 " + launched + " —— 等待服务就绪（最多 8 秒）…"); }
                    });
                    boolean up = ShizukuHelper.waitForBinder(16);
                    if (!up) {
                        ui.post(new Runnable() {
                            public void run() {
                                log("✗ Shizuku 服务未就绪（等 binder 超时 8 秒）");
                                showResultDialog("Shizuku 激活超时",
                                        "已拉起管理器，但 8 秒内服务未就绪。\n\n请在 Shizuku 管理器里用无线调试激活后重试。");
                            }
                        });
                        return;
                    }
                    ui.post(new Runnable() {
                        public void run() { log("✓ Shizuku 服务已就绪"); }
                    });
                }
                // 服务已在：检查授权。未授权则弹窗，由已注册 listener 接管执行；
                // 同时后台轮询兜底（若 listener 因 ROM 差异未触发）。flowRunning 锁保证只跑一次。
                if (!ShizukuHelper.permissionGranted()) {
                    ui.post(new Runnable() {
                        public void run() {
                            log("ℹ Shizuku 未授权 —— 弹出授权请求…");
                            toast("请在弹窗中允许 Shizuku 授权");
                        }
                    });
                    ShizukuHelper.requestPermission(REQ_SHIZUKU);
                    boolean granted = ShizukuHelper.waitForPermission(20);
                    if (granted) runPrivilegedFlow();
                    return;
                }
                runPrivilegedFlow();
              } finally {
                // v3.9：前置阶段结束即释放（真正的提权流水由 flowRunning 单独守卫），
                // 保证授权 listener 回调 path 与这里都不会因异常卡死锁。
                oneClickRunning.set(false);
              }
            }
        }, "oneClick").start();
    }

    private final rikka.shizuku.Shizuku.OnRequestPermissionResultListener shizukuPermListener =
            new rikka.shizuku.Shizuku.OnRequestPermissionResultListener() {
        public void onRequestPermissionResult(int requestCode, int grantResult) {
            if (requestCode != REQ_SHIZUKU) return;
            boolean granted = grantResult == android.content.pm.PackageManager.PERMISSION_GRANTED;
            ui.post(new Runnable() {
                public void run() {
                    if (granted) {
                        log("✓ Shizuku 授权通过，开始执行");
                        runPrivilegedFlow();
                    } else {
                        log("✗ Shizuku 授权被拒绝");
                        showResultDialog("Shizuku 授权被拒绝",
                                "未获得 Shizuku 授权，无法自动执行。\n\n可在设置页点「Shizuku 状态」复查，\n或改用「复制搬运/执行命令」走 adb。");
                    }
                }
            });
        }
    };

    /** 后台线程跑完整提权流水：释放 → 搬运 → 执行，输出逐行进日志。 */
    private void runPrivilegedFlow() {
        // 第七轮：重入锁。连点主按钮、或授权回调被重复分发时只放行一个流水，
        // 避免并发写同一目录 + fne_local.sh 跑多遍污染累积 fne_run.log。
        if (!flowRunning.compareAndSet(false, true)) {
            toast("已有提权流程在执行，请勿重复点击");
            log("⚠ 已有提权流程在执行 —— 本次重复触发已忽略");
            return;
        }
        log("=== 一键提权（Shizuku uid " + ShizukuHelper.serverUid() + "）===");
        new Thread(new Runnable() {
            public void run() {
                try {
                    // ⓪ 一键化补齐：先把 active_pkg 的 10 项物料落到中转目录。
                    // 缺了这步，用户没手动点「释放物料」时 cp 必然找不到源文件，「一键」名不副实。
                    final Frp.Result rel = Frp.release(filesDir);
                    ui.post(new Runnable() {
                        public void run() {
                            log("⓪ 释放物料到 " + Frp.SD_STAGE + " …");
                            for (String l : rel.lines) log("  " + l);
                        }
                    });
                    if (!rel.ok) {
                        ui.post(new Runnable() {
                            public void run() {
                                log("✗ 物料释放失败 —— 中止，未搬运、未执行提权脚本");
                                showResultDialog("物料释放失败",
                                        "未搬运、未执行提权脚本。\n\n排查：是否授予「所有文件访问权限」、激活包是否完整。");
                            }
                        });
                        return;
                    }

                    ui.post(new Runnable() {
                        public void run() { log("① 搬运物料到 " + Frp.WORKDIR + " …"); }
                    });
                    int rc1 = ShizukuHelper.run(Frp.copyShellCommand(), new ShizukuHelper.LineSink() {
                        public void onLine(final String line) {
                            ui.post(new Runnable() { public void run() { log("  " + line); } });
                        }
                    });
                    if (rc1 != 0) {
                        final int r = rc1;
                        ui.post(new Runnable() {
                            public void run() {
                                log("✗ 搬运失败（退出码 " + r + "）—— 中止，未执行提权脚本");
                                showResultDialog("搬运失败（退出码 " + r + "）",
                                        "中止，未执行提权脚本。\n\n排查：中转目录是否有完整 10 项、Shizuku 是否有 shell 权限。");
                            }
                        });
                        return;
                    }
                    ui.post(new Runnable() {
                        public void run() { log("✓ 搬运完成"); }
                    });

                    // ①b v3.0：把选中管理器的 daemon 覆盖到 workdir/ksud（多版本 KSU）。
                    // 不碰 fne_local.sh / e / chain_hook.sh 一个字节 —— 只替换它们调用的 ksud 二进制本体。
                    String chosenMgr = prefs.getString(KEY_MANAGER, ManagerScanner.AUTO);
                    if (!ManagerScanner.AUTO.equals(chosenMgr == null ? ManagerScanner.AUTO : chosenMgr)) {
                        final File daemon = ManagerScanner.resolveDaemon(getPackageManager(), chosenMgr);
                        if (daemon == null) {
                            ui.post(new Runnable() {
                                public void run() {
                                    log("⚠ 选中管理器 " + chosenMgr + " 未找到 ksud/apd daemon —— 用物料包内置 ksud 继续");
                                }
                            });
                        } else {
                            // 用 Shizuku shell 复制（/data/local/tmp 是 shell 可写）+ chmod 755
                            final String cmd = "cp " + shellQuote(daemon.getAbsolutePath())
                                    + " " + shellQuote(Frp.WORKDIR + "/ksud")
                                    + " && chmod 755 " + shellQuote(Frp.WORKDIR + "/ksud")
                                    + " && echo OK";
                            final String label = chosenMgr;
                            int rd = ShizukuHelper.run(cmd, new ShizukuHelper.LineSink() {
                                public void onLine(final String line) {
                                    ui.post(new Runnable() { public void run() { log("  " + line); } });
                                }
                            });
                            final int r = rd;
                            ui.post(new Runnable() {
                                public void run() {
                                    if (r == 0) log("✓ 已切换到 " + label + " 的 KSU daemon（" + daemon.getName() + "）");
                                    else log("⚠ daemon 替换失败（rc=" + r + "）—— 用物料包内置 ksud 继续");
                                }
                            });
                        }
                    }

                    // v4.0：双档包（4.19）先跑 precheck 摸门控，成功再弹二次确认才 live。
                    if (Frp.isTwoStage(filesDir)) {
                        ui.post(new Runnable() {
                            public void run() { log("②a 双档包：先跑 precheck 摸门控（不碰内核）…"); }
                        });
                        int pc = ShizukuHelper.run(Frp.precheckShellCommand(),
                                new ShizukuHelper.LineSink() {
                                    public void onLine(final String line) {
                                        ui.post(new Runnable() {
                                            public void run() { log("  " + line); }
                                        });
                                    }
                                });
                        final int preRc = pc;
                        if (preRc != 0) {
                            final int r = preRc;
                            ui.post(new Runnable() {
                                public void run() {
                                    log("✗ precheck 未通过（退出码 " + r + "）—— 未执行 live，未碰内核");
                                    showResultDialog("预检未通过（退出码 " + r + "）",
                                            "门控/物料预检失败，已中止，未执行漏洞链。\n\n"
                                            + "排查：是否 B 槽、构建主机指纹、e 尺寸、vermagic、符号表行数。\n"
                                            + "详细日志：" + Frp.WORKDIR + "/fne_run.log");
                                }
                            });
                            return; // finally 释放锁
                        }
                        ui.post(new Runnable() {
                            public void run() {
                                log("✓ precheck 通过 —— 等待二次确认才 live");
                                pendingLiveConfirm.set(true);
                                // 自定义确认页：确认→跑 live；稍后→清标记。
                                // 不复用 showDetailConfirm（它的副按钮是 closeDetail，无法清标记）。
                                showLiveConfirmDialog();
                            }
                        });
                        return; // finally 正常释放 flowRunning；等待期由 pendingLiveConfirm 防重入
                    }

                    ui.post(new Runnable() {
                        public void run() {
                            log("② 执行 " + Frp.ENTRY_SCRIPT + " …（输出实时回显）");
                        }
                    });
                    int rc2 = ShizukuHelper.run(Frp.execShellCommand(), new ShizukuHelper.LineSink() {
                        public void onLine(final String line) {
                            ui.post(new Runnable() { public void run() { log("  " + line); } });
                        }
                    });
                    final int r2 = rc2;
                    ui.post(new Runnable() {
                        public void run() {
                            log("=== 脚本退出码 " + r2 + " ===");
                            showResultDialog(r2 == 0 ? "执行完成（退出码 0）" : "执行结束（退出码 " + r2 + "）",
                                    "提权属概率性事件，是否成功按下列特征判定：\n\n"
                                    + "· offsets matched\n· child is root!\n· grep kernelsu /proc/modules\n\n"
                                    + "详细日志：" + Frp.WORKDIR + "/fne_run.log\n（可切到「日志」页看本次输出）");
                        }
                    });
                } catch (Throwable t) {
                    final String msg = t.getClass().getSimpleName();
                    ui.post(new Runnable() {
                        public void run() {
                            log("✗ 一键提权异常（已拦截）: " + msg);
                            showResultDialog("流程异常", "一键提权异常（已拦截）: " + msg);
                        }
                    });
                } finally {
                    flowRunning.set(false);
                }
            }
        }).start();
    }

    /** v4.0：双档包二次确认页——确认跑 live，稍后清除标记。 */
    private void showLiveConfirmDialog() {
        TextView body = new TextView(this);
        body.setText("门控/物料预检全部通过。\n\n"
                + "点「确认 live 真提」将执行 ZYB_MODE=live —— 真跑 CVE-2026-43499 漏洞链。\n\n"
                + "⚠ 该包作者标注 runnable=false（未真机验证），live 有 panic 风险。\n"
                + "请确认你已在目标设备（MT6771 作业帮学习机 · B 槽 · build host 8b0fea93c9a3）上操作。");
        body.setTextColor(TEXT);
        body.setTextSize(12);
        body.setPadding(dp(16), dp(12), dp(16), dp(12));
        showDetailPage("预检通过 · 是否真跑提权？", body,
                "确认 live 真提", new View.OnClickListener() {
                    public void onClick(View v) {
                        closeDetail();
                        launchTwoStageLive();
                    }
                },
                "取消", new View.OnClickListener() {
                    public void onClick(View v) {
                        pendingLiveConfirm.set(false);
                        log("已取消 live —— 未执行漏洞链，未碰内核");
                        closeDetail();
                    }
                });
    }

    /** v4.0：新线程跑双档包 live；后台执行、UI 回显，结束清标记。 */
    private void launchTwoStageLive() {
        if (!pendingLiveConfirm.compareAndSet(true, false)) {
            toast("没有待确认的 live 提权");
            return;
        }
        log("②b 二次确认通过 —— 执行 ZYB_MODE=live …");
        new Thread(new Runnable() {
            public void run() {
                try {
                    int rc = ShizukuHelper.run(Frp.liveShellCommand(),
                            new ShizukuHelper.LineSink() {
                                public void onLine(final String line) {
                                    ui.post(new Runnable() {
                                        public void run() { log("  " + line); }
                                    });
                                }
                            });
                    final int r = rc;
                    ui.post(new Runnable() {
                        public void run() {
                            log("=== live 脚本退出码 " + r + " ===");
                            showResultDialog(r == 0 ? "live 执行完成（退出码 0）" : "live 结束（退出码 " + r + "）",
                                    "提权属概率性事件，按下列特征判定是否成功：\n\n"
                                    + "· offsets matched: 4.19.191\n· child is root!\n"
                                    + "· runtime fake kallsyms written: 65087 syms\n\n"
                                    + "详细日志：" + Frp.WORKDIR + "/fne_run.log");
                        }
                    });
                } catch (Throwable t) {
                    final String msg = t.getClass().getSimpleName();
                    ui.post(new Runnable() {
                        public void run() {
                            log("✗ live 异常（已拦截）: " + msg);
                            showResultDialog("live 异常", "live 异常（已拦截）: " + msg);
                        }
                    });
                }
            }
        }, "twoStageLive").start();
    }

    /** v3.0：更新 KSU 管理器选择卡的显示文本。 */
    private void updateManagerView() {
        String chosen = prefs.getString(KEY_MANAGER, ManagerScanner.AUTO);
        if (chosen == null || ManagerScanner.AUTO.equals(chosen)) {
            managerLabel = "自动（用物料包内置 ksud）";
        } else {
            managerLabel = chosen;
        }
        if (managerSummaryView != null) managerSummaryView.setText(managerLabel);
    }

    /** v3.0：弹出 KSU 管理器选择器（多版本 KernelSU / SukiSU / APatch）。 */
    private void showManagerPicker() {
        // v3.8：scan() 要遍历全机包 + 可能读大 .so 嗅探，必须离开主线程——
        // v37 就是它跑在主线程导致「按 Root 管理器卡住」（100% 复现）。
        // 点击秒开占位二级页，后台扫完再换成选择页。
        showDetail("选择 Root 管理器", "正在扫描已装的 Root 管理器…");
        new Thread(new Runnable() {
            public void run() {
                final List<ManagerScanner.Candidate> cands =
                        ManagerScanner.scan(getPackageManager(), getPackageName());
                runOnUiThread(new Runnable() {
                    public void run() {
                        // 无动画收起占位页，直接换选择页（避免两次滑入滑出闪烁）
                        if (detailOverlay != null) {
                            detailOverlay.setVisibility(View.GONE);
                            detailOverlay.removeAllViews();
                        }
                        final List<String> pkgs = new ArrayList<String>();
                        final List<String> labels = new ArrayList<String>();
                        pkgs.add(ManagerScanner.AUTO);
                        labels.add("自动（物料包内置 ksud，推荐先试这个）");
                        for (ManagerScanner.Candidate c : cands) {
                            pkgs.add(c.packageName);
                            labels.add(c.display() + (c.apatch ? "（APatch/apd）" : ""));
                        }
                        final String[] arr = labels.toArray(new String[0]);
                        final String cur = prefs.getString(KEY_MANAGER, ManagerScanner.AUTO);
                        int checked = 0;
                        for (int i = 0; i < pkgs.size(); i++) {
                            if (pkgs.get(i).equals(cur)) { checked = i; break; }
                        }
                        showChoiceDetail("选择 Root 管理器", arr, checked, new OnPickListener() {
                            public void onPick(int index, String label) {
                                String sel = pkgs.get(index);
                                prefs.edit().putString(KEY_MANAGER, sel).apply();
                                updateManagerView();
                                log(ManagerScanner.AUTO.equals(sel)
                                        ? "KSU 管理器：自动（用物料包内置 ksud）"
                                        : "KSU 管理器已选：" + sel + "（执行时替换其 daemon）");
                                toast("已保存");
                            }
                        });
                    }
                });
            }
        }).start();
    }

    /** v3.2：Shizuku 状态改弹窗展示（原来只写日志）。 */
    private void showShizukuStatus() {
        StringBuilder s = new StringBuilder();
        boolean avail = ShizukuHelper.available();
        s.append("服务在跑   ").append(avail ? "✓" : "✗（先激活 Shizuku，无线调试）").append("\n");
        if (avail) {
            s.append("授权       ").append(ShizukuHelper.permissionGranted() ? "✓ 已授权" : "✗ 未授权（点运行会弹授权）").append("\n");
            s.append("服务版本   ").append(ShizukuHelper.serverVersion()).append("\n");
            s.append("服务 uid   ").append(ShizukuHelper.serverUid()).append("（正常 2000 = shell）\n");
        }
        s.append("激活包     ").append(Frp.hasActive(filesDir) ? "✓ 已导入" : "✗ 未导入").append("\n");
        s.append("中转目录   ").append(Frp.SD_STAGE).append(new File(Frp.SD_STAGE).isDirectory() ? " ✓" : " ✗（运行时自动释放）").append("\n");
        // 第七轮：App 是 untrusted_app uid，无法遍历 /data/local/tmp/ksu_fne，
        // 不拿它当判据，避免「明明搬好了却显示没有」。
        s.append("提权目录   ").append(Frp.WORKDIR).append("（App 无权直接探测，以执行日志为准）");
        log("→ Shizuku 状态（二级页展示）");
        showResultDialog("Shizuku 状态", s.toString());
    }

    private void copy(String text) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("fne-cmd", text));
                toast("命令已复制到剪贴板");
            }
        } catch (Throwable ignored) {}
    }

    // ------------------------------------------------------------------ util

    /** 屏幕日志 + 可选落盘。落盘失败只提示一次，绝不抛异常影响界面与主流程。 */
    private void log(final String s) {
        // v3.10：后台线程（下载进度/提权流水）强制切主线程，避免跨线程改 TextView。
        if (Looper.myLooper() != Looper.getMainLooper()) {
            ui.post(new Runnable() {
                public void run() { log(s); }
            });
            return;
        }
        logView.append(s + "\n");
        // 第七轮：v2.8 把提权脚本输出逐行回显，长输出会无限 append 撑到 OOM；
        // 超上限裁掉前半，只保留尾部若干行。
        if (++logLineCount > MAX_LOG_LINES) trimLog();
        logScroll.post(new Runnable() {
            public void run() { logScroll.smoothScrollTo(0, Math.max(0, logView.getBottom())); }
        });
        if (logDir == null || logToFileFailed) return;
        try {
            appendLine(new File(logDir, LOG_FILE), ts() + " " + s);
        } catch (Throwable t) {
            logToFileFailed = true;
            logView.append("⚠ 日志落盘失败，已停止写入（不影响界面）: "
                    + t.getClass().getSimpleName() + "\n");
        }
    }

    /** 超过上限时只保留尾部 KEEP_LOG_LINES 行。 */
    private void trimLog() {
        try {
            String text = logView.getText().toString();
            int idx = 0, lines = 0;
            for (int i = text.length() - 2; i >= 0; i--) {
                if (text.charAt(i) == '\n' && ++lines >= KEEP_LOG_LINES) { idx = i + 1; break; }
            }
            logView.setText(text.substring(idx));
            logLineCount = KEEP_LOG_LINES;
        } catch (Throwable ignored) {}
    }

    private void toast(final String s) {
        // v3.9：Toast 必须在主线程 show。后台线程（doOneClick / runPrivilegedFlow）
        // 也直接调 toast()，统一在这里切回主线程，避免跨线程调用在部分 ROM 崩溃。
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            Toast.makeText(this, s, Toast.LENGTH_SHORT).show();
        } else {
            ui.post(new Runnable() {
                public void run() { Toast.makeText(MainActivity.this, s, Toast.LENGTH_SHORT).show(); }
            });
        }
    }
}
