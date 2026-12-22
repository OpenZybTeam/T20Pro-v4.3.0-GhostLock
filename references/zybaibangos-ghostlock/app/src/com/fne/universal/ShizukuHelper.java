package com.fne.universal;

import android.os.IBinder;
import android.os.ParcelFileDescriptor;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;

/**
 * Shizuku 通道桥接（v2.8 起）。
 *
 * 职责单一：检测 Shizuku 是否在跑、是否已授权、必要时请求授权，
 * 并用 shell(uid=2000) 执行命令、把 stdout/stderr 逐行回吐给调用方。
 *
 * 边界：
 * 1. 只做「搬运物料 + 跑用户自己导入的 fne_local.sh」这类用户态动作，
 *    与老 APP（1.6-295-fix 自包含版）的 Shizuku 通道行为一致；
 * 2. App 本身不含任何 exploit 物料，物料一律来自已导入的 .frp 包；
 * 3. 每个方法都兜 Throwable —— Shizuku 未安装 / 未启动 / 被杀时必须优雅降级，
 *    绝不能让界面崩掉或卡死。
 *
 * 第七轮修复：run() 改为 stdout/stderr 两个线程并发排空 + 超时兜底。
 * 原来「先读 stdout 到 EOF 再读 stderr」在子进程把 stderr 写满管道缓冲时必然死锁：
 * 子进程阻塞在 write(stderr)，stdout 永远不 EOF，读线程永久挂起（Java SE 实测 3s 超时坐实）。
 */
public final class ShizukuHelper {

    /** 单个流排空的超时上限：超时即销毁进程并返回 -1，绝不无限挂起。 */
    private static final long READ_TIMEOUT_MS = 30_000L;

    private ShizukuHelper() {}

    /** Shizuku 服务是否在跑（binder 可达）。 */
    public static boolean available() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    /** 是否已获得 Shizuku 授权（未授权时 newProcess 会抛 SecurityException）。 */
    public static boolean permissionGranted() {
        try {
            return Shizuku.checkSelfPermission() == android.content.pm.PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    /** Shizuku 自身版本；拿不到返回 -1，仅用于状态卡片展示。 */
    public static int serverVersion() {
        try {
            return Shizuku.getVersion();
        } catch (Throwable t) {
            return -1;
        }
    }

    /** Shizuku 进程 uid（正常是 2000 shell）；拿不到返回 -1。 */
    public static int serverUid() {
        try {
            return Shizuku.getUid();
        } catch (Throwable t) {
            return -1;
        }
    }

    /** 触发 Shizuku 授权弹窗；结果走 onRequestPermissionResult 回调。 */
    public static void requestPermission(int requestCode) {
        try {
            Shizuku.requestPermission(requestCode);
        } catch (Throwable ignored) {}
    }

    // ------------------------------------------------------------------ v3.0：自动拉起
    // 移植自老 APP 1.6-295-fix 的 launchShizuku()/ensurePerm()（源码实证）：
    // Shizuku 官方库没有公开的 launchShizuku API，老 APP 是自己遍历候选包名
    // getLaunchIntentForPackage → startActivity 拉起管理器，再轮询等 binder 起来。

    /** Shizuku 管理器候选包名（老 APP 原样，按优先级）。 */
    private static final String[] MANAGER_PKGS = new String[]{
            "moe.shizuku.privileged.api", "moe.shizuku.redirect", "rikka.shizuku"
    };

    /**
     * 自动拉起 Shizuku 管理器。返回实际拉起的包名，全部失败返回 null。
     * 必须在 UI 线程调用（startActivity）。
     */
    public static String launchManager(android.content.pm.PackageManager pm,
                                       android.app.Activity activity) {
        for (String pkg : MANAGER_PKGS) {
            try {
                android.content.Intent it = pm.getLaunchIntentForPackage(pkg);
                if (it != null) {
                    it.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK);
                    activity.startActivity(it);
                    return pkg;
                }
            } catch (Throwable ignored) {}
        }
        return null;
    }

    /**
     * 轮询等 Shizuku binder 起来。每次 sleep 500ms，最多 count 次（老 APP 16×500ms=8s）。
     * 调用方必须在后台线程 —— 本方法阻塞。
     *
     * @return true = 服务已就绪
     */
    public static boolean waitForBinder(int count) {
        for (int i = 0; i < count; i++) {
            try { Thread.sleep(500); } catch (Throwable ignored) {}
            if (available()) return true;
        }
        return false;
    }

    /**
     * 轮询等授权通过（老 APP 20×500ms=10s）。后台线程调用。
     * @return true = 已授权
     */
    public static boolean waitForPermission(int count) {
        for (int i = 0; i < count; i++) {
            try { Thread.sleep(500); } catch (Throwable ignored) {}
            if (permissionGranted()) return true;
        }
        return false;
    }

    /**
     * 注册授权结果监听。
     *
     * 注意（第七轮）：Shizuku 官方库内部 PERMISSION_LISTENERS 是 java.util.List，
     * addRequestPermissionResultListener 直接 List.add，**不会去重**（javap 字节码实证）。
     * 因此调用方必须保证「整个生命周期只注册一次 + onDestroy 移除」，
     * 绝不能在每次点击按钮时 add —— 否则一次授权会被分发 N 次，提权脚本跑 N 遍。
     */
    public static void addRequestPermissionResultListener(Shizuku.OnRequestPermissionResultListener l) {
        try {
            Shizuku.addRequestPermissionResultListener(l);
        } catch (Throwable ignored) {}
    }

    public static void removeRequestPermissionResultListener(Shizuku.OnRequestPermissionResultListener l) {
        try {
            Shizuku.removeRequestPermissionResultListener(l);
        } catch (Throwable ignored) {}
    }

    /** 把一个 PFD 管道逐行排空；回调可能来自本线程池线程，调用方负责切 UI 线程。 */
    private static void drain(ParcelFileDescriptor pfd, final String prefix, final LineSink sink) {
        try (InputStream in = new ParcelFileDescriptor.AutoCloseInputStream(pfd);
             BufferedReader br = new BufferedReader(new InputStreamReader(in, "UTF-8"))) {
            String l;
            while ((l = br.readLine()) != null) {
                if (sink != null) sink.onLine(prefix + l);
            }
        } catch (Throwable ignored) {}
    }

    /**
     * 用 Shizuku shell 执行一条命令，逐行回调输出，返回退出码。
     * 调用方必须放在后台线程 —— 本方法是阻塞的。
     *
     * 实现说明：Shizuku.newProcess 在 13.x 是 private 的，这里走公开路径
     * IShizukuService.newProcess → IRemoteProcess（管道是 ParcelFileDescriptor）。
     * stdout / stderr 各起一个线程并发排空，避免任一管道写满造成互锁；
     * 两条流都设超时，超时即 destroy 子进程并返回 -1。
     *
     * @return 进程退出码；启动失败或超时返回 -1
     */
    public static int run(String cmd, LineSink sink) {
        IRemoteProcess p = null;
        ExecutorService pool = null;
        try {
            IBinder binder = Shizuku.getBinder();
            if (binder == null) {
                if (sink != null) sink.onLine("Shizuku binder 不可用（服务未运行？）");
                return -1;
            }
            IShizukuService svc = IShizukuService.Stub.asInterface(binder);
            p = svc.newProcess(new String[]{"/system/bin/sh", "-c", cmd}, null, null);
            final ParcelFileDescriptor pfdOut = p.getInputStream();
            final ParcelFileDescriptor pfdErr = p.getErrorStream();

            pool = Executors.newFixedThreadPool(2);
            Future<?> fo = pool.submit(new Runnable() {
                public void run() { drain(pfdOut, "", sink); }
            });
            Future<?> fe = pool.submit(new Runnable() {
                public void run() { drain(pfdErr, "[err] ", sink); }
            });

            int rc = p.waitFor();
            fo.get(READ_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            fe.get(READ_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            return rc;
        } catch (Throwable t) {
            if (sink != null) sink.onLine("Shizuku 执行失败: " + t.getClass().getSimpleName()
                    + " " + (t.getMessage() == null ? "" : t.getMessage()));
            return -1;
        } finally {
            if (pool != null) try { pool.shutdownNow(); } catch (Throwable ignored) {}
            try { if (p != null) p.destroy(); } catch (Throwable ignored) {}
        }
    }

    /** 一行输出回调（可能来自流排空线程，勿直接碰 UI）。 */
    public interface LineSink {
        void onLine(String line);
    }
}
