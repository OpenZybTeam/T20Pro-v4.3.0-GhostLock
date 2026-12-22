package com.fne.universal;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * Root 管理器扫描（v3.0 起，多版本 KSU 支持）。
 *
 * 移植自上游 LSPrivilege（github.com/LSPosed/LSPrivilege）的 ManagerScanner，
 * 逻辑与上游一致，改成 Java 以适配当前手工构建架构。
 *
 * 关键事实（已实证）：
 * - fne_local.sh 只做 W1/W2 提权 + 检查 /proc/modules，不碰 ksud 内容；
 * - chain_hook.sh 通过固定路径 $D/ksud（= /data/local/tmp/ksu_fne/ksud）调用 daemon；
 * - 因此「支持多版本 KSU」= 扫描已装管理器 → 取其 nativeLibraryDir 里的
 *   libksud*.so（KernelSU 系）或 libapd.so（APatch）→ 复制成 workdir/ksud 这个名字。
 *   sh / e / chain_hook.sh 一个字节不改，只替换它们调用的 ksud 二进制本体。
 *
 * 内置列表（上游 BUILTIN 超集；v3.6 补齐 SukiSU Nova / KernelSU Next）：
 *   me.weishu.kernelsu.pr      KernelSU（PR 版）
 *   me.weishu.kernelsu         KernelSU 官方
 *   com.sukisu.nova.pr         SukiSU Nova（PR 版）
 *   com.sukisu.nova            SukiSU Nova（SukiSU Ultra 改名后的正式包名，实证自
 *                              SukiSU-Nova/SukiSU-Nova manager/build.gradle.kts：
 *                              isPrBuild ? "com.sukisu.nova.pr" : "com.sukisu.nova"）
 *   com.sukisu.ultra.pr        SukiSU Ultra（PR 版，旧包名，仍兼容）
 *   com.sukisu.ultra           SukiSU Ultra（旧包名，仍兼容）
 *   com.rifsxd.ksunext         KernelSU Next（实证自其发行渠道包名）
 *   com.resukisu.resukisu      ReSukiSU
 *   org.bakasu.bakasu          BakaSU
 *   com.kowx712.supermanager   KowSU SuperManager
 *   me.bmax.apatch             APatch（apd，非 ksud）
 *
 * daemon 库名（v3.6 扩）：libksud.so（官方/SukiSU/Nova 单体，Nova justfile 实证
 *   ksud → jniLibs/libksud.so）、libksud_magic.so / libksud_overlayfs.so
 *   （KernelSU Next 双变体）、libapd.so（APatch）。
 */
public final class ManagerScanner {

    /** 选择器里"自动"选项的哨兵值（不替换，用物料包内置 ksud）。 */
    public static final String AUTO = "";

    /** 内置管理器候选包名，优先级顺序（上游 BUILTIN 超集 + SukiSU Nova / KernelSU Next）。 */
    public static final String[] BUILTIN = new String[]{
            "me.weishu.kernelsu.pr",
            "me.weishu.kernelsu",
            "com.sukisu.nova.pr",
            "com.sukisu.nova",
            "com.sukisu.ultra.pr",
            "com.sukisu.ultra",
            "com.rifsxd.ksunext",
            "com.resukisu.resukisu",
            "org.bakasu.bakasu",
            "com.kowx712.supermanager",
            "me.bmax.apatch",
    };

    /** daemon 候选库名，顺序敏感：ksud 优先，Next 双变体次之，apd 兜底。 */
    private static final String[] DAEMON_LIBS = new String[]{
            "libksud.so", "libksud_magic.so", "libksud_overlayfs.so", "libapd.so",
    };

    private ManagerScanner() {}

    public static final class Candidate {
        public final String packageName;
        public final String label;
        public final boolean hasDaemon;
        public final boolean builtin;
        public final boolean apatch;

        Candidate(String packageName, String label, boolean hasDaemon, boolean builtin, boolean apatch) {
            this.packageName = packageName;
            this.label = label;
            this.hasDaemon = hasDaemon;
            this.builtin = builtin;
            this.apatch = apatch;
        }

        /** 选择器显示名，例如 "SukiSU Ultra ✓"。 */
        public String display() {
            return label + (hasDaemon ? " ✓" : "");
        }
    }

    /**
     * 从 nativeLibraryDir 找 daemon 二进制。
     * ① 已知名（libksud*.so / libapd.so）优先；
     * ② 随机名兜底（v3.7）：SukiSU Nova 等 release 版把 ksud 改成随机 .so 名防检测
     *    （实证：其 v3.0.0 arm64 APK 里 lib/arm64-v8a/liblaapkjdiji.so 6.5MB 即
     *    ksud 本体，特征串 ksud/KernelSU/post-fs-data 全中；其 repack_apk.py 注释
     *    自述「Release builds randomize the ksud daemon file name … fall back to
     *    the largest .so」）——故按「目录内最大 .so + 特征串嗅探」识别：
     *    daemon 是 MB 级，JNI 桥/工具库（libkptools 243K、libadbroot 9K）自然被排除。
     */
    /**
     * v3.8：只按已知名找 daemon，绝不读文件嗅探——给非内置包用。
     * 此前（v3.7）对全机每个非系统包都跑随机名嗅探（每个最大 .so 读 12MB × 3 串），
     * 主线程几十秒 = 「按 Root 管理器卡住」的根因。陌生包只认已知名即可：
     * 随机名防检测只发生在 KSU 系管理器（全部在 BUILTIN 内）。
     */
    public static File findDaemonKnownOnly(String nativeLibDir) {
        if (nativeLibDir == null || nativeLibDir.length() == 0) return null;
        File dir = new File(nativeLibDir);
        for (String lib : DAEMON_LIBS) {
            File f = new File(dir, lib);
            if (f.isFile()) return f;
        }
        return null;
    }

    public static File findDaemon(String nativeLibDir) {
        if (nativeLibDir == null || nativeLibDir.length() == 0) return null;
        File dir = new File(nativeLibDir);
        // ① 已知名字
        for (String lib : DAEMON_LIBS) {
            File f = new File(dir, lib);
            if (f.isFile()) return f;
        }
        // ② 随机名兜底：取最大的 .so，嗅探 daemon 特征串
        File[] all = dir.listFiles();
        if (all == null) return null;
        File best = null;
        for (File f : all) {
            if (!f.isFile() || !f.getName().endsWith(".so")) continue;
            if (best == null || f.length() > best.length()) best = f;
        }
        if (best == null || best.length() < 512 * 1024) return null;   // daemon 是 MB 级，KB 级全是桥
        // 必须嗅探到 daemon 特征串才认——避免把其它 App 的大体积 .so（模型/引擎）误判成管理器。
        // v3.8：三特征串一次读完搜（sniffMask），不再逐串重读 12MB。
        return (sniffMask(best) & 7) != 0 ? best : null;
    }

    /** 是否 APatch 的 apd daemon（已知文件名，或随机名嗅探 APatch 字样）。 */
    public static boolean isApatch(File daemon) {
        if (daemon == null) return false;
        String n = daemon.getName();
        if ("libapd.so".equals(n) || "apd".equals(n)) return true;
        for (String lib : DAEMON_LIBS) if (lib.equals(n)) return false;  // 已知 ksud 名，免读文件
        return sniff(daemon, "APatch");
    }

    /** 读二进制搜 ASCII 特征串（daemon 识别；文件 MB 级，读 12MB 上限）。
     *  v3.8：String.contains 走 JDK 优化的 indexOf，替代手写逐字节三重循环。 */
    static boolean sniff(File f, String marker) {
        String s = slurp(f);
        return s != null && s.contains(marker);
    }

    /** v3.8：一次读取搜多个特征串，返回命中 bitmask（bit0=ksud, bit1=KernelSU, bit2=APatch）。 */
    static int sniffMask(File f) {
        String s = slurp(f);
        if (s == null) return 0;
        int mask = 0;
        if (s.contains("ksud")) mask |= 1;
        if (s.contains("KernelSU")) mask |= 2;
        if (s.contains("APatch")) mask |= 4;
        return mask;
    }

    /** 读文件前 12MB 为 ISO-8859-1 字符串（ASCII 特征串搜索用）。 */
    private static String slurp(File f) {
        java.io.FileInputStream in = null;
        try {
            in = new java.io.FileInputStream(f);
            byte[] b = new byte[(int) Math.min(f.length(), 12 * 1024 * 1024)];
            int off = 0;
            while (off < b.length) {
                int n = in.read(b, off, b.length - off);
                if (n < 0) break;
                off += n;
            }
            return new String(b, 0, off, "ISO-8859-1");
        } catch (Throwable t) {
            return null;
        } finally {
            try { if (in != null) in.close(); } catch (Throwable ignored) {}
        }
    }

    /**
     * 扫描所有非系统应用，提取带 daemon 的管理器。
     * 依赖 QUERY_ALL_PACKAGES（Manifest 已声明）；若被 ROM 限制，至少内置列表仍会显示。
     */
    public static List<Candidate> scan(PackageManager pm, String selfPackage) {
        List<Candidate> out = new ArrayList<Candidate>();
        List<PackageInfo> installed;
        try {
            installed = pm.getInstalledPackages(0);
        } catch (Throwable t) {
            return out;
        }
        for (PackageInfo pi : installed) {
            if (pi == null || pi.applicationInfo == null) continue;
            ApplicationInfo ai = pi.applicationInfo;
            if (selfPackage.equals(pi.packageName)) continue;
            if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
            String label;
            try {
                label = ai.loadLabel(pm).toString();
            } catch (Throwable t) {
                label = pi.packageName;
            }
            // v3.8：只有内置管理器才做随机名嗅探兜底（KB 级 IO 也就 ≤11 个包）；
            // 陌生包只认已知名，否则全机每个 App 的最大 .so 都被读+扫 → 卡死（v37 根因）。
            File daemon = isBuiltin(pi.packageName)
                    ? findDaemon(ai.nativeLibraryDir)
                    : findDaemonKnownOnly(ai.nativeLibraryDir);
            boolean builtin = isBuiltin(pi.packageName);
            if (daemon != null || builtin) {
                out.add(new Candidate(pi.packageName, label, daemon != null, builtin, isApatch(daemon)));
            }
        }
        // 排序：内置且带 daemon > 带 daemon > 仅内置；同档按 label
        Collections.sort(out, new Comparator<Candidate>() {
            public int compare(Candidate a, Candidate b) {
                int sa = score(a), sb = score(b);
                if (sa != sb) return sb - sa;
                return a.label.toLowerCase().compareTo(b.label.toLowerCase());
            }
            private int score(Candidate c) {
                return (c.builtin && c.hasDaemon ? 4 : 0) + (c.hasDaemon ? 2 : 0) + (c.builtin ? 1 : 0);
            }
        });
        return out;
    }

    public static boolean isBuiltin(String pkg) {
        if (pkg == null) return false;
        for (String b : BUILTIN) if (b.equals(pkg)) return true;
        return false;
    }

    /**
     * 取选中管理器的 daemon 二进制路径。
     * chosen 为空 → 返回 null（表示用物料包内置 ksud，不替换）。
     */
    public static File resolveDaemon(PackageManager pm, String chosen) {
        if (chosen == null || chosen.length() == 0) return null;
        try {
            ApplicationInfo ai = pm.getApplicationInfo(chosen, 0);
            return findDaemon(ai.nativeLibraryDir);
        } catch (Throwable t) {
            return null;
        }
    }

    /** 选中包优先，其后按内置优先级补齐（预留：将来支持 daemon 回退链）。 */
    public static List<String> resolvePackages(String chosen) {
        List<String> out = new ArrayList<String>();
        if (chosen != null && chosen.length() > 0) out.add(chosen);
        for (String b : BUILTIN) if (!b.equals(chosen)) out.add(b);
        return out;
    }
}
