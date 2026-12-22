package com.fne.universal;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.net.Uri;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * v3.2 在线能力（只走匿名 GitHub API，公开仓无需 token）：
 * ① 检查更新：比对 latest Release 的 tag 与本机 versionName，弹窗下载安装；
 * ② 包库抓取：列出所有 Release 里的 .frp 物料包，用户选中后自动下载，
 *    再由 MainActivity 走 Frp.install 完整校验链导入（不绕过任何校验）。
 *
 * 网络只在这两个入口按需进行，失败一律回调 onError，不崩、不卡 UI。
 */
public final class OnlineHelper {

    /** 日志回调（转给 MainActivity 的 log()，落在「日志」页）。 */
    public interface Sink { void log(String line); }

    /** v3.4：结果展示走宿主的二级界面（替代 AlertDialog 弹窗）。
     *  v3.10：新增 startDownload——下载进度常驻二级页，不关页、实时刷新。 */
    public interface DetailHost {
        void showDetail(String title, String message);
        void showDetailConfirm(String title, String message, String posLabel, Runnable posAction);
        void startDownload(String title, String url, String tag, Sink sink);
    }

    /** v3.10：下载进度回调。onProgress 在后台线程触发，宿主负责切主线程刷 UI。 */
    public interface ProgressSink extends Sink {
        void onProgress(int pct, long done, long total);
        void onDone(File f);
        void onFail(String msg);
    }

    /** 包库条目：一个 .frp 资产。 */
    public static final class Pkg {
        public final String name, tag, url;
        public final long size;
        public Pkg(String name, String tag, String url, long size) {
            this.name = name; this.tag = tag; this.url = url; this.size = size;
        }
    }

    public interface ListCallback {
        void onList(List<Pkg> pkgs);
        void onError(String msg);
    }

    public interface FileCallback {
        void onFile(File f);
        void onError(String msg);
    }

    private static final String API_LATEST =
            "https://api.github.com/repos/caodaxian007/zybaibangos-ghostlock/releases/latest";
    private static final String API_LIST =
            "https://api.github.com/repos/caodaxian007/zybaibangos-ghostlock/releases?per_page=30";
    private static final String UA = "GhostLock419-App/1.0";
    /** v3.10：国内 GitHub CDN/API 常超时，统一走 gh-proxy 镜像站；失败自动回退直连。 */
    private static final String PROXY = "https://v4.gh-proxy.org/";

    private OnlineHelper() {}

    // ================================================================ 在线更新

    /** v3.10：供宿主进度页调用——开始下载并把进度回传给 ps。 */
    public static void startUpdateDownload(Activity act, String url, String tag, Sink sink, ProgressSink ps) {
        downloadAndInstall(act, url, tag, sink, ps);
    }

    /** 检查更新：后台拉 latest Release → 比版本 → 弹窗「下载并安装」。 */
    public static void checkUpdate(final Activity act, final Sink sink) {
        sink.log("→ 检查更新 …");
        new Thread(new Runnable() {
            public void run() {
                try {
                    JSONObject rel = new JSONObject(httpGet(API_LATEST));
                    final String tag = rel.optString("tag_name", "?");
                    final String body = rel.optString("body", "");
                    String apkUrl = null;
                    JSONArray assets = rel.optJSONArray("assets");
                    if (assets != null) {
                        for (int i = 0; i < assets.length(); i++) {
                            JSONObject a = assets.getJSONObject(i);
                            if (a.optString("name", "").toLowerCase().endsWith(".apk")) {
                                apkUrl = a.getString("browser_download_url");
                                break;
                            }
                        }
                    }
                    final String local = localVersion(act);
                    final int cmp = compareVersion(local, tag);
                    final String url = apkUrl;
                    final DetailHost host = (act instanceof DetailHost) ? (DetailHost) act : null;
                    runOnUi(act, new Runnable() {
                        public void run() {
                            if (cmp >= 0) {
                                sink.log("✓ 已是最新（本地 " + local + " ≥ 线上 " + tag + "）");
                                act.runOnUiThread(new Runnable() {
                                    public void run() {
                                        if (host != null) {
                                            host.showDetail("已是最新版本",
                                                    "本地版本：" + local + "\n线上版本：" + tag);
                                        } else {
                                            new AlertDialog.Builder(act)
                                                    .setTitle("已是最新版本")
                                                    .setMessage("本地版本：" + local + "\n线上版本：" + tag)
                                                    .setPositiveButton("确定", null)
                                                    .show();
                                        }
                                    }
                                });
                                return;
                            }
                            if (url == null) {
                                sink.log("✗ 线上 " + tag + " 没有 APK 附件");
                                return;
                            }
                            sink.log("发现新版本 " + tag + "（本地 " + local + "）");
                            if (host != null) {
                                host.showDetailConfirm("发现新版本 " + tag,
                                        "当前：" + local + "\n\n" + body,
                                        "下载并安装", new Runnable() {
                                            public void run() {
                                                // v3.10：进度常驻二级页，不关页、实时刷新。
                                                host.startDownload("正在下载 " + tag, url, tag, sink);
                                            }
                                        });
                            } else {
                                new AlertDialog.Builder(act)
                                        .setTitle("发现新版本 " + tag)
                                        .setMessage("当前：" + local + "\n\n" + body)
                                        .setPositiveButton("下载并安装", new android.content.DialogInterface.OnClickListener() {
                                            public void onClick(android.content.DialogInterface d, int w) {
                                                downloadAndInstall(act, url, tag, sink);
                                            }
                                        })
                                        .setNegativeButton("稍后", null)
                                        .show();
                            }
                        }
                    });
                } catch (Throwable t) {
                    final String msg = "更新检查失败: " + t.getClass().getSimpleName() + " " + t.getMessage();
                    sink.log("✗ " + msg);
                }
            }
        }, "updateCheck").start();
    }

    /** v3.10：下载并安装，进度回传给宿主的二级进度页（ps 可为 null，走纯日志）。 */
    private static void downloadAndInstall(final Activity act, final String url, final String tag,
                                           final Sink sink, final ProgressSink ps) {
        sink.log("→ 下载 " + tag + "（走代理站，失败自动回退直连）…");
        new Thread(new Runnable() {
            public void run() {
                try {
                    File dir = new File(act.getExternalFilesDir("update"), "");
                    dir.mkdirs();
                    File out = new File(dir, "GhostLock419-" + tag + ".apk");
                    httpDownload(url, out, ps != null ? ps : sink, ps);
                    sink.log("✓ 下载完成 " + out.getAbsolutePath() + "，拉起安装器 …");
                    if (ps != null) ps.onDone(out);
                    Intent it = new Intent(Intent.ACTION_VIEW);
                    it.setDataAndType(ApkFileProvider.uriFor(act, out),
                            "application/vnd.android.package-archive");
                    it.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                    act.startActivity(it);
                } catch (Throwable t) {
                    final String msg = "下载/安装失败: " + t.getClass().getSimpleName() + " " + t.getMessage();
                    sink.log("✗ " + msg);
                    if (ps != null) ps.onFail(msg);
                    act.runOnUiThread(new Runnable() {
                        public void run() {
                            if (act instanceof DetailHost) {
                                ((DetailHost) act).showDetail("更新失败",
                                        msg + "\n\n可点「打开发布页」手动下载。");
                            } else {
                                new AlertDialog.Builder(act)
                                        .setTitle("更新失败")
                                        .setMessage(msg + "\n\n可点「打开发布页」手动下载。")
                                        .setPositiveButton("确定", null)
                                        .show();
                            }
                        }
                    });
                }
            }
        }, "updateDownload").start();
    }

    /** 兼容无宿主时的 AlertDialog 路径（无进度页）。 */
    private static void downloadAndInstall(final Activity act, final String url, final String tag, final Sink sink) {
        downloadAndInstall(act, url, tag, sink, null);
    }

    // ================================================================ 包库抓取

    /** 列出 GitHub Release 里全部 .frp 物料包（跨 release 收集）。 */
    public static void fetchPackageList(final Sink sink, final ListCallback cb) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    JSONArray rels = new JSONArray(httpGet(API_LIST));
                    List<Pkg> pkgs = new ArrayList<Pkg>();
                    for (int r = 0; r < rels.length(); r++) {
                        JSONObject rel = rels.getJSONObject(r);
                        String tag = rel.optString("tag_name", "?");
                        JSONArray assets = rel.optJSONArray("assets");
                        if (assets == null) continue;
                        for (int i = 0; i < assets.length(); i++) {
                            JSONObject a = assets.getJSONObject(i);
                            String name = a.optString("name", "");
                            if (name.toLowerCase().endsWith(".frp")) {
                                pkgs.add(new Pkg(name, tag,
                                        a.getString("browser_download_url"),
                                        a.optLong("size", 0)));
                            }
                        }
                    }
                    sink.log("包库共 " + pkgs.size() + " 个 .frp");
                    cb.onList(pkgs);
                } catch (Throwable t) {
                    cb.onError("包库获取失败: " + t.getClass().getSimpleName() + " " + t.getMessage());
                }
            }
        }, "repoList").start();
    }

    /** 下载选中的 .frp 到 filesDir/downloads/（供 Frp.install 走完整校验链）。 */
    public static void download(final Context ctx, final Pkg pkg, final Sink sink, final FileCallback cb) {
        new Thread(new Runnable() {
            public void run() {
                try {
                    File dir = new File(ctx.getFilesDir(), "downloads");
                    dir.mkdirs();
                    File out = new File(dir, pkg.name);
                    httpDownload(pkg.url, out, sink);
                    if (out.length() != pkg.size && pkg.size > 0) {
                        sink.log("⚠ 实际 " + out.length() + " B ≠ 声明 " + pkg.size + " B，仍交校验链把关");
                    }
                    cb.onFile(out);
                } catch (Throwable t) {
                    cb.onError("下载失败: " + t.getClass().getSimpleName() + " " + t.getMessage());
                }
            }
        }, "repoDownload").start();
    }

    // ================================================================ 基础设施

    private static String localVersion(Context ctx) {
        try {
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(ctx.getPackageName(), 0);
            return pi.versionName != null ? pi.versionName : "0";
        } catch (Throwable t) { return "0"; }
    }

    /** 比较 "3.2-multitab" vs "v2.9-builtin" 这类版本串：按数字段逐段比。 */
    static int compareVersion(String local, String remote) {
        int[] a = nums(local), b = nums(remote);
        int n = Math.max(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int x = i < a.length ? a[i] : 0;
            int y = i < b.length ? b[i] : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    private static int[] nums(String s) {
        Matcher m = Pattern.compile("\\d+").matcher(s == null ? "" : s);
        List<Integer> out = new ArrayList<Integer>();
        while (m.find()) out.add(Integer.parseInt(m.group()));
        int[] r = new int[out.size()];
        for (int i = 0; i < r.length; i++) r[i] = out.get(i);
        return r;
    }

    private static void runOnUi(Activity act, Runnable r) { act.runOnUiThread(r); }

    /** v3.10：GET 优先走代理站，失败回退直连。 */
    private static String httpGet(String u) throws Exception {
        try {
            return httpGetOnce(PROXY + u);
        } catch (Throwable proxyFail) {
            return httpGetOnce(u);
        }
    }

    private static String httpGetOnce(String u) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(u).openConnection();
        c.setRequestProperty("User-Agent", UA);
        c.setRequestProperty("Accept", "application/vnd.github+json");
        c.setConnectTimeout(12000);
        c.setReadTimeout(20000);
        try {
            int code = c.getResponseCode();
            InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
            BufferedReader br = new BufferedReader(new InputStreamReader(in, "UTF-8"));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();
            if (code >= 400) throw new IllegalStateException("HTTP " + code + ": " + sb);
            return sb.toString();
        } finally { c.disconnect(); }
    }

    /** v3.10：下载优先走代理站，失败回退直连；每 1% 回调一次进度。 */
    private static void httpDownload(String u, File out, Sink sink, ProgressSink ps) throws Exception {
        try {
            httpDownloadOnce(PROXY + u, out, sink, ps);
        } catch (Throwable proxyFail) {
            if (out.exists()) out.delete();
            if (sink != null) sink.log("  ⚠ 代理下载失败，回退直连 …");
            if (ps != null) ps.onProgress(0, 0, 0);
            httpDownloadOnce(u, out, sink, ps);
        }
    }

    /** 包库 .frp 下载无进度页，走纯日志 Sink。 */
    private static void httpDownload(String u, File out, Sink sink) throws Exception {
        httpDownload(u, out, sink, null);
    }

    private static void httpDownloadOnce(String u, File out, Sink sink, ProgressSink ps) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(u).openConnection();
        c.setRequestProperty("User-Agent", UA);
        c.setConnectTimeout(12000);
        c.setReadTimeout(60000);
        try {
            int code = c.getResponseCode();
            if (code >= 400) throw new IllegalStateException("HTTP " + code);
            long total = c.getContentLengthLong();
            InputStream in = c.getInputStream();
            FileOutputStream fo = new FileOutputStream(out);
            byte[] buf = new byte[65536];
            long done = 0;
            int lastPct = -1, n;
            while ((n = in.read(buf)) > 0) {
                fo.write(buf, 0, n);
                done += n;
                if (total > 0) {
                    int pct = (int) (done * 100 / total);
                    if (pct != lastPct) {  // v3.10：每 1% 回调，不再 20% 一跳
                        lastPct = pct;
                        if (ps != null) ps.onProgress(pct, done, total);
                        if (sink != null) sink.log("  下载 " + pct + "%（" + done + "/" + total + " B）");
                    }
                }
            }
            fo.close();
            in.close();
            if (total <= 0 && ps != null) ps.onProgress(100, done, done);
            if (sink != null) sink.log("  下载 100%，共 " + done + " B");
        } finally { c.disconnect(); }
    }
}
