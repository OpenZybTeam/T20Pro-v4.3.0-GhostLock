package com.fne.universal;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;

/**
 * v3.2：自写最小 FileProvider（工程无 androidx），只为一件事——
 * 把已下载的 APK 以 content:// URI 共享给系统安装器。
 * 只开放 update/ 目录下的文件，只读，不做任何其他暴露。
 */
public class ApkFileProvider extends ContentProvider {

    public static Uri uriFor(Context ctx, File f) {
        return new Uri.Builder().scheme("content")
                .authority(ctx.getPackageName() + ".apkprovider")
                .appendPath("apk")
                .appendPath(f.getName())
                .build();
    }

    private File resolve(Uri uri) {
        Context ctx = getContext();
        if (ctx == null || uri == null) return null;
        String name = uri.getLastPathSegment();
        if (name == null || name.contains("/") || name.contains("..")) return null;
        File dir = ctx.getExternalFilesDir("update");
        if (dir == null) return null;
        File f = new File(dir, name);
        return f.isFile() ? f : null;
    }

    @Override public boolean onCreate() { return true; }

    @Override public String getType(Uri uri) {
        return "application/vnd.android.package-archive";
    }

    @Override public Cursor query(Uri uri, String[] proj, String sel, String[] selArgs, String sort) {
        File f = resolve(uri);
        MatrixCursor c = new MatrixCursor(new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
        c.addRow(new Object[]{f != null ? f.getName() : "update.apk", f != null ? f.length() : 0L});
        return c;
    }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        File f = resolve(uri);
        if (f == null) throw new FileNotFoundException("apk not found");
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override public Uri insert(Uri uri, ContentValues v) { throw new UnsupportedOperationException(); }
    @Override public int delete(Uri uri, String sel, String[] args) { return 0; }
    @Override public int update(Uri uri, ContentValues v, String sel, String[] args) { return 0; }
}
