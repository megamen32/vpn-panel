package com.bezrabotnyi.mobile;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

/** Gives the system installer temporary read access to one staged update. */
public final class UpdateApk extends ContentProvider {
    static final String TYPE = "application/vnd.android.package-archive";
    private static final String NAME = "BezVPN.apk";
    private static final Uri APK = Uri.parse("content://com.bezrabotnyi.mobile.update/" + NAME);
    private static final long LIMIT = 256L * 1024 * 1024;

    private static File staged(Context context) {
        return new File(context.getCacheDir(), NAME);
    }

    /** Import only a newer BezVPN package. Android checks its signature and asks for confirmation. */
    @SuppressWarnings("deprecation")
    static Intent stage(Context context, Uri source) throws IOException {
        File temp = File.createTempFile("update-", ".apk", context.getCacheDir());
        try {
            try (InputStream in = context.getContentResolver().openInputStream(source);
                 OutputStream out = new FileOutputStream(temp)) {
                if (in == null) throw new IOException("missing APK");
                byte[] buffer = new byte[64 * 1024];
                long total = 0;
                for (int n; (n = in.read(buffer)) != -1;) {
                    total += n;
                    if (total > LIMIT) throw new IOException("APK is too large");
                    out.write(buffer, 0, n);
                }
            }
            PackageManager manager = context.getPackageManager();
            PackageInfo incoming = manager.getPackageArchiveInfo(temp.getPath(), 0);
            PackageInfo current = manager.getPackageInfo(context.getPackageName(), 0);
            if (incoming == null || !current.packageName.equals(incoming.packageName)
                || version(incoming) <= version(current))
                throw new IOException("not a newer BezVPN APK");
            Files.move(temp.toPath(), staged(context).toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            return new Intent(Intent.ACTION_VIEW).setDataAndType(APK, TYPE)
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (PackageManager.NameNotFoundException error) {
            throw new IOException(error);
        } finally {
            temp.delete();
        }
    }

    @SuppressWarnings("deprecation")
    private static long version(PackageInfo info) {
        return Build.VERSION.SDK_INT >= 28 ? info.getLongVersionCode() : info.versionCode;
    }

    @Override public boolean onCreate() { return true; }
    @Override public String getType(Uri uri) { return APK.equals(uri) ? TYPE : null; }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!APK.equals(uri) || !"r".equals(mode)) throw new FileNotFoundException();
        return ParcelFileDescriptor.open(staged(getContext()), ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String order) {
        if (!APK.equals(uri)) return null;
        String[] columns = projection != null ? projection : new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE};
        MatrixCursor cursor = new MatrixCursor(columns, 1);
        MatrixCursor.RowBuilder row = cursor.newRow();
        for (String column : columns)
            row.add(OpenableColumns.DISPLAY_NAME.equals(column) ? NAME
                : OpenableColumns.SIZE.equals(column) ? staged(getContext()).length() : null);
        return cursor;
    }

    @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] args) { throw new UnsupportedOperationException(); }
    @Override public int delete(Uri uri, String selection, String[] args) { throw new UnsupportedOperationException(); }
}
