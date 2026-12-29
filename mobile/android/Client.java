package com.bezrabotnyi.mobile;

import android.content.Context;
import android.content.res.AssetManager;
import java.io.*;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.SecureRandom;

/** The common BezVPN client, a program of its own beside this application. */
final class Client {
    static final String ADDRESS = "http://127.0.0.1:28110";
    /** Other applications can open the address as well, but do not know these. */
    static final String PAGE_KEY = secret();
    private static final String SESSION = secret();
    private static final String[] LISTS = {"geoip.dat", "geosite.dat"};

    private Client() {}

    private static String secret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        StringBuilder text = new StringBuilder();
        for (byte part : bytes) text.append(String.format("%02x", part));
        return text.toString();
    }
    /** Settings, subscriptions and the socket: closed to other applications. */
    static File folder(Context context) {
        return new File(context.getFilesDir(), "bezvpn");
    }
    static Process start(Context context) throws IOException {
        File root = folder(context), bin = new File(root, "bin");
        if (!bin.isDirectory() && !bin.mkdirs()) throw new IOException("no folder for settings");
        unpackLists(context, bin);
        ProcessBuilder client = new ProcessBuilder(
            context.getApplicationInfo().nativeLibraryDir + "/libbezvpn.so", "serve");
        client.environment().put("HOME", context.getFilesDir().getPath());
        client.environment().put("TMPDIR", context.getCacheDir().getPath());
        client.environment().put("BEZ_DESKTOP_STATE_DIR", root.getPath());
        client.environment().put("BEZ_PAGE_KEY", PAGE_KEY);
        client.environment().put("BEZ_WEB_CSRF", SESSION);
        client.redirectErrorStream(true);
        client.redirectOutput(new File(root, "client.log"));
        return client.start();
    }
    /** Copies the lists of addresses and sites once for every installed version. */
    private static void unpackLists(Context context, File bin) throws IOException {
        Path stamp = new File(bin, "lists-of").toPath();
        String version;
        try {
            version = String.valueOf(context.getPackageManager().getPackageInfo(context.getPackageName(), 0).lastUpdateTime);
        } catch (android.content.pm.PackageManager.NameNotFoundException impossible) {
            throw new IOException(impossible);
        }
        if (Files.exists(stamp) && version.equals(new String(Files.readAllBytes(stamp), StandardCharsets.UTF_8))) return;
        AssetManager assets = context.getAssets();
        for (String name : LISTS) {
            Path near = new File(bin, name + ".new").toPath();
            try (InputStream list = assets.open(name)) {
                Files.copy(list, near, StandardCopyOption.REPLACE_EXISTING);
            }
            Files.move(near, new File(bin, name).toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        // The page offers to sign in at this site; without it any subscription will do.
        if (java.util.Arrays.asList(assets.list("")).contains("home-site")) {
            try (InputStream site = assets.open("home-site")) {
                Files.copy(site, new File(folder(context), "home-site").toPath(), StandardCopyOption.REPLACE_EXISTING);
            }
        }
        Files.write(stamp, version.getBytes(StandardCharsets.UTF_8));
    }
    /** Presses a button of the page. Says whether the client has accepted it. */
    static boolean press(String action, String value) {
        for (int attempt = 0; attempt < 40; attempt++) {
            try {
                HttpURLConnection call = (HttpURLConnection) new URL(ADDRESS + "/api/v1/actions").openConnection(java.net.Proxy.NO_PROXY);
                call.setRequestMethod("POST");
                call.setDoOutput(true);
                call.setConnectTimeout(2000);
                call.setReadTimeout(60000);
                call.setRequestProperty("Content-Type", "application/json");
                call.setRequestProperty("Cookie", "bez_key=" + PAGE_KEY);
                call.setRequestProperty("X-Bez-CSRF", SESSION);
                String body = value == null ? "{\"action\":\"" + action + "\"}"
                    : "{\"action\":\"" + action + "\",\"value\":\"" + value + "\"}";
                try (OutputStream out = call.getOutputStream()) {
                    out.write(body.getBytes(StandardCharsets.UTF_8));
                }
                int code = call.getResponseCode();
                call.disconnect();
                // 409: another change is still running.
                if (code != 409) return code == 200;
            } catch (java.net.ConnectException starting) {
                // The client opens its address a moment later.
            } catch (IOException broken) {
                return false;
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException stop) {
                return false;
            }
        }
        return false;
    }
}
