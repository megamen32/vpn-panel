package com.bezrabotnyi.mobile;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.WindowInsets;
import android.webkit.*;

/** One window with the page that every BezVPN shows. */
public final class Main extends Activity {
    private static final int PERMIT = 1, FILE = 2, NOTIFY = 3, SAVE = 4;
    private static final int APK_FILE = 5, APK_PERMISSION = 6;
    private static final String APK_LINK = Client.ADDRESS + "/install-android-update";
    private WebView page;
    private ValueCallback<Uri[]> chosen;
    private String saving;
    /** The site where the person signs in now. It sends them back to the page. */
    private String signIn;
    /** Kept until the local page loads, including while the client is starting. */
    private String pendingInvitation;

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        page = new WebView(this);
        page.getSettings().setJavaScriptEnabled(true);
        page.getSettings().setDomStorageEnabled(true);
        page.getSettings().setAllowFileAccess(false);
        page.getSettings().setAllowContentAccess(false);
        page.setWebViewClient(new Browser());
        page.setWebChromeClient(new Dialogs());
        page.setOnApplyWindowInsetsListener((view, insets) -> {
            keepClear(insets);
            return insets;
        });
        setContentView(page);
        if (Build.VERSION.SDK_INT >= 33 && saved == null)
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, NOTIFY);
        page.addJavascriptInterface(new Files(), "BezApplication");
        pendingInvitation = invitation(getIntent());
        open();
    }
    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        String link = invitation(intent);
        if (link != null) {
            pendingInvitation = link;
            open();
        }
    }
    private static String invitation(Intent intent) {
        Uri address = intent.getData();
        if (!Intent.ACTION_VIEW.equals(intent.getAction()) || address == null
                || !"bezvpn".equals(address.getScheme()) || !"join".equals(address.getEncodedAuthority())
                || !(address.getPath() == null || address.getPath().isEmpty()) || address.getFragment() != null) return null;
        String link = address.getQueryParameter("link");
        return link == null || link.isEmpty() || link.length() > 2048 ? null : link;
    }
    /** Since Android 15 a window lies under the clock, the buttons and the keyboard. */
    private void keepClear(WindowInsets insets) {
        if (Build.VERSION.SDK_INT < 30) return;
        android.graphics.Insets edge = insets.getInsets(
            WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
        android.view.ViewGroup.MarginLayoutParams place = (android.view.ViewGroup.MarginLayoutParams) page.getLayoutParams();
        place.setMargins(edge.left, edge.top, edge.right, edge.bottom);
        page.setLayoutParams(place);
    }
    private void open() {
        CookieManager.getInstance().setCookie(Client.ADDRESS, "bez_key=" + Client.PAGE_KEY + "; HttpOnly; SameSite=Lax");
        page.loadUrl(Client.ADDRESS + "/");
    }
    @Override protected void onStart() {
        super.onStart();
        Tunnel.window = this;
        // Android may have stopped the client while nobody looked and the VPN was off.
        startService(new Intent(this, Tunnel.class).setAction(Tunnel.PAGE));
    }
    @Override protected void onDestroy() {
        if (Tunnel.window == this) Tunnel.window = null;
        page.destroy();
        super.onDestroy();
    }
    @SuppressWarnings("deprecation")
    @Override public void onBackPressed() {
        if (page.canGoBack()) page.goBack(); else moveTaskToBack(true);
    }
    /** Shows the question of Android whether this application may be a VPN. */
    void askPermit(Intent question) {
        runOnUiThread(() -> startActivityForResult(question, PERMIT));
    }
    @Override protected void onActivityResult(int id, int result, Intent data) {
        super.onActivityResult(id, result, data);
        if (id == PERMIT) Tunnel.permitted(result == RESULT_OK);
        if (id == APK_PERMISSION && getPackageManager().canRequestPackageInstalls()) chooseUpdate();
        if (id == APK_FILE && result == RESULT_OK && data != null && data.getData() != null)
            installUpdate(data.getData());
        if (id == FILE && chosen != null) {
            chosen.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(result, data));
            chosen = null;
        }
        if (id == SAVE && saving != null) {
            if (result == RESULT_OK && data != null && data.getData() != null) write(data.getData(), saving);
            saving = null;
        }
    }
    private void chooseUpdate() {
        if (!getPackageManager().canRequestPackageInstalls()) {
            startActivityForResult(new Intent(android.provider.Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.fromParts("package", getPackageName(), null)), APK_PERMISSION);
            return;
        }
        startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("*/*").putExtra(Intent.EXTRA_MIME_TYPES,
                new String[]{UpdateApk.TYPE, "application/octet-stream"}), APK_FILE);
    }
    private void installUpdate(Uri source) {
        new Thread(() -> {
            try {
                Intent install = UpdateApk.stage(getApplicationContext(), source);
                runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    try {
                        startActivity(install);
                    } catch (android.content.ActivityNotFoundException error) {
                        updateError();
                    }
                });
            } catch (java.io.IOException | SecurityException error) {
                runOnUiThread(this::updateError);
            }
        }, "update-apk").start();
    }
    private void updateError() {
        if (!isFinishing() && !isDestroyed())
            android.widget.Toast.makeText(this, "Не удалось открыть APK. Выберите более новую сборку BezVPN.",
                android.widget.Toast.LENGTH_LONG).show();
    }
    private void write(Uri place, String text) {
        try (java.io.OutputStream out = getContentResolver().openOutputStream(place, "wt")) {
            out.write(text.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (java.io.IOException error) {
            android.widget.Toast.makeText(this, "Файл не сохранён", android.widget.Toast.LENGTH_LONG).show();
        }
    }

    /** What the page asks of the application: only to save a text where the person says. */
    private final class Files {
        @JavascriptInterface public void save(String name, String text) {
            runOnUiThread(() -> {
                if (!own(page.getUrl())) return;
                saving = text;
                startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("text/plain").putExtra(Intent.EXTRA_TITLE, name), SAVE);
            });
        }
    }
    private static boolean own(String address) {
        return address != null && address.startsWith(Client.ADDRESS + "/");
    }

    private final class Browser extends WebViewClient {
        @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            Uri address = request.getUrl();
            if (APK_LINK.equals(address.toString())) {
                if (request.isForMainFrame() && request.hasGesture() && own(view.getUrl())) chooseUpdate();
                return true;
            }
            if (own(address.toString())) {
                signIn = null;
                return false;
            }
            if (own(view.getUrl()) && "https".equals(address.getScheme()) && "/connect".equals(address.getPath()))
                signIn = address.getHost();
            if (signIn != null && signIn.equals(address.getHost())) return false;
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, address));
            } catch (android.content.ActivityNotFoundException nobody) {
                return true;
            }
            return true;
        }
        /** The client needs a moment to start. */
        @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
            if (!request.isForMainFrame()) return;
            view.loadData("", "text/html", "utf-8");
            view.postDelayed(Main.this::open, 300);
        }
        @Override public void onPageFinished(WebView view, String address) {
            if (!own(address) || !own(view.getUrl())) return;
            view.clearHistory();
            String link = pendingInvitation;
            if (link == null) return;
            // Deliver only to the initialized local page, never to the site
            // itself. Retain the link if the first page failed during startup.
            view.evaluateJavascript("location.origin === '" + Client.ADDRESS
                + "' && typeof androidInvitation === 'function' && androidInvitation("
                + org.json.JSONObject.quote(link) + ")", accepted -> {
                    if ("true".equals(accepted) && link == pendingInvitation) pendingInvitation = null;
                });
        }
    }
    private final class Dialogs extends WebChromeClient {
        @Override public boolean onShowFileChooser(WebView view, ValueCallback<Uri[]> answer, FileChooserParams wish) {
            if (chosen != null) chosen.onReceiveValue(null);
            chosen = answer;
            startActivityForResult(wish.createIntent(), FILE);
            return true;
        }
    }
}
