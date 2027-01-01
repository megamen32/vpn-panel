package com.bezrabotnyi.mobile;

import android.app.*;
import android.content.Context;
import android.content.Intent;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.*;

/** Keeps the client running and does for it what only an application may do. */
public final class Tunnel extends VpnService {
    static final String PAGE = "page";
    static final String RESTORE = "restore";
    private static final String OFF = "off";
    private static final String CHANNEL = "route";
    /** The window that can show the question of Android; it lives in this same process. */
    static volatile Main window;
    private static final BlockingQueue<Boolean> PERMITS = new ArrayBlockingQueue<>(1);

    private final ExecutorService work = Executors.newSingleThreadExecutor();
    private Process client;
    private LocalSocket place;
    private Network network;
    private volatile ParcelFileDescriptor tunnel;
    private volatile boolean ended;

    static void permitted(boolean yes) {
        PERMITS.clear();
        PERMITS.offer(yes);
    }

    @Override public void onCreate() {
        super.onCreate();
        getSystemService(NotificationManager.class).createNotificationChannel(
            new NotificationChannel(CHANNEL, "Подключение", NotificationManager.IMPORTANCE_LOW));
        try {
            File root = Client.folder(this);
            if (!root.isDirectory() && !root.mkdirs()) throw new IOException("no folder for settings");
            network = new Network(this, new File(root, "network.json"));
            listen(new File(root, "application.sock"));
        } catch (IOException error) {
            android.util.Log.e("BezVPN", "the client cannot start", error);
        }
        new Thread(this::keepClient, "client").start();
    }
    /** An action of the person, or a start by Android itself: "always-on VPN" or after a crash. */
    @Override public int onStartCommand(Intent intent, int flags, int id) {
        String action = intent == null ? null : intent.getAction();
        if (OFF.equals(action)) work.execute(() -> Client.press("off", null));
        else if (SERVICE_INTERFACE.equals(action) || RESTORE.equals(action) || wanted()) {
            if (tunnel == null) show("Подключаемся…");
            // Always-on is Android's request, even without our saved marker.
            if (SERVICE_INTERFACE.equals(action) || wanted()) connect();
            else if (tunnel == null) hide();
        }
        return START_STICKY;
    }
    static boolean requested(Context context) {
        return new File(Client.folder(context), "full-tunnel").isFile();
    }
    private boolean wanted() {
        return tunnel == null && requested(this);
    }
    private void connect() {
        work.execute(() -> {
            if (tunnel == null && !Client.press("connection", "vpn") && tunnel == null) hide();
        });
    }
    private void keepClient() {
        while (!ended) {
            try {
                client = Client.start(this);
                client.waitFor();
                if (!ended && wanted()) connect();
                Thread.sleep(1000);
            } catch (IOException error) {
                android.util.Log.e("BezVPN", "the client cannot start", error);
                return;
            } catch (InterruptedException stop) {
                return;
            }
        }
    }

    // The private socket: one word from the client, one answer.

    private void listen(File path) throws IOException {
        if (path.exists() && !path.delete()) throw new IOException("the old socket stays");
        place = new LocalSocket();
        place.bind(new LocalSocketAddress(path.getPath(), LocalSocketAddress.Namespace.FILESYSTEM));
        LocalServerSocket server = new LocalServerSocket(place.getFileDescriptor());
        new Thread(() -> {
            while (!ended) {
                try (LocalSocket guest = server.accept()) {
                    answer(guest);
                } catch (IOException gone) {
                    if (ended) return;
                }
            }
        }, "socket").start();
    }
    private void answer(LocalSocket guest) throws IOException {
        String word = new BufferedReader(new InputStreamReader(guest.getInputStream(), StandardCharsets.UTF_8)).readLine();
        String reply;
        if ("permit".equals(word)) reply = permit();
        else if ("open".equals(word)) reply = open(guest);
        else if ("close".equals(word)) reply = close();
        else reply = "неизвестная просьба";
        guest.getOutputStream().write((reply + "\n").getBytes(StandardCharsets.UTF_8));
    }
    private String permit() {
        Intent question = prepare(this);
        if (question == null) return "ok";
        Main shown = window;
        if (shown == null) return "Откройте BezVPN и включите VPN на экране: Android должен спросить разрешение";
        PERMITS.clear();
        shown.askPermit(question);
        try {
            Boolean yes = PERMITS.poll(85, TimeUnit.SECONDS);
            if (yes != null && yes && prepare(this) == null) return "ok";
        } catch (InterruptedException stop) {
            return "BezVPN закрывается";
        }
        return "Android не разрешил VPN. Если в настройках Android включена «Постоянная VPN» другой программы, выключите её";
    }
    private String open(LocalSocket guest) {
        ParcelFileDescriptor next;
        try {
            Builder builder = new Builder().setSession("BezVPN").setMtu(1500).setBlocking(false)
                .addAddress("172.19.0.1", 30).addAddress("fdfe:dcba:9876::1", 126)
                .addRoute("0.0.0.0", 0).addRoute("::", 0).addDnsServer("172.19.0.2")
                // The engine itself has to reach its servers past the tunnel.
                .addDisallowedApplication(getPackageName())
                .setConfigureIntent(windowIntent());
            for (String name : PastVpn.read(Client.folder(this))) letPast(builder, name);
            next = builder.establish();
        } catch (android.content.pm.PackageManager.NameNotFoundException | IOException | RuntimeException error) {
            return "Android не открыл туннель: " + error.getMessage();
        }
        if (next == null) return "Android отозвал разрешение на VPN";
        ParcelFileDescriptor before = tunnel;
        tunnel = next;
        // The old one is closed only now, so nothing goes past the VPN in between.
        shut(before);
        guest.setFileDescriptorsForSend(new FileDescriptor[]{next.getFileDescriptor()});
        show("VPN включён");
        return "ok";
    }
    /** An application that is not installed must not keep the VPN from starting. */
    private static void letPast(Builder builder, String name) {
        try {
            builder.addDisallowedApplication(name);
        } catch (android.content.pm.PackageManager.NameNotFoundException missing) {
            android.util.Log.w("BezVPN", "past the VPN: no such application " + name);
        }
    }
    private String close() {
        ParcelFileDescriptor before = tunnel;
        tunnel = null;
        shut(before);
        hide();
        return "ok";
    }
    private static void shut(ParcelFileDescriptor file) {
        try {
            if (file != null) file.close();
        } catch (IOException ignored) {
            // The system closes it together with the process.
        }
    }

    // What the person sees without the window.

    private PendingIntent windowIntent() {
        return PendingIntent.getActivity(this, 0, new Intent(this, Main.class), PendingIntent.FLAG_IMMUTABLE);
    }
    private void show(String text) {
        PendingIntent off = PendingIntent.getService(this, 1, new Intent(this, Tunnel.class).setAction(OFF), PendingIntent.FLAG_IMMUTABLE);
        startForeground(1, new Notification.Builder(this, CHANNEL).setContentTitle("BezVPN").setContentText(text)
            .setSmallIcon(R.drawable.state).setOngoing(true).setContentIntent(windowIntent())
            .addAction(new Notification.Action.Builder(null, "Выключить", off).build()).build());
    }
    private void hide() {
        stopForeground(STOP_FOREGROUND_REMOVE);
    }
    /** Another VPN took over, or the person withdrew the permission. */
    @Override public void onRevoke() {
        close();
        work.execute(() -> Client.press("off", null));
    }
    @Override public void onDestroy() {
        ended = true;
        shut(tunnel);
        if (network != null) network.close();
        if (client != null) client.destroy();
        try {
            if (place != null) place.close();
        } catch (IOException ignored) {
            // The process ends anyway.
        }
        work.shutdownNow();
        super.onDestroy();
    }
}
