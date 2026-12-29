package com.bezrabotnyi.mobile;

import android.content.Context;
import android.net.*;
import android.telephony.TelephonyManager;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.stream.Collectors;
import org.json.JSONException;
import org.json.JSONObject;

/** Writes down for the client which network the phone is on now. */
final class Network extends ConnectivityManager.NetworkCallback {
    private final ConnectivityManager system;
    private final TelephonyManager phone;
    private final Path file;
    private NetworkCapabilities kind;
    private LinkProperties link;

    Network(Context context, File file) {
        this.file = file.toPath();
        system = context.getSystemService(ConnectivityManager.class);
        phone = context.getSystemService(TelephonyManager.class);
        write("{}");
        // The VPN itself is not the network the phone is on.
        if (android.os.Build.VERSION.SDK_INT >= 31)
            system.registerBestMatchingNetworkCallback(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(),
                this, new android.os.Handler(context.getMainLooper()));
        else system.registerDefaultNetworkCallback(this);
    }
    void close() {
        system.unregisterNetworkCallback(this);
    }
    @Override public void onCapabilitiesChanged(android.net.Network network, NetworkCapabilities now) {
        kind = now;
        tell();
    }
    @Override public void onLinkPropertiesChanged(android.net.Network network, LinkProperties now) {
        link = now;
        tell();
    }
    @Override public void onLost(android.net.Network network) {
        kind = null;
        link = null;
        write("{}");
    }
    private static String name(NetworkCapabilities kind) {
        if (kind.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return "wifi";
        if (kind.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) return "mobile";
        if (kind.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) return "ethernet";
        return "other";
    }
    private static String router(LinkProperties link) {
        return link.getRoutes().stream().filter(RouteInfo::isDefaultRoute).map(RouteInfo::getGateway)
            .filter(java.util.Objects::nonNull).map(java.net.InetAddress::getHostAddress).sorted().collect(Collectors.joining(","));
    }
    private void tell() {
        if (kind == null || link == null) return;
        String now = name(kind), router = router(link);
        String place = now.equals("mobile") ? phone.getNetworkOperator() : router + "|" + link.getDomains();
        try {
            write(new JSONObject().put("kind", now).put("interface", link.getInterfaceName())
                .put("gateway", router).put("place", place).toString());
        } catch (JSONException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
    private void write(String text) {
        Path near = file.resolveSibling(file.getFileName() + ".new");
        try {
            Files.write(near, text.getBytes(StandardCharsets.UTF_8));
            Files.move(near, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException error) {
            android.util.Log.w("BezVPN", "the network is not written down", error);
        }
    }
}
