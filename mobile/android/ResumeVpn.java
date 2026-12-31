package com.bezrabotnyi.mobile;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

/** Restore the user's active VPN after unlock or an in-place package update. */
public final class ResumeVpn extends BroadcastReceiver {
    @Override public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        if ((Intent.ACTION_BOOT_COMPLETED.equals(action) || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action))
            && Tunnel.requested(context) && VpnService.prepare(context) == null)
            context.startForegroundService(new Intent(context, Tunnel.class).setAction(Tunnel.RESTORE));
    }
}
