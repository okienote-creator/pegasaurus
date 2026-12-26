package com.okie.pegasaurus;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/**
 * Fires on every SIM insert, removal or change (CARRIER_CONFIG_CHANGED is a protected system broadcast apps may still
 * receive in the background), so a SIM swap or a new eSIM is reported right away instead of at the next scan.
 */
public class SimReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        if (!"android.telephony.action.CARRIER_CONFIG_CHANGED".equals(i.getAction())) return;
        PendingResult pr = goAsync();
        new Thread(() -> {
            try {
                java.util.List<String> fresh = SimGuard.recordNewSims(c);
                if (!fresh.isEmpty())   // always noted for the app's own screen
                    c.getSharedPreferences("sim_ids", Context.MODE_PRIVATE).edit().putString("alert", String.join("; ", fresh)).apply();
                // ...but a notification only for people who turned on round-the-clock protection
                if (!fresh.isEmpty() && Prefs.background(c)) {
                    ScanJob.notify(c, ScanJob.uniqueId(8), "⚠ Pegasaurus: a new SIM card was put in",
                            "A SIM or eSIM this phone has never had just appeared. If you didn't do this, call your carrier from "
                                    + "another phone now.", true);
                }
            } catch (Throwable ignored) { }
            pr.finish();
        }).start();
    }
}
