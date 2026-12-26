package com.okie.pegasaurus;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Re-arms round-the-clock protection after the phone restarts or Pegasaurus is updated. */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent i) {
        // exported for the system: only these two protected broadcasts count, so no other app can poke it
        String a = i == null ? null : i.getAction();
        if (!Intent.ACTION_BOOT_COMPLETED.equals(a) && !Intent.ACTION_MY_PACKAGE_REPLACED.equals(a)) return;
        try { TrackerWatch.rearm(c, true); } catch (Throwable ignored) { }   // force: the old scan died with the restart; its own switch, independent of the other always-on jobs
        if (!Prefs.background(c)) return;
        ScanJob.schedule(c, true);
        WatchJob.schedule(c, true); TripwireJob.schedule(c, true); TripwireJob.catchUp(c);
    }
}
