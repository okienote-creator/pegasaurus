package com.okie.pegasaurus;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.view.WindowManager;

/** Survivor-safety helpers shared by every screen: privacy screen, quick exit, disguised icon. */
final class Safety {
    /** Blocks screenshots and screen recording of Pegasaurus, so stalkerware that records the screen can't see what you found. */
    private static final java.util.WeakHashMap<Activity, java.util.function.Consumer<Integer>> REC = new java.util.WeakHashMap<>();

    /** Android 15+: warns the moment someone records, casts or screen-shares while Pegasaurus is open. */
    static void watchRecording(Activity a, boolean on) {
        if (android.os.Build.VERSION.SDK_INT < 35) return;
        try {
            WindowManager wm = a.getSystemService(WindowManager.class);
            java.util.function.Consumer<Integer> old = REC.remove(a);
            if (old != null) wm.removeScreenRecordingCallback(old);
            if (!on) return;
            java.util.function.Consumer<Integer> cb = st -> {
                if (st == WindowManager.SCREEN_RECORDING_STATE_VISIBLE)
                    android.widget.Toast.makeText(a, "⚠ Screen is being recorded or shared. Didn't start it? Stop it in Quick Settings.", android.widget.Toast.LENGTH_LONG).show();
            };
            REC.put(a, cb);
            cb.accept(wm.addScreenRecordingCallback(a.getMainExecutor(), cb));
        } catch (Throwable ignored) { }
    }

    static void apply(Activity a) {
        if (Prefs.disguised(a)) {   // opened from an alert, the screen would otherwise show "Pegasaurus" in the bar and recent apps
            a.setTitle("Notes");
            try { a.setTaskDescription(new android.app.ActivityManager.TaskDescription("Notes")); } catch (Exception ignored) { }
        }
        if (Prefs.privacyScreen(a)) a.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        else a.getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
    }

    /** Leaves instantly to the home screen and removes Pegasaurus from the recent-apps list. */
    static void quickExit(Activity a) {
        try {
            a.startActivity(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (Exception ignored) { }
        // A tool screen can only close itself: finishAndRemoveTask() clears recent apps only from a task's first screen.
        // So every Pegasaurus task is removed as a whole. (A link shared from another app opens in THAT app's task, which
        // isn't in this list; there only our own screen closes.)
        try {
            for (android.app.ActivityManager.AppTask t : a.getSystemService(android.app.ActivityManager.class).getAppTasks()) {
                try { t.finishAndRemoveTask(); } catch (Exception ignored) { }
            }
        } catch (Exception ignored) { }
        if (a.isFinishing()) return;
        if (a.isTaskRoot()) a.finishAndRemoveTask(); else a.finish();
    }

    /** Swaps the home-screen icon between "Pegasaurus" and a plain "Notes" icon. The normal icon is always restored if anything fails. */
    static boolean setDisguised(Context c, boolean on) {
        PackageManager pm = c.getPackageManager();
        ComponentName normal = new ComponentName(c, "com.okie.pegasaurus.LauncherDefault");
        ComponentName notes = new ComponentName(c, "com.okie.pegasaurus.LauncherNotes");
        try {
            // enable the new icon BEFORE disabling the old one, so the app is never left without any icon
            pm.setComponentEnabledSetting(on ? notes : normal, PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP);
            pm.setComponentEnabledSetting(on ? normal : notes,
                    on ? PackageManager.COMPONENT_ENABLED_STATE_DISABLED : PackageManager.COMPONENT_ENABLED_STATE_DEFAULT, PackageManager.DONT_KILL_APP);
            Prefs.setDisguised(c, on);
            // old alerts in the shade still say "Pegasaurus" (and point at the old icon): clear them, rename the channel
            try { c.getSystemService(android.app.NotificationManager.class).cancelAll(); } catch (Exception ignored) { }
            try { ScanJob.ensureChannel(c); } catch (Exception ignored) { }
            // the "Check link safety" entry in every app's Share menu would give the disguise away
            try {
                pm.setComponentEnabledSetting(new ComponentName(c, "com.okie.pegasaurus.LinkShare"),
                        on ? PackageManager.COMPONENT_ENABLED_STATE_DISABLED : PackageManager.COMPONENT_ENABLED_STATE_DEFAULT,
                        PackageManager.DONT_KILL_APP);
            } catch (Exception ignored) { }
            return true;
        } catch (Exception e) {
            try { pm.setComponentEnabledSetting(normal, PackageManager.COMPONENT_ENABLED_STATE_DEFAULT, PackageManager.DONT_KILL_APP); } catch (Exception ignored) { }
            return false;
        }
    }
}
