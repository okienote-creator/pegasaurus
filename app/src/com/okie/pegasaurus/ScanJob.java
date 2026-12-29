package com.okie.pegasaurus;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.HashSet;
import java.util.Set;

/** Daily background scan: refreshes the threat list weekly and alerts on anything new. */
public class ScanJob extends JobService {
    static final int JOB_ID = 4242;
    static final String CHANNEL = "alerts";

    static void schedule(Context c, boolean on) {
        JobScheduler js = (JobScheduler) c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        UpdateJob.schedule(c, on);
        if (!on) { js.cancel(JOB_ID); return; }
        JobInfo ji = new JobInfo.Builder(JOB_ID, new ComponentName(c, ScanJob.class))
                .setPeriodic(24L * 60 * 60 * 1000)
                .setPersisted(true)
                .setRequiresBatteryNotLow(true)
                .build();
        js.schedule(ji);
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        new Thread(() -> {
            try { runOnce(this); } catch (Throwable ignored) { }
            jobFinished(params, false);
        }).start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) { return true; }

    private static final int MODE_PRIVATE_COMPAT = Context.MODE_PRIVATE;

    /** Puts back any always-on job that's missing (after a force stop, or file access granted later). */
    static void ensureJobs(Context c) {
        if (!Prefs.background(c)) return;
        try {
            android.app.job.JobScheduler js = c.getSystemService(android.app.job.JobScheduler.class);
            if (js == null) return;
            if (js.getPendingJob(JOB_ID) == null) schedule(c, true);
            if (js.getPendingJob(UpdateJob.JOB_ID) == null) UpdateJob.schedule(c, true);
            if (js.getPendingJob(WatchJob.JOB_ID) == null) WatchJob.schedule(c, true);
            if (js.getPendingJob(TripwireJob.JOB_ID) == null) { TripwireJob.schedule(c, true); TripwireJob.catchUp(c); }
        } catch (Exception ignored) { }
    }

    /** True when this run has a known threat that wasn't reported before (the threat alert will cover it). */
    private static boolean newThreatsFirst(Context c, Model.ScanResult r) {
        java.util.Set<String> told = c.getSharedPreferences("threat_alert", Context.MODE_PRIVATE).getStringSet("told", new java.util.HashSet<>());
        for (Model.Finding f : r.findings)
            if (f.knownThreat && !told.contains(f.pkg != null ? f.pkg : String.valueOf(f.title))) return true;
        return false;
    }

    static void runOnce(Context c) {
        ensureJobs(c);
        long now = System.currentTimeMillis();
        UpdateJob.refresh(c, false);
        try { TrackerWatch.rearm(c); } catch (Throwable ignored) { }   // Bluetooth off/on drops the tracker watch
        JSONArray hist = Prefs.history(c);
        int lastHigh = 0;
        try { if (hist.length() > 0) lastHigh = ((JSONObject) hist.get(0)).optInt("high"); } catch (Exception ignored) { }
        Set<String> before = Prefs.lastPackages(c);
        boolean hadScan = Prefs.lastScanAt(c) > 0;

        Model.ScanResult r = new Scanner(c, null).run();
        if (SimGuard.takeAlert(c))   // its own alert: it must not get lost behind the others
            tell(c, uniqueId(8), "⚠ Pegasaurus: your SIM changed",
                    "A SIM or eSIM was added, replaced or moved. If you didn't do this, call your carrier from another "
                            + "phone now.", true);

        Set<String> added = new HashSet<>(r.packages);
        added.removeAll(before);
        Prefs.saveScan(c, r);

        // Constant AI watch: every AI app and every AI combination is re-checked each run; a NEW medium/high AI risk
        // (a new AI app, an AI that just got access to your screen or notifications, a new risky AI combination, or a
        // new AI flaw published in the live rules) is reported right away instead of waiting for the next manual scan.
        android.content.SharedPreferences ap = c.getSharedPreferences("ai_watch", MODE_PRIVATE_COMPAT);
        Set<String> aiBefore = ap.getStringSet("risks", null);
        Set<String> aiNow = new HashSet<>();
        for (Model.Finding f : r.findings)
            if (f.sev != Model.Sev.LOW && f.sev != Model.Sev.INFO && f.title != null
                    && f.title.matches("(?s).*\\b(AI|ChatGPT|Gemini|Copilot|Claude|DeepSeek|chatbot|assistant)\\b.*"))
                aiNow.add((f.pkg != null ? f.pkg + "|" : "") + f.title.replaceAll("\\d+", "#"));   // counts changing isn't "new"
        ap.edit().putStringSet("risks", aiNow).apply();
        boolean aiHighNew = false;
        if (aiBefore != null && !(r.verdict == Model.Verdict.THREAT && newThreatsFirst(c, r)) && r.highCount <= lastHigh) {   // the spyware/high alert already covers it
            Set<String> fresh = new HashSet<>(aiNow);
            fresh.removeAll(aiBefore);
            for (Model.Finding f : r.findings)
                if (f.sev == Model.Sev.HIGH && f.title != null && fresh.contains((f.pkg != null ? f.pkg + "|" : "") + f.title.replaceAll("\\d+", "#"))) aiHighNew = true;
            if (!fresh.isEmpty())   // neutral: spyware with notification access must not learn it was spotted
                tell(c, 10, "Pegasaurus: a new AI risk needs a look",
                        (fresh.size() > 1 ? fresh.size() + " new AI risks were" : "A new AI risk was") + " found. Open the app to see it.", aiHighNew);
        }

        java.util.Set<String> threatsNow = new java.util.HashSet<>();
        for (Model.Finding f : r.findings) if (f.knownThreat) threatsNow.add(f.pkg != null ? f.pkg : String.valueOf(f.title));
        android.content.SharedPreferences tp = c.getSharedPreferences("threat_alert", Context.MODE_PRIVATE);
        java.util.Set<String> told = tp.getStringSet("told", new java.util.HashSet<>());
        java.util.Set<String> newThreats = new java.util.HashSet<>(threatsNow);
        newThreats.removeAll(told);
        tp.edit().putStringSet("told", threatsNow).apply();
        // Only when something NEW is found (a survivor may be leaving a known one in place on purpose), in neutral words:
        // spyware with notification access reads alert text whatever the lock-screen setting. A known threat left in
        // place must not silence the other alerts (a second spy app installed later still has to be reported).
        if (r.verdict == Model.Verdict.THREAT && !newThreats.isEmpty()) {
            tell(c, 1, "Pegasaurus: please open the app",
                    "Something needs your attention. Read the safety note in the app before changing anything.", true);
        } else if (r.highCount > lastHigh) {
            tell(c, 2, "Pegasaurus: new high-risk warning",
                    r.highCount + " high-risk item(s) now. Open the app to see what changed.", true);
        } else if (hadScan && !added.isEmpty()) {
            tell(c, 3, added.size() + " new app(s) on your phone",
                    "Make sure you installed " + (added.size() == 1 ? "it" : "them") + " yourself. Tap to review.", false);
        } else if (r.highCount == 0 && r.mediumCount == 0 && r.threatListLoaded && Prefs.lastFileHigh(c) == 0 && !Prefs.disguised(c)
                && now - Prefs.lastAllClear(c) > 7L * 86_400_000L) {
            // Peace of mind: one calm "all clear" a week when nothing is wrong.
            Prefs.setLastAllClear(c, now);
            tell(c, 6, "✓ Pegasaurus: no known spyware found this week",
                    "Checked " + r.appCount + " apps and your security settings. No known spyware or high-risk items found.", false);
        }
    }

    /** An alert that asks the person to open the app: whatever result is still in memory is now out of date. */
    static void tell(Context c, int id, String title, String text, boolean urgent) {
        Prefs.setAlertAt(c, System.currentTimeMillis());
        notify(c, id, title, text, urgent);
    }

    /**
     * Same channel id either way; createNotificationChannel only updates the name and description of an existing
     * channel, so the name shown in the phone's Settings follows the disguise ("Reminders" vs "Security alerts").
     */
    static void ensureChannel(Context c) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        boolean hide = Prefs.disguised(c);
        String name = hide ? "Reminders" : "Security alerts";
        String desc = hide ? "Note reminders" : "Spyware or malware found, new high-risk warnings and new apps";
        NotificationChannel cur = nm.getNotificationChannel(CHANNEL);
        if (cur != null && name.contentEquals(cur.getName() == null ? "" : cur.getName())
                && desc.equals(cur.getDescription())) return;
        NotificationChannel ch = new NotificationChannel(CHANNEL, name, NotificationManager.IMPORTANCE_HIGH);
        ch.setDescription(desc);
        nm.createNotificationChannel(ch);
    }

    /** A different id per alert, so a second alert never silently replaces one the person hasn't read yet. */
    static int uniqueId(int base) {
        return base * 100_000 + (int) ((System.currentTimeMillis() / 1000) % 100_000);
    }

    static void notify(Context c, int id, String title, String text, boolean urgent) {
        ensureChannel(c);
        if (Prefs.disguised(c)) { title = "Reminder"; text = "You have a note to review."; }   // don't give away the disguise
        Intent open = (Prefs.disguised(c) ? new Intent().setComponent(new android.content.ComponentName(c, "com.okie.pegasaurus.LauncherNotes"))
                : new Intent(c, MainActivity.class)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(c, id, open, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(c, CHANNEL)
                .setSmallIcon(Prefs.disguised(c) ? android.R.drawable.ic_menu_agenda : R.drawable.ic_launcher)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setContentIntent(pi)
                .setAutoCancel(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(new Notification.Builder(c, CHANNEL).setSmallIcon(Prefs.disguised(c) ? android.R.drawable.ic_menu_agenda : R.drawable.ic_launcher)
                        .setContentTitle("Reminder").setContentText("Unlock to view").build())
                .setCategory(urgent ? Notification.CATEGORY_ALARM : Notification.CATEGORY_STATUS)
                .build();
        try {
            c.getSystemService(NotificationManager.class).notify(id, n);
        } catch (SecurityException ignored) { /* notifications not allowed */ }
    }

    static boolean needsNotificationPermission(Context c) {
        return Build.VERSION.SDK_INT >= 33
                && c.checkSelfPermission("android.permission.POST_NOTIFICATIONS") != android.content.pm.PackageManager.PERMISSION_GRANTED;
    }
}
