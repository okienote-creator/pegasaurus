package com.okie.pegasaurus;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.provider.MediaStore;

import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.Sev;

import java.util.HashSet;
import java.util.Set;

/**
 * Real-time file guard: Android wakes this job whenever a new file, photo or download lands in storage.
 * It re-runs the file scan (unchanged files are cached, so it's quick) and alerts on anything dangerous.
 * A content-trigger job fires once, so it re-arms itself every time.
 * To save battery a full storage walk runs at most once every 15 minutes (and not while the battery is low): a burst
 * of new files (a camera roll syncing, a big download) is noticed and checked in one walk once the 15 minutes pass.
 */
public class WatchJob extends JobService {
    static final int JOB_ID = 4243;
    static final long MIN_GAP = 15 * 60_000L;

    static void schedule(Context c, boolean on) {
        JobScheduler js = (JobScheduler) c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (!on || !FileScanner.hasAccess(c)) {
            js.cancel(JOB_ID);
            if (!on) Prefs.setFileHighItems(c, null);   // off forgets; turning on again re-seeds quietly
            return;
        }
        long wait = MIN_GAP - (System.currentTimeMillis() - Prefs.lastFileWalk(c));
        JobInfo.Builder b = new JobInfo.Builder(JOB_ID, new ComponentName(c, WatchJob.class))
                .addTriggerContentUri(new JobInfo.TriggerContentUri(MediaStore.Files.getContentUri("external"),
                        JobInfo.TriggerContentUri.FLAG_NOTIFY_FOR_DESCENDANTS))
                .setTriggerContentUpdateDelay(10_000)      // let a download finish first
                .setTriggerContentMaxDelay(120_000)
                .setRequiresBatteryNotLow(true);
        // walked recently: new files are still noticed, but the walk waits until 15 minutes have passed since the last
        if (wait > 0 && wait <= MIN_GAP) b.setMinimumLatency(wait);
        js.schedule(b.build());
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        new Thread(() -> {
            try { check(this); } catch (Throwable ignored) { }   // the minimum latency set in schedule() keeps walks 15 min apart
            try { TrackerWatch.rearm(this); } catch (Throwable ignored) { }   // Bluetooth off/on drops the tracker watch
            // re-arm for the next new file
            if (Prefs.background(this)) schedule(this, true);
            jobFinished(params, false);
        }).start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) { return true; }

    /** The dangerous files in a result, as WatchJob remembers them: each file's place, and what it really is. */
    static Set<String> highItems(FileScanner.Result r) {
        Set<String> items = new HashSet<>();
        for (Finding f : r.findings) {
            if (f.sev != Sev.HIGH) continue;
            boolean any = false;
            for (String why : f.reasons) {
                if (why == null || why.startsWith("SHA-256 ")) continue;
                items.add(why);
                any = true;
            }
            if (!any && f.title != null) items.add(f.title);
        }
        return items;
    }

    /** The person just saw a full file scan: that's the new starting point, so only files that come later are news. */
    static void seen(Context c, FileScanner.Result r) {
        Prefs.setFileHighItems(c, highItems(r));
    }

    private static void check(Context c) {
        if (!FileScanner.hasAccess(c)) return;   // it would see nothing, and forget the dangerous files it knows about
        Prefs.setLastFileWalk(c, System.currentTimeMillis());
        FileScanner.Result r = new FileScanner(c, null).run();
        int high = 0;
        Set<String> items = new HashSet<>();
        java.util.Map<String, Boolean> knownOf = new java.util.HashMap<>();
        Set<String> govItems = new HashSet<>();
        for (Finding f : r.findings) {
            if (f.sev != Sev.HIGH) continue;
            high++;
            boolean any = false;
            for (String why : f.reasons) {
                if (why == null || why.startsWith("SHA-256 ")) continue;
                items.add(why);   // the file's place (and what it really is)
                knownOf.put(why, f.knownThreat);
                if (f.gov) govItems.add(why);
                any = true;
            }
            if (!any && f.title != null) { items.add(f.title); knownOf.put(f.title, f.knownThreat); }
        }
        Prefs.setLastFileHigh(c, high);
        Set<String> before = Prefs.fileHighItems(c);
        Prefs.setFileHighItems(c, items);
        if (before == null) {   // no starting point yet: some of this may be old, but one of them may be new
            if (high > 0) ScanJob.tell(c, ScanJob.uniqueId(5), "Pegasaurus: please open the app",
                    "A check of your files found something that needs a look. Open Pegasaurus to see it.", true);
            return;
        }
        Set<String> fresh = new HashSet<>(items);
        fresh.removeAll(before);
        if (fresh.isEmpty()) return;
        boolean known = false;
        for (String x : fresh) if (Boolean.TRUE.equals(knownOf.get(x))) known = true;
        boolean gov = false;
        for (String x : fresh) if (govItems.contains(x)) gov = true;
        if (known || gov) {
            // spyware with notification access reads alert text: say nothing it could use, name nothing
            ScanJob.tell(c, ScanJob.uniqueId(5), "Pegasaurus: please open the app",
                    "A new file needs your attention. Don't open it" + (gov ? " or delete it (it may be evidence)" : "")
                            + ". Read the safety note in the app first.", true);
            return;
        }
        // no file names in the notification: spyware with notification access could read them
        ScanJob.tell(c, ScanJob.uniqueId(5), "Dangerous file just arrived on your phone",
                (fresh.size() > 1 ? fresh.size() + " new files need" : "A new file needs")
                        + " your attention. Don't open it. Open Pegasaurus to see it.", true);
    }
}
