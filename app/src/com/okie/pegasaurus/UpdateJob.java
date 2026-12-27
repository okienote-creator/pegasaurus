package com.okie.pegasaurus;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;

/**
 * Daily download of the threat rules and spyware lists, on its own. When an app isn't opened for days, Android cuts its
 * background internet except for jobs that say they need a network. ScanJob must not say that (a phone that's offline
 * still has to be scanned), so the downloads get their own job.
 */
public class UpdateJob extends JobService {
    static final int JOB_ID = 4245;

    static void schedule(Context c, boolean on) {
        JobScheduler js = c.getSystemService(JobScheduler.class);
        if (js == null) return;
        if (!on) { js.cancel(JOB_ID); return; }
        js.schedule(new JobInfo.Builder(JOB_ID, new ComponentName(c, UpdateJob.class))
                .setPeriodic(24L * 60 * 60 * 1000)
                .setPersisted(true)
                .setRequiresBatteryNotLow(true)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .build());
    }

    /** The spyware lists weekly (daily while part of them is missing), the rules daily. Safe to call from any background job.
     *  online: called from this job, which Android only runs with internet. ScanJob may have just tried without any, so
     *  its failed try must not make this one skip. */
    static void refresh(Context c, boolean online) {
        long now = System.currentTimeMillis();
        if (now - ThreatDb.get(c).updated > 7L * 86_400_000L
                && (online || now - Prefs.lastThreatUpdateTry(c) > 20L * 3_600_000L)) {
            Prefs.setLastThreatUpdateTry(c, now);
            try { ThreatDb.update(c); } catch (Exception ignored) { }
        }
        try { LiveRules.update(c, false); } catch (Throwable ignored) { }
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        new Thread(() -> {
            try { refresh(this, true); } catch (Throwable ignored) { }
            jobFinished(params, false);
        }).start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) { return true; }
}
