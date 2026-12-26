package com.okie.pegasaurus;

import android.app.admin.DevicePolicyManager;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.PackageManager;
import android.provider.Settings;

import java.util.List;
import java.util.TreeSet;

/**
 * Instant tripwires. Android wakes this job the moment someone turns on screen control (Accessibility), notification
 * reading, a new keyboard, or changes the assistant/proxy/private DNS. That's the first thing stalkerware and banking
 * trojans do after install. We compare with what we saw before and alert right away.
 */
public class TripwireJob extends JobService {
    static final int JOB_ID = 4244;
    static final String[] SECURE = {"enabled_accessibility_services", "enabled_notification_listeners",
            "default_input_method", "assistant", "autofill_service", "sms_default_application"};
    // enabled_input_methods can't be read by apps targeting Android 14+ (it's filled in from InputMethodManager below);
    // always_on_vpn_app can't be read at all on Android 12+ (the daily scan checks for a running VPN instead)
    static final String[] GLOBAL = {"http_proxy", "global_http_proxy_host", "global_http_proxy_port",
            "global_proxy_pac_url", "private_dns_specifier", "adb_wifi_enabled", "package_verifier_enable", "verifier_verify_adb_installs"};

    static void schedule(Context c, boolean on) {
        JobScheduler js = (JobScheduler) c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        // Off forgets the baseline, so turning it back on later starts fresh instead of reporting old changes as new.
        if (!on) { js.cancel(JOB_ID); Prefs.setTripwireState(c, null); return; }
        JobInfo.Builder b = new JobInfo.Builder(JOB_ID, new ComponentName(c, TripwireJob.class))
                .setTriggerContentUpdateDelay(1_000).setTriggerContentMaxDelay(10_000);
        for (String k : SECURE) b.addTriggerContentUri(new JobInfo.TriggerContentUri(Settings.Secure.getUriFor(k), 0));
        // still wake on keyboard changes (the value itself is read through InputMethodManager)
        try { b.addTriggerContentUri(new JobInfo.TriggerContentUri(Settings.Secure.getUriFor("enabled_input_methods"), 0)); }
        catch (Exception ignored) { }
        for (String k : GLOBAL) b.addTriggerContentUri(new JobInfo.TriggerContentUri(Settings.Global.getUriFor(k), 0));
        js.schedule(b.build());
        if (Prefs.tripwireState(c) == null) Prefs.setTripwireState(c, snapshot(c));   // first baseline (or re-seed after off->on)
    }

    /** After a force stop or restart, compare once against the saved baseline, so a change made while the watch was
     *  stopped is reported now, not only when some other setting changes later. */
    static void catchUp(Context c) {
        if (Prefs.tripwireState(c) == null) return;
        Context app = c.getApplicationContext();
        new Thread(() -> { try { check(app); } catch (Throwable ignored) { } }).start();
    }

    @Override
    public boolean onStartJob(JobParameters p) {
        new Thread(() -> {
            try { check(this); } catch (Throwable ignored) { }
            try { TrackerWatch.rearm(this); } catch (Throwable ignored) { }   // Bluetooth off/on drops the tracker watch
            if (Prefs.background(this)) schedule(this, true);
            jobFinished(p, false);
        }).start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters p) { return true; }

    static String snapshot(Context c) {
        StringBuilder sb = new StringBuilder();
        // each read on its own: a key a phone maker blocks must not crash the check (or boot)
        for (String k : SECURE) {
            String v;
            try { v = sorted(Settings.Secure.getString(c.getContentResolver(), k)); } catch (Exception e) { continue; }
            sb.append(k).append('=').append(v).append('\n');
        }
        for (String k : GLOBAL) {
            String v;
            try { v = Settings.Global.getString(c.getContentResolver(), k); } catch (Exception e) { continue; }
            sb.append(k).append('=').append(v).append('\n');
        }
        try {
            android.view.inputmethod.InputMethodManager imm =
                    (android.view.inputmethod.InputMethodManager) c.getSystemService(Context.INPUT_METHOD_SERVICE);
            TreeSet<String> ids = new TreeSet<>();
            for (android.view.inputmethod.InputMethodInfo i : imm.getEnabledInputMethodList()) ids.add(i.getId());
            sb.append("enabled_input_methods=").append(String.join(":", ids)).append('\n');
        } catch (Exception e) {   // never leave the keyboard baseline empty (that would silence both keyboard alerts)
            try {
                String d = Settings.Secure.getString(c.getContentResolver(), "default_input_method");
                if (d != null && !d.isEmpty()) sb.append("enabled_input_methods=").append(d.split(";")[0]).append('\n');
            } catch (Exception ignored) { }
        }
        try { sb.append("sms_role=").append(android.provider.Telephony.Sms.getDefaultSmsPackage(c)).append('\n'); } catch (Exception ignored) { }
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
            List<ComponentName> admins = dpm.getActiveAdmins();
            TreeSet<String> s = new TreeSet<>();
            if (admins != null) for (ComponentName cn : admins) s.add(cn.getPackageName());
            sb.append("admins=").append(String.join(":", s)).append('\n');
        } catch (Exception ignored) { }
        return sb.toString();
    }

    private static String sorted(String v) {
        if (v == null) return "";
        TreeSet<String> s = new TreeSet<>();
        for (String x : v.split(":")) { x = x.split(";")[0]; if (!x.isEmpty()) s.add(x); }   // drop keyboard language IDs
        return String.join(":", s);
    }

    /**
     * After Pegasaurus itself changes watched settings (Fix it for me / Undo), so it doesn't alarm about its own fix.
     * Only the keys Pegasaurus wrote are updated; any other change someone else made at the same time still alerts.
     */
    static void refreshBaseline(Context c, java.util.Collection<String> keys) {
        try {
            String old = Prefs.tripwireState(c);
            if (old == null || keys == null || keys.isEmpty()) return;
            String fresh = snapshot(c);
            StringBuilder sb = new StringBuilder();
            java.util.Set<String> done = new java.util.HashSet<>();
            for (String l : old.split("\n")) {
                if (l.isEmpty()) continue;
                int eq = l.indexOf('=');
                String k = eq < 0 ? l : l.substring(0, eq);
                if (keys.contains(k)) { sb.append(k).append('=').append(value(fresh, k)).append('\n'); done.add(k); }
                else sb.append(l).append('\n');
            }
            for (String k : keys)
                if (!done.contains(k) && ("\n" + fresh).contains("\n" + k + "=")) sb.append(k).append('=').append(value(fresh, k)).append('\n');
            Prefs.setTripwireState(c, sb.toString());
        } catch (Throwable ignored) { }
    }

    /** The proxy a snapshot points at ("" if none): http_proxy first, then the global host:port, then a PAC file.
     *  A key missing from an older baseline is read from {@code fallback}, so updating Pegasaurus doesn't alert. */
    static String proxyOf(String snap, String fallback) {
        String px = valueOr(snap, fallback, "http_proxy");
        if (Scanner.proxySet(px)) return px;
        String h = valueOr(snap, fallback, "global_http_proxy_host"), p = valueOr(snap, fallback, "global_http_proxy_port");
        if (Scanner.proxySet(h)) return h + (Scanner.proxySet(p) ? ":" + p : "");
        String pac = valueOr(snap, fallback, "global_proxy_pac_url");
        if (Scanner.proxySet(pac)) return "set-up file " + pac;
        return "";
    }

    private static String valueOr(String snap, String fallback, String key) {
        return ("\n" + snap).contains("\n" + key + "=") ? value(snap, key) : value(fallback, key);
    }

    private static String value(String snap, String key) {
        for (String l : snap.split("\n")) if (l.startsWith(key + "=")) return l.substring(key.length() + 1);
        return "";
    }

    private static String label(Context c, String comp) {
        String pkg = comp.contains("/") ? comp.substring(0, comp.indexOf('/')) : comp;
        try {
            PackageManager pm = c.getPackageManager();
            return pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)) + " (" + pkg + ")";
        } catch (Exception e) { return pkg; }
    }

    /** A factory app, or one signed with the same key as the phone's own system: the phone maker's, not a stranger's. */
    static boolean makerApp(Context c, String pkg) {
        try {
            android.content.pm.PackageManager pm = c.getPackageManager();
            android.content.pm.ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            if ((ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) return true;
            if (pm.checkSignatures(pkg, "android") == android.content.pm.PackageManager.SIGNATURE_MATCH) return true;
            for (String ref : new String[]{"com.sec.android.app.launcher", "com.samsung.android.app.galaxyfinder"})
                try {   // the reference must be a different, factory-installed app (an app could take that name itself)
                    if (!ref.equals(pkg) && Scanner.isSystemPkg(pm, ref)
                            && pm.checkSignatures(pkg, ref) == android.content.pm.PackageManager.SIGNATURE_MATCH) return true;
                }
                catch (Exception ignored) { }
        } catch (Exception ignored) { }
        return false;
    }

    static void check(Context c) {
        String before = Prefs.tripwireState(c), now = snapshot(c);
        Prefs.setTripwireState(c, now);
        if (before == null || before.equals(now)) return;
        StringBuilder alert = new StringBuilder();
        boolean urgent = false;
        String[][] watch = {
                {"enabled_accessibility_services", "can now SEE AND CONTROL your screen"},
                {"enabled_notification_listeners", "can now read all your notifications"},
                {"enabled_input_methods", "was added as a keyboard (sees what you type)"},
        };
        for (String[] w : watch) {
            // a baseline from an older version couldn't read the keyboard list (Android 14+ blocks the setting):
            // take this run's list as the starting point instead of calling every keyboard new
            if (w[0].equals("enabled_input_methods") && value(before, w[0]).isEmpty()) continue;
            TreeSet<String> old = new TreeSet<>(), cur = new TreeSet<>();
            for (String x : value(before, w[0]).split(":")) { x = x.split(";")[0]; if (!x.isEmpty()) old.add(x); }   // old snapshots kept ;subtype
            for (String x : value(now, w[0]).split(":")) { x = x.split(";")[0]; if (!x.isEmpty()) cur.add(x); }
            cur.removeAll(old);
            for (String x : cur) {
                if (x.split("/")[0].equals(c.getPackageName())) continue;   // exact match: a look-alike name like com.okie.pegasaurusx still alerts
                alert.append(label(c, x)).append(' ').append(w[1]).append(". ");
                if (!makerApp(c, x.split("/")[0])) urgent = true;   // e.g. pairing a Galaxy Watch turns on Samsung's own plugin
            }
        }
        TreeSet<String> oldA = new TreeSet<>(), curA = new TreeSet<>();
        for (String x : value(before, "admins").split(":")) if (!x.isEmpty()) oldA.add(x);
        for (String x : value(now, "admins").split(":")) if (!x.isEmpty()) curA.add(x);
        curA.removeAll(oldA);
        for (String x : curA) { alert.append(label(c, x)).append(" became a device admin (hard to remove). "); urgent = true; }
        // switching between keyboards that were already there (e.g. Samsung Keyboard <-> Google voice typing on every mic tap)
        // is normal; a brand-new keyboard is reported by the enabled_input_methods check
        String newIme = value(now, "default_input_method");
        if (!value(before, "default_input_method").equals(newIme) && !newIme.isEmpty()
                && !value(before, "enabled_input_methods").isEmpty() && !value(before, "enabled_input_methods").contains(newIme))
            alert.append("Your keyboard was switched to ").append(label(c, value(now, "default_input_method"))).append(". ");
        if (!value(before, "assistant").equals(value(now, "assistant")) && !value(now, "assistant").isEmpty())
            alert.append("Your assistant was changed to ").append(label(c, value(now, "assistant"))).append(". ");
        for (String[] w : new String[][]{{"autofill_service", "now fills in your passwords (autofill)"},
                {"sms_default_application", "is now your texting app (reads every text and code)"},
                {"sms_role", "is now your texting app (reads every text and code)"}}) {
            String v = value(now, w[0]);
            if (w[0].equals("sms_role") && alert.indexOf("is now your texting app") >= 0) continue;
            // only compare once a baseline exists for this key (avoids a false alert right after updating Pegasaurus)
            if (("\n" + before).contains("\n" + w[0] + "=") && !v.isEmpty() && !v.equals("null") && !v.equals(value(before, w[0])) && !v.split("/")[0].equals(c.getPackageName())) {
                alert.append(label(c, v)).append(' ').append(w[1]).append(". ");
                urgent = true;
            }
        }
        String px = proxyOf(now, now);
        if (!proxyOf(before, now).equals(px) && !px.isEmpty()) {
            alert.append("Your internet traffic is now sent through a proxy (").append(px).append("). "); urgent = true;
        }
        String dns = value(now, "private_dns_specifier");
        if (!value(before, "private_dns_specifier").equals(dns) && !dns.isEmpty() && !dns.equals("null"))
            alert.append("Private DNS was changed to ").append(dns).append(". ");
        if ("1".equals(value(now, "adb_wifi_enabled")) && !"1".equals(value(before, "adb_wifi_enabled"))) {
            alert.append("Wireless debugging was turned on. "); urgent = !Prefs.pcMode(c) || urgent;
        }
        if ("0".equals(value(now, "verifier_verify_adb_installs")) && !"0".equals(value(before, "verifier_verify_adb_installs"))) {
            alert.append("Checking of apps installed from a computer was switched OFF. "); urgent = true;
        }
        // package_verifier_enable only means something up to Android 10 (Play Protect keeps its own switch after that)
        if (android.os.Build.VERSION.SDK_INT < 30
                && "0".equals(value(now, "package_verifier_enable")) && !"0".equals(value(before, "package_verifier_enable"))) {
            alert.append("Play Protect app checking was switched OFF. "); urgent = true;
        }
        if (alert.length() == 0) return;
        // the details (app names, servers) go into the app only: the app that just got notification access could read them
        // add to what the person hasn't seen yet, so a second change doesn't erase the first
        android.content.SharedPreferences td = c.getSharedPreferences("tripwire_detail", Context.MODE_PRIVATE);
        String old = td.getString("text", "");
        boolean wasUrgent = td.getBoolean("urgent", false);
        td.edit().putString("text", old + alert).putLong("at", old.isEmpty() ? System.currentTimeMillis() : td.getLong("at", System.currentTimeMillis()))
                .putBoolean("urgent", urgent || wasUrgent).apply();
        ScanJob.notify(c, ScanJob.uniqueId(7), urgent ? "⚠ Pegasaurus: please open the app now" : "Pegasaurus: a security setting changed",
                "A security setting just changed. If this wasn't you, open Pegasaurus to see what.", urgent);
    }
}
