package com.okie.pegasaurus;

import android.Manifest;
import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.PackageManager;
import android.provider.Settings;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * "Fix it for me": changes security settings directly. Android only allows this after
 * a one-time grant from a computer over USB:
 *   adb shell pm grant com.okie.pegasaurus android.permission.WRITE_SECURE_SETTINGS
 * Every change is logged with the old value so it can be undone.
 */
final class Fixer {
    static final String GRANT_CMD = "adb shell pm grant com.okie.pegasaurus android.permission.WRITE_SECURE_SETTINGS";

    static final String USB_OFF = "usb_off", ADB_WIFI_OFF = "adbwifi_off", DEV_OFF = "dev_off",
            VERIFIER_ON = "verifier_on", PROXY_OFF = "proxy_off", STAY_AWAKE_OFF = "stayawake_off",
            TIMEOUT = "timeout_1m", LOCK_NOTIF = "locknotif_private", PRIVATE_DNS = "private_dns",
            ACC_REMOVE = "acc_remove:", NL_REMOVE = "nl_remove:";

    /** Fixes the "Fix all" button applies. Never includes app-level changes or private DNS. */
    static final String[] SAFE_DEVICE_FIXES = {ADB_WIFI_OFF, VERIFIER_ON, STAY_AWAKE_OFF, TIMEOUT, LOCK_NOTIF};

    private Fixer() {}

    static boolean canFix(Context c) {
        return c.checkSelfPermission(Manifest.permission.WRITE_SECURE_SETTINGS) == PackageManager.PERMISSION_GRANTED;
    }

    static final class Change {
        final String ns, key, value;
        Change(String ns, String key, String value) { this.ns = ns; this.key = key; this.value = value; }
    }

    static String label(String id) {
        if (id.startsWith(ACC_REMOVE)) return "Take away screen-reading (accessibility) access from " + id.substring(ACC_REMOVE.length());
        if (id.startsWith(NL_REMOVE)) return "Stop " + id.substring(NL_REMOVE.length()) + " reading your notifications";
        switch (id) {
            case USB_OFF: return "Turn off USB debugging";
            case ADB_WIFI_OFF: return "Turn off wireless debugging";
            case DEV_OFF: return "Turn off developer options and USB debugging";
            case VERIFIER_ON: return android.os.Build.VERSION.SDK_INT >= 30 ? "Turn checking of computer-installed apps back on"
                    : "Turn Play Protect app checking back on";
            case PROXY_OFF: return "Remove the proxy";
            case STAY_AWAKE_OFF: return "Turn off 'stay awake while charging'";
            case TIMEOUT: return "Lock the screen after 1 minute idle";
            case LOCK_NOTIF: return "Hide message contents on the lock screen";
            case PRIVATE_DNS: return "Turn on encrypted DNS (Cloudflare)";
            default: return id;
        }
    }

    static List<Change> changes(Context c, String id) {
        List<Change> l = new ArrayList<>();
        ContentResolver cr = c.getContentResolver();
        if (id.startsWith(ACC_REMOVE)) {
            l.add(new Change("secure", "enabled_accessibility_services",
                    without(Scanner.secure(cr, "enabled_accessibility_services"), id.substring(ACC_REMOVE.length()))));
            return l;
        }
        if (id.startsWith(NL_REMOVE)) {
            l.add(new Change("secure", "enabled_notification_listeners",
                    without(Scanner.secure(cr, "enabled_notification_listeners"), id.substring(NL_REMOVE.length()))));
            return l;
        }
        switch (id) {
            case USB_OFF: l.add(new Change("global", "adb_enabled", "0")); break;
            case ADB_WIFI_OFF: l.add(new Change("global", "adb_wifi_enabled", "0")); break;
            case DEV_OFF:
                l.add(new Change("global", "adb_wifi_enabled", "0"));
                l.add(new Change("global", "adb_enabled", "0"));
                l.add(new Change("global", "development_settings_enabled", "0"));
                break;
            case VERIFIER_ON:
                if (android.os.Build.VERSION.SDK_INT >= 30) l.add(new Change("global", "verifier_verify_adb_installs", "1"));
                else l.add(new Change("global", "package_verifier_enable", "1"));
                break;
            case PROXY_OFF:
                // the global host/port/exclusion list/PAC keys are cleared (set to null, which reads back as "not set")
                // only if they hold something, and BEFORE http_proxy: writing http_proxy makes Android rewrite them,
                // and their real old values must be saved first so Undo puts back exactly what was there
                for (String k : new String[]{"global_http_proxy_host", "global_http_proxy_port",
                        "global_http_proxy_exclusion_list", "global_proxy_pac_url"})
                    if (get(cr, "global", k) != null) l.add(new Change("global", k, null));
                // "" first, then ":0": if http_proxy already holds ":0" (left by an earlier fix or by the PC
                // companion), writing ":0" again changes nothing, so Android isn't told and a proxy still set through
                // the host/PAC keys stays live. Both writes are real changes, so Android re-reads the proxy. Each
                // Change saves the value it replaced and Undo runs them backwards, so the original value comes back.
                l.add(new Change("global", "http_proxy", ""));
                l.add(new Change("global", "http_proxy", ":0"));
                break;
            case STAY_AWAKE_OFF: l.add(new Change("global", "stay_on_while_plugged_in", "0")); break;
            case TIMEOUT: l.add(new Change("system", "screen_off_timeout", "60000")); break;
            case LOCK_NOTIF: l.add(new Change("secure", "lock_screen_allow_private_notifications", "0")); break;
            case PRIVATE_DNS:
                l.add(new Change("global", "private_dns_specifier", "one.one.one.one"));
                l.add(new Change("global", "private_dns_mode", "hostname"));
                break;
            default: break;
        }
        return l;
    }

    /** Removes every component of a package from a colon-separated component list. */
    static String without(String list, String pkg) {
        if (list == null) return null;
        StringBuilder sb = new StringBuilder();
        for (String comp : list.split(":")) {
            if (comp.isEmpty() || comp.startsWith(pkg + "/")) continue;
            if (sb.length() > 0) sb.append(':');
            sb.append(comp);
        }
        return sb.toString();
    }

    /** The list as it is now, plus the parts of one app that the old list had. */
    static String withApp(String now, String old, String pkg) {
        java.util.LinkedHashSet<String> l = new java.util.LinkedHashSet<>();
        for (String x : (now == null ? "" : now).split(":")) if (!x.isEmpty()) l.add(x);
        for (String x : (old == null ? "" : old).split(":")) if (!pkg.isEmpty() && x.startsWith(pkg + "/")) l.add(x);
        return String.join(":", l);
    }

    /** Undo entries saved by older versions name the app only in their label. */
    private static String pkgFromLabel(String label) {
        String a = "access from ", b = "Stop ";
        String s = label.contains(a) ? label.substring(label.indexOf(a) + a.length())
                : label.startsWith(b) ? label.substring(b.length()) : "";
        int sp = s.indexOf(' ');
        return sp < 0 ? s : s.substring(0, sp);
    }

    /** Applies a fix. Returns null on success, or an error message. */
    static String apply(Context c, String id) {
        if (!canFix(c)) return "Fix it for me isn't set up yet.";
        List<Change> cs = changes(c, id);
        if (cs.isEmpty()) return "Unknown fix.";
        ContentResolver cr = c.getContentResolver();
        JSONArray undo = new JSONArray();
        try {
            for (Change ch : cs) {
                String old = get(cr, ch.ns, ch.key);
                put(cr, ch.ns, ch.key, ch.value);
                JSONObject o = new JSONObject().put("ns", ch.ns).put("key", ch.key).put("old", old == null ? JSONObject.NULL : old);
                String pkg = id.startsWith(ACC_REMOVE) ? id.substring(ACC_REMOVE.length())
                        : id.startsWith(NL_REMOVE) ? id.substring(NL_REMOVE.length()) : null;
                if (pkg != null) o.put("pkg", pkg);   // Undo gives access back to this app only
                undo.put(o);
            }
            Prefs.addUndo(c, label(id), undo);
            refreshTripwire(c, cs);
            return null;
        } catch (Exception e) {
            if (undo.length() > 0) Prefs.addUndo(c, label(id) + " (partly)", undo);   // what did change can still be undone
            refreshTripwire(c, cs);
            return "Android refused: " + e.getMessage();
        }
    }

    static String undo(Context c, JSONObject entry) {
        List<String> keys = new ArrayList<>();
        try {
            JSONArray ch = entry.getJSONArray("changes");
            for (int i = 0; i < ch.length(); i++) {
                String k = ch.getJSONObject(i).optString("key");
                if (!keys.contains(k)) keys.add(k);   // one key can be changed twice in one fix (http_proxy)
            }
            ContentResolver cr = c.getContentResolver();
            for (int i = ch.length() - 1; i >= 0; i--) {
                JSONObject o = ch.getJSONObject(i);
                String key = o.getString("key"), old = o.isNull("old") ? null : o.getString("old");
                if (key.equals("enabled_accessibility_services") || key.equals("enabled_notification_listeners")) {
                    // a shared list: writing the old one back would also return access to apps removed since,
                    // and switch off helpers turned on since
                    old = withApp(get(cr, o.getString("ns"), key), old, o.optString("pkg", pkgFromLabel(entry.optString("label"))));
                }
                put(cr, o.getString("ns"), key, old);
            }
            return null;
        } catch (Exception e) {
            return "Couldn't undo: " + e.getMessage();
        } finally {
            TripwireJob.refreshBaseline(c, keys);   // our own undo must not set off our own tripwire
        }
    }

    /** Our own fix changed watched settings (e.g. Private DNS): tell the tripwire so it doesn't alarm about it. */
    private static void refreshTripwire(Context c, List<Change> cs) {
        List<String> keys = new ArrayList<>();
        for (Change ch : cs) if (!keys.contains(ch.key)) keys.add(ch.key);
        TripwireJob.refreshBaseline(c, keys);
    }

    static String get(ContentResolver cr, String ns, String key) {
        try {
            switch (ns) {
                case "global": return Settings.Global.getString(cr, key);
                case "secure": return Settings.Secure.getString(cr, key);
                default: return Settings.System.getString(cr, key);
            }
        } catch (Exception e) {
            return null;
        }
    }

    static void put(ContentResolver cr, String ns, String key, String value) {
        boolean ok;
        switch (ns) {
            case "global": ok = Settings.Global.putString(cr, key, value); break;
            case "secure": ok = Settings.Secure.putString(cr, key, value); break;
            default: ok = Settings.System.putString(cr, key, value); break;
        }
        if (!ok) throw new SecurityException("the setting " + key + " wasn't saved");
    }

    /** The fixes offered in this scan, deduplicated, for "Fix all". */
    static Map<String, String> safeFixesIn(Model.ScanResult r) {
        Map<String, String> m = new LinkedHashMap<>();
        for (Model.Finding f : r.findings)
            for (Model.Act a : f.acts)
                if (a.type == Model.Act.FIX)
                    for (String s : SAFE_DEVICE_FIXES) if (s.equals(a.arg)) m.put(a.arg, label(a.arg));
        return m;
    }
}
