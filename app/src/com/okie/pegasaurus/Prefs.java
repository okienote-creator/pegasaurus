package com.okie.pegasaurus;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;

/** Everything Pegasaurus remembers, stored only on this phone. */
final class Prefs {
    private Prefs() {}

    private static SharedPreferences p(Context c) {
        return c.getSharedPreferences("pegasaurus", Context.MODE_PRIVATE);
    }

    // trusted apps
    static Set<String> trusted(Context c) { return new HashSet<>(p(c).getStringSet("trusted", new HashSet<>())); }

    static void setTrusted(Context c, String pkg, boolean on) {
        Set<String> s = trusted(c);
        if (on) s.add(pkg); else s.remove(pkg);
        p(c).edit().putStringSet("trusted", s).apply();
    }

    // checklist ticks
    static boolean checked(Context c, String id) { return p(c).getBoolean("chk_" + id, false); }
    static void setChecked(Context c, String id, boolean v) { p(c).edit().putBoolean("chk_" + id, v).apply(); }

    // background scanning
    static boolean background(Context c) { return p(c).getBoolean("background", false); }
    static void setBackground(Context c, boolean v) { p(c).edit().putBoolean("background", v).apply(); }

    /** "I'm not worried about who installed it": PROTECT ME also removes known threats. Off by default. */
    static boolean autoRemove(Context c) { return p(c).getBoolean("auto_remove", false); }
    static void setAutoRemove(Context c, boolean v) { p(c).edit().putBoolean("auto_remove", v).apply(); }

    static String tripwireState(Context c) { return p(c).getString("tripwire", null); }
    static void setTripwireState(Context c, String v) {
        if (v == null) p(c).edit().remove("tripwire").apply(); else p(c).edit().putString("tripwire", v).apply();
    }
    static boolean privacyScreen(Context c) { return p(c).getBoolean("privacy_screen", true); }
    static void setPrivacyScreen(Context c, boolean v) { p(c).edit().putBoolean("privacy_screen", v).apply(); }
    static boolean disguised(Context c) { return p(c).getBoolean("disguised", false); }
    static void setDisguised(Context c, boolean v) { p(c).edit().putBoolean("disguised", v).apply(); }

    static long lastRulesFetch(Context c) { return p(c).getLong("rules_fetch", 0); }
    static void setLastRulesFetch(Context c, long v) { p(c).edit().putLong("rules_fetch", v).apply(); }

    static long lastAllClear(Context c) { return p(c).getLong("last_all_clear", 0); }
    static void setLastAllClear(Context c, long v) { p(c).edit().putLong("last_all_clear", v).apply(); }

    static String simFingerprint(Context c) { return p(c).getString("sim_fp", null); }
    static void setSimFingerprint(Context c, String v) { p(c).edit().putString("sim_fp", v).apply(); }

    /** true = "Phone + PC" mode (the PC helper adds deep checks); false = phone only. */
    static boolean pcMode(Context c) { return p(c).getBoolean("pc_mode", false); }
    static void setPcMode(Context c, boolean v) { p(c).edit().putBoolean("pc_mode", v).apply(); }

    static int lastFileHigh(Context c) { return p(c).getInt("file_high", 0); }
    static void setLastFileHigh(Context c, int n) { p(c).edit().putInt("file_high", n).apply(); }

    /** The dangerous files already reported (null = not seeded yet: the first walk only records, never alerts). */
    static Set<String> fileHighItems(Context c) {
        Set<String> s = p(c).getStringSet("file_high_items", null);
        return s == null ? null : new HashSet<>(s);
    }
    static void setFileHighItems(Context c, Set<String> v) {
        if (v == null) p(c).edit().remove("file_high_items").apply();
        else p(c).edit().putStringSet("file_high_items", new HashSet<>(v)).apply();
    }
    static long lastFileWalk(Context c) { return p(c).getLong("file_walk", 0); }
    static void setLastFileWalk(Context c, long t) { p(c).edit().putLong("file_walk", t).apply(); }

    static long lastThreatUpdateTry(Context c) { return p(c).getLong("threat_try", 0); }
    static void setLastThreatUpdateTry(Context c, long t) { p(c).edit().putLong("threat_try", t).apply(); }

    // last scan snapshot: packages and their granted sensitive permissions
    static long lastScanAt(Context c) { return p(c).getLong("last_scan", 0); }

    /** When a background check last told the person to open the app: a result older than this must not be shown as current. */
    static long alertAt(Context c) { return p(c).getLong("alert_at", 0); }
    static void setAlertAt(Context c, long t) { p(c).edit().putLong("alert_at", t).apply(); }

    /** Apps and access the person has really had on screen. "New since your last scan" compares with this, so a background
     *  scan can't use up the news before anyone sees it. Falls back to the last scan until something has been shown. */
    static Set<String> seenPackages(Context c) {
        Set<String> s = p(c).getStringSet("seen_pkgs", null);
        return s == null ? lastPackages(c) : new HashSet<>(s);
    }
    static Map<String, Set<String>> seenGrants(Context c) {
        return grants(p(c).getString("seen_grants", p(c).getString("last_grants", "{}")));
    }
    static void setSeen(Context c, Model.ScanResult r) {
        if (p(c).getLong("seen_at", 0) >= r.at) return;
        p(c).edit().putLong("seen_at", r.at).putStringSet("seen_pkgs", new HashSet<>(r.packages))
                .putString("seen_grants", grantsJson(r)).apply();
    }

    static Set<String> lastPackages(Context c) {
        return new HashSet<>(p(c).getStringSet("last_pkgs", new HashSet<>()));
    }

    private static Map<String, Set<String>> grants(String json) {
        Map<String, Set<String>> m = new HashMap<>();
        try {
            JSONObject o = new JSONObject(json);
            Iterator<String> it = o.keys();
            while (it.hasNext()) {
                String k = it.next();
                JSONArray a = o.getJSONArray(k);
                Set<String> s = new HashSet<>();
                for (int i = 0; i < a.length(); i++) s.add(a.getString(i));
                m.put(k, s);
            }
        } catch (Exception ignored) { }
        return m;
    }

    private static String grantsJson(Model.ScanResult r) {
        JSONObject g = new JSONObject();
        try {
            for (Map.Entry<String, Set<String>> e : r.grants.entrySet()) g.put(e.getKey(), new JSONArray(e.getValue()));
        } catch (Exception ignored) { }
        return g.toString();
    }

    static void saveScan(Context c, Model.ScanResult r) {
        JSONArray h = history(c);
        JSONArray nh = new JSONArray();
        try {
            nh.put(new JSONObject().put("at", r.at).put("score", r.score).put("verdict", r.verdict.name())
                    .put("high", r.highCount).put("medium", r.mediumCount).put("apps", r.appCount));
            for (int i = 0; i < h.length() && nh.length() < 30; i++) nh.put(h.get(i));
        } catch (Exception ignored) { }
        if (!p(c).contains("seen_pkgs") && lastScanAt(c) > 0)   // first scan after an app update: keep the news here too
            p(c).edit().putStringSet("seen_pkgs", lastPackages(c))
                    .putString("seen_grants", p(c).getString("last_grants", "{}")).apply();
        p(c).edit().putLong("last_scan", r.at).putStringSet("last_pkgs", new HashSet<>(r.packages))
                .putString("last_grants", grantsJson(r)).putString("history", nh.toString()).apply();
    }

    /** Newest first. */
    static JSONArray history(Context c) {
        try { return new JSONArray(p(c).getString("history", "[]")); } catch (Exception e) { return new JSONArray(); }
    }

    // APK fingerprint cache: pkg -> "lastUpdate:sha256"
    static String hashCache(Context c, String pkg, long lastUpdate) {
        String v = p(c).getString("h_" + pkg, null);
        if (v == null) return null;
        int i = v.indexOf(':');
        return i > 0 && v.substring(0, i).equals(String.valueOf(lastUpdate)) ? v.substring(i + 1) : null;
    }

    static void putHashCache(Context c, String pkg, long lastUpdate, String sha) {
        p(c).edit().putString("h_" + pkg, lastUpdate + ":" + sha).apply();
    }

    // undo log, newest first
    static JSONArray undoLog(Context c) {
        try { return new JSONArray(p(c).getString("undo", "[]")); } catch (Exception e) { return new JSONArray(); }
    }

    static void addUndo(Context c, String label, JSONArray changes) {
        JSONArray old = undoLog(c), n = new JSONArray();
        try {
            n.put(new JSONObject().put("label", label).put("at", System.currentTimeMillis()).put("changes", changes));
            for (int i = 0; i < old.length() && n.length() < 50; i++) n.put(old.get(i));
        } catch (Exception ignored) { }
        p(c).edit().putString("undo", n.toString()).apply();
    }

    static void removeUndo(Context c, int index) {
        JSONArray old = undoLog(c), n = new JSONArray();
        for (int i = 0; i < old.length(); i++) if (i != index) n.put(old.opt(i));
        p(c).edit().putString("undo", n.toString()).apply();
    }
}
