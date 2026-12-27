package com.okie.pegasaurus;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Iterator;
import java.util.Locale;

/**
 * The "researchers inside the app": a small rules file Pegasaurus downloads every day from the project's own
 * GitHub repository. Whoever maintains Pegasaurus publishes new threats there (spyware apps, scam/spyware domains,
 * fake AI apps, urgent advisories) and every phone picks them up within a day, with no app update.
 *
 * Rules can only ADD warnings; they can never remove apps on their own, change settings or turn checks off. Because a
 * bad or hacked rules file could still scare someone into removing a needed app, or push a scam phone number or link,
 * it is fenced in: only an https feed is accepted; an app on the feed is shown as MEDIUM at most (never "spyware");
 * apps from the Play Store and factory apps only get "App info", never a Remove button; at most 10 advisories, each
 * cut to 400 characters, with phone numbers and web links blanked out.
 */
final class LiveRules {
    /** Raw URL of rules/rules.json in the Pegasaurus GitHub repo. Empty = feature off until the repo exists. */
    static final String RULES_URL = BuildConfigLite.RULES_URL;
    private static final String FILE = "live-rules.json";
    private static JSONObject cache;

    static synchronized JSONObject get(Context c) {
        if (cache != null) return cache;
        File f = new File(c.getFilesDir(), FILE);
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] b = new byte[(int) Math.min(f.length(), 2_000_000)];
            int n = 0;
            while (n < b.length) { int k = in.read(b, n, b.length - n); if (k < 0) break; n += k; }
            cache = new JSONObject(new String(b, 0, n, StandardCharsets.UTF_8));
        } catch (Exception e) {
            cache = new JSONObject();
        }
        return cache;
    }

    /** Downloads the rules (at most once a day). Returns null if fine, or a reason. */
    static String update(Context c, boolean force) {
        synchronized (UPDATING) { return download(c, force); }   // a job and a button press may ask at the same moment
    }

    private static final Object UPDATING = new Object();

    private static String download(Context c, boolean force) {
        if (RULES_URL.isEmpty()) return "no rules feed set up yet";
        if (!RULES_URL.toLowerCase(Locale.ROOT).startsWith("https://")) return "rules feed must use https";
        if (!force && System.currentTimeMillis() - Prefs.lastRulesFetch(c) < 20L * 3_600_000L) return null;
        try {
            URL u = new URL(RULES_URL);
            if (!"https".equalsIgnoreCase(u.getProtocol())) return "rules feed must use https";
            HttpURLConnection h = (HttpURLConnection) u.openConnection();
            h.setInstanceFollowRedirects(false);   // a redirect could drop to plain http
            h.setConnectTimeout(10000);
            h.setReadTimeout(20000);
            h.setRequestProperty("User-Agent", "Pegasaurus-Android");
            if (h.getResponseCode() != 200) return "rules server answered " + h.getResponseCode();
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            try (java.io.InputStream in = h.getInputStream()) {
                byte[] buf = new byte[16384];
                int k;
                while ((k = in.read(buf)) > 0) { bo.write(buf, 0, k); if (bo.size() > 2_000_000) return "rules file too big"; }
            }
            JSONObject j = new JSONObject(bo.toString("UTF-8"));
            if (j.optInt("format") != 1) return "rules file has an unknown format";
            File tmp = new File(c.getFilesDir(), FILE + ".tmp");
            try (FileOutputStream os = new FileOutputStream(tmp)) { os.write(j.toString().getBytes(StandardCharsets.UTF_8)); }
            if (!tmp.renameTo(new File(c.getFilesDir(), FILE))) return "couldn't save rules";
            synchronized (LiveRules.class) { cache = j; }
            Prefs.setLastRulesFetch(c, System.currentTimeMillis());
            return null;
        } catch (Throwable e) {   // a broken or hostile file must never stop scanning
            return "offline";
        }
    }

    static String packageReason(Context c, String pkg) { return get(c).optJSONObject("packages") == null ? null : get(c).optJSONObject("packages").optString(pkg, null); }

    static String domainReason(Context c, String host) {
        JSONObject d = get(c).optJSONObject("domains");
        if (d == null || host == null) return null;
        String h = host.toLowerCase(Locale.ROOT);
        while (h.contains(".")) {
            String why = d.optString(h, null);
            if (why != null) return clean(why, 200);
            h = h.substring(h.indexOf('.') + 1);
        }
        return null;
    }

    /** Adds current advisories and any rule-matched apps to a scan. */
    static void apply(Context c, Model.ScanResult r, java.util.List<Model.AppRecord> apps) {
        JSONObject j = get(c);
        if (j.length() == 0) return;
        r.checked.add("Pegasaurus live threat rules (" + j.optString("updated", "?") + ")");
        JSONObject pk = j.optJSONObject("packages");
        if (pk != null) for (Model.AppRecord a : apps) {
            String why = pk.optString(a.pkg, null);
            if (why == null || a.pkg.equals(c.getPackageName())) continue;
            Model.Finding f = new Model.Finding(Model.Sev.MEDIUM, a.label + " is on Pegasaurus' new-threat list",
                    clean(why, 400));   // MEDIUM at most: a feed entry alone never makes the phone look infected
            f.pkg = a.pkg;
            // not knownThreat: feed entries are never auto-removed; the person always decides.
            // Play Store and factory apps get App info only, so a bad feed can't talk anyone into removing a real app.
            boolean fromStore = Scanner.trustedInstaller(c.getPackageManager(), a)   // spoof-proof, Play or Galaxy Store
                    || Scanner.copiedFromOldPhone(c.getPackageManager(), a);          // Smart Switch copies count as store apps
            if (!a.system && !a.updatedSystem && !fromStore) f.act(new Model.Act(Model.Act.UNINSTALL, "Remove", a.pkg, null));
            f.act(new Model.Act(Model.Act.APP_INFO, "App info", a.pkg, null));
            Scanner.findingFor(r, f);   // one card per app
        }
        JSONArray adv = j.optJSONArray("advisories");
        String today = new SimpleDateFormat("yyyy-MM-dd", Locale.US).format(new Date());
        int shown = 0;
        if (adv != null) for (int i = 0; i < adv.length() && shown < 10; i++) {
            JSONObject a = adv.optJSONObject(i);
            if (a == null) continue;
            String until = a.optString("until", "");
            if (!until.isEmpty() && until.compareTo(today) < 0) continue;
            Model.Sev s = "HIGH".equals(a.optString("sev")) ? Model.Sev.MEDIUM : Model.Sev.INFO;  // advisories never claim a threat ON your phone
            r.findings.add(new Model.Finding(s, "📣 " + clean(a.optString("title"), 120, false), clean(a.optString("text"), 400)));
            shown++;
        }
    }

    /**
     * Cuts feed text to a safe length and blanks out phone numbers and web links, so a hacked feed can't send people to
     * a scam number or site. Real help lines are built into the app itself.
     */
    static String clean(String t, int max) { return clean(t, max, true); }

    static String clean(String t, int max, boolean note) {
        if (t == null) return "";
        String before = t;
        t = t.replaceAll("(?i)\\b(?:https?://|www\\.)\\S+", "[link removed]")
                .replaceAll("(?i)(?<![\\w.])(?!(?:com|org|net)\\.)[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.(?:com|net|org|info|xyz|top|ru|cn|online|site|link|ly)(?:/\\S*)?(?![\\w.])", "[link removed]");
        // phone numbers: 10+ digits with spaces, dots, dashes or brackets (dates and CVE numbers have fewer digits / are kept)
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\+?\\d[\\d\\s().-]{6,}\\d").matcher(t);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String g = m.group();
            int digits = 0;
            for (int i = 0; i < g.length(); i++) if (Character.isDigit(g.charAt(i))) digits++;
            boolean cve = m.start() >= 4 && t.substring(m.start() - 4, m.start()).equalsIgnoreCase("CVE-");
            m.appendReplacement(sb, java.util.regex.Matcher.quoteReplacement(digits >= 10 && !cve ? "[number removed]" : g));
        }
        m.appendTail(sb);
        t = sb.toString();
        boolean changed = !t.equals(before);
        if (t.length() > max) t = t.substring(0, max - 1) + "…";
        if (changed && note) t += " (Links and phone numbers from the online rules are hidden for your safety. "
                + "Use the help lines inside Pegasaurus.)";
        return t;
    }

    static Iterator<String> keys(JSONObject o) { return o == null ? new JSONObject().keys() : o.keys(); }
}
