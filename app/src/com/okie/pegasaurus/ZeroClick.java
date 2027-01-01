package com.okie.pegasaurus;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.os.Build;
import android.os.SystemClock;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/**
 * Zero-click (Pegasus-style) attacks: no tap needed, they come in through a message, image, call or ad.
 * An app can't see inside the modem or other apps' private storage, so this does what CAN be done from a phone:
 * lists every hole used in REAL attacks that this phone's security patch hasn't closed, checks the browser engine
 * that spyware chains go through, looks for known Pegasus leftovers, and checks the shields that block zero-clicks.
 */
final class ZeroClick {
    /** CVE, who/where, applies-to (all|samsung|pixel|qualcomm|mali|exynos), fixed patch level. Only bugs with an official "exploited in the wild" note
     *  (bugs only researchers have seen used go in SEEN_BY_RESEARCHERS, with their own wording). */
    static final String[][] EXPLOITED = {
            {"CVE-2023-0266", "Linux kernel sound driver, used in a commercial spyware chain against Samsung phones", "all", "2023-05-05"},
            {"CVE-2023-26083", "Arm Mali graphics driver, same spyware chain", "mali", "2023-05-05"},
            {"CVE-2023-21492", "Samsung kernel address leak, exploited", "samsung", "2023-05-01"},
            {"CVE-2023-24033", "Exynos modem: take over the phone knowing only its number (Project Zero)", "exynos", "2023-04-01"},
            {"CVE-2023-35674", "Android Framework, targeted attacks", "all", "2023-09-01"},
            {"CVE-2023-4211", "Arm Mali graphics driver, spyware (Google TAG)", "mali", "2023-10-05"},
            {"CVE-2023-4863", "Booby-trapped WebP image (zero-click capable)", "all", "2023-10-06"},
            {"CVE-2023-33106", "Qualcomm graphics/DSP, targeted attacks", "qualcomm", "2023-12-05"},
            {"CVE-2024-29745", "Pixel bootloader, used by phone-cracking forensic tools", "pixel", "2024-04-05"},
            {"CVE-2024-36971", "Linux kernel network, likely a surveillance vendor", "all", "2024-08-05"},
            {"CVE-2024-32896", "Firmware bug used by forensic tools", "all", "2024-09-01"},
            {"CVE-2024-44068", "Samsung Exynos driver, exploit chain found by Google", "exynos", "2024-10-01"},
            {"CVE-2024-43093", "Android Framework, targeted attacks", "all", "2024-11-01"},
            {"CVE-2024-43047", "Qualcomm DSP, used against activists/journalists (Amnesty, Serbia)", "qualcomm", "2024-11-05"},
            {"CVE-2024-53104", "USB video driver, used by Cellebrite to unlock seized phones", "all", "2025-02-05"},
            {"CVE-2024-50302", "USB HID driver, Cellebrite unlock chain", "all", "2025-03-05"},
            {"CVE-2024-53197", "USB audio driver, Cellebrite unlock chain", "all", "2025-04-05"},
            {"CVE-2025-21042", "Samsung image decoder: LANDFALL zero-click spyware via images (Unit 42)", "samsung", "2025-04-01"},
            {"CVE-2025-27363", "FreeType font parsing, targeted attacks", "all", "2025-05-01"},
            {"CVE-2025-27038", "Qualcomm GPU reachable from Chrome, suspected spyware vendor", "qualcomm", "2025-08-05"},
            {"CVE-2025-48543", "Android Runtime: escape from Chrome's sandbox", "all", "2025-09-01"},
            {"CVE-2025-38352", "Linux kernel timers, targeted attacks", "all", "2025-09-05"},
            {"CVE-2025-21043", "Samsung image decoder zero-day, WhatsApp users suspected targets", "samsung", "2025-09-01"},
            {"CVE-2025-48572", "Android Framework, targeted attacks", "all", "2025-12-01"},
            {"CVE-2025-48633", "Android Framework info leak, targeted attacks", "all", "2025-12-01"},
            {"CVE-2025-54957", "Pixel audio decoder: zero-click through a Google Messages voice note (Project Zero)", "pixel", "2026-01-05"},
            {"CVE-2026-21385", "Qualcomm graphics/display, targeted attacks", "qualcomm", "2026-03-05"},
            {"CVE-2025-48595", "Android Framework (Android 14-16), targeted attacks", "all", "2026-06-01"},
            {"CVE-2026-58704", "Pixel cellular modem: someone nearby can attack it without you tapping anything", "pixel", "2026-09-05"},
    };
    /**
     * Same layout, but the "used in real attacks" note comes from security researchers, not (yet) from Google, Samsung,
     * Qualcomm or CISA. Kept apart so the wording stays honest about who saw it.
     * ESET, Dec 17 2026 (GhostBroker roots phones with these): github.com/eset/malware-ioc/tree/master/darkswordbroker_ghostbroker
     */
    static final String[][] SEEN_BY_RESEARCHERS = {
            {"CVE-2026-43499", "Linux kernel \"GhostLock\" bug that gives an app full (root) control", "all", "2026-11-05", "ESET"},
            {"CVE-2026-43284", "Linux kernel \"Dirty Frag\" bug in the network encryption (IPsec) code", "all", "2026-11-05", "ESET"},
    };
    /**
     * Apps with a bug used in real attacks: package, name, first fixed version, what the bug does.
     * WeChat: Candiru "BADFRIEND" (Citizen Lab, Dec 17 2026). WhatsApp: CVE-2026-23871 (Meta; in CISA's exploited list since Dec 9 2026).
     * Keep the same list in pc/pegasaurus.py (APP_FIXES).
     */
    static final String WA_BUG = "has a bug that let attackers learn a person's internet address (IP), which gives away their rough "
            + "location, just by sending a crafted message (CVE-2026-23871; the US government confirmed real attacks in December 2026)";
    static final String[][] APP_FIXES = {
            {"com.tencent.mm", "WeChat", "8.0.80", "has a bug that spyware from Candiru used to break into phones without the "
                    + "person tapping anything (Citizen Lab, December 2026)"},
            {"com.whatsapp", "WhatsApp", "2.26.17.4", WA_BUG},
            {"com.whatsapp.w4b", "WhatsApp Business", "2.26.17.4", WA_BUG},
    };
    /**
     * Newest Chromium bug in CISA's exploited list: CVE-2026-125350, fixed in 157.0.8103.50. The last number is left out because
     * Android's build can differ from the desktop one there. Keep the same as CHROMIUM_FIXED in pc/pegasaurus.py.
     */
    static final String CHROMIUM_FIXED = "157.0.8103";

    /** Compares dotted version numbers by their numbers ("8.0.9" < "8.0.80"); anything after the numbers is ignored. Null if unreadable. */
    static Integer compareVersions(String a, String b) {
        if (a == null || b == null) return null;
        java.util.regex.Matcher ma = java.util.regex.Pattern.compile("^\\s*(\\d+(?:\\.\\d+)*)").matcher(a);
        java.util.regex.Matcher mb = java.util.regex.Pattern.compile("^\\s*(\\d+(?:\\.\\d+)*)").matcher(b);
        if (!ma.find() || !mb.find()) return null;
        String[] x = ma.group(1).split("\\."), y = mb.group(1).split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            long p, q;
            try {
                p = i < x.length ? Long.parseLong(x[i]) : 0;
                q = i < y.length ? Long.parseLong(y[i]) : 0;
            } catch (NumberFormatException e) { return null; }   // absurdly long number: don't guess
            if (p != q) return p < q ? -1 : 1;
        }
        return 0;
    }

    static boolean applies(String who) {
        String man = Build.MANUFACTURER.toLowerCase(Locale.US), hw = (Build.HARDWARE + " " + Build.BOARD).toLowerCase(Locale.US);
        String soc = Build.VERSION.SDK_INT >= 31 ? Build.SOC_MANUFACTURER.toLowerCase(Locale.US) : "";
        boolean qcom = soc.contains("qti") || soc.contains("qualcomm") || hw.contains("qcom") || hw.matches(".*\\b(sm|msm|sdm)\\d.*");
        switch (who) {
            case "samsung": return man.equals("samsung");
            case "pixel": return man.equals("google") && Build.MODEL.toLowerCase(Locale.US).contains("pixel");
            case "qualcomm": return qcom;
            case "mali":   // only chips known to use Arm Mali; MediaTek and some Unisoc use PowerVR, so they're left out rather than guessed
                // Exynos 2200/2400/2500 (s5e9925/9945/9955: several Galaxy S models) use AMD Xclipse graphics, not Mali
                if (hw.matches(".*s5e99[2-5]5.*") || hw.contains("xclipse")) return false;
                return !qcom && (hw.contains("exynos") || hw.startsWith("s5e") || (man.equals("google") && !Build.MODEL.matches("(?i)pixel 1\\d.*"))
                        || hw.matches(".*(ums9230|ums9620|t606|t610|t612|t616|t618|t700|t760|t820).*"));
            case "exynos": return hw.contains("exynos") || hw.startsWith("s5e") || (man.equals("google") && Build.MODEL.matches("(?i)pixel [67].*"));
            default: return true;
        }
    }

    static void check(Context c, ScanResult r) {
        r.checked.add("Zero-click attacks: holes used in real attacks that this phone's patch hasn't closed");
        String patch = Build.VERSION.SECURITY_PATCH;
        List<String> open = new ArrayList<>();
        boolean modem = false;
        boolean samsung = Build.MANUFACTURER.equalsIgnoreCase("samsung");
        for (String[] e : EXPLOITED) {
            // Samsung always reports "-01" even when that month's "-05" fixes are included, so compare by month there.
            String fix = samsung ? e[3].substring(0, 8) + "01" : e[3];
            if (!applies(e[2]) || patch == null || patch.isEmpty() || patch.compareTo(fix) >= 0) continue;
            open.add(e[0] + ": " + e[1] + " (fixed " + e[3] + ")");
            if (e[0].equals("CVE-2023-24033")) modem = true;   // the phone-number-only modem bug
        }
        int seen = 0;
        for (String[] e : SEEN_BY_RESEARCHERS) {
            String fix = samsung ? e[3].substring(0, 8) + "01" : e[3];
            if (!applies(e[2]) || patch == null || patch.isEmpty() || patch.compareTo(fix) >= 0) continue;
            open.add(e[0] + ": " + e[1] + " (fixed " + e[3] + "; researchers (" + e[4] + ") caught it being used in real attacks)");
            seen++;
        }
        if (!open.isEmpty()) {
            // one finding for one cause: fold the general "updates are X months old" warning into this one
            r.findings.removeIf(x -> x.title != null && x.title.startsWith("Security updates are"));
            Finding f = new Finding(open.size() >= 3 ? Sev.HIGH : Sev.MEDIUM,
                    "Your phone is open to " + open.size() + " hole(s) used in real attacks",
                    (seen == open.size()
                            ? "Security researchers (ESET) caught these bugs being used to break into real people's phones. "
                            : "These are bugs that Google, Samsung, Qualcomm or the US government (CISA) confirmed were used to break into real "
                            + "people's phones, some by spyware companies and phone-cracking tools"
                            + (seen > 0 ? " (the ones marked \"researchers\" were caught by security researchers instead). " : ". "))
                            + "Your security patch (" + patch + ") is "
                            + "older than the fix. Install every update offered. If none is offered, this phone no longer gets fixes: "
                            + "use a newer phone for anything sensitive, restart daily, and turn on every shield in \"Zero-click shields\"."
                            + (modem ? " Your modem can be attacked with just your phone number: turn OFF Wi-Fi calling and VoLTE until updated." : ""));
            f.reasons.addAll(open);
            f.act(Act.open("Zero-click shields", new Intent(c, ZeroClickActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)));
            r.findings.add(f);
        }
        for (String[] x : APP_FIXES) {
            try {
                PackageInfo pi = c.getPackageManager().getPackageInfo(x[0], 0);
                Integer cmp = compareVersions(pi.versionName, x[2]);
                if (cmp == null || cmp >= 0 || (pi.applicationInfo != null && !pi.applicationInfo.enabled)) continue;
                Finding f = new Finding(Sev.MEDIUM, "Update " + x[1] + " (bug used in real attacks)",
                        "Your " + x[1] + " (version " + pi.versionName + ") " + x[3] + ". Version " + x[2] + " fixes it. Update "
                                + x[1] + " from the store you got it from, today.");
                f.pkg = x[0];
                f.act(new Act(Act.APP_INFO, "App info", x[0], null));
                Scanner.findingFor(r, f);
            } catch (Exception ignored) { }   // not installed
        }
        // Browser engine: Predator and other spyware use Chrome/WebView zero-days, fixed through the Play Store, not the patch.
        PackageInfo wv = null;
        try { wv = android.webkit.WebView.getCurrentWebViewPackage(); } catch (Throwable ignored) { }
        String webview = wv != null ? wv.packageName : "com.google.android.webview";
        for (String[] b : new String[][]{{webview, "Android System WebView"}, {"com.android.chrome", "Chrome"}}) {
            if (b[1].equals("Chrome") && b[0].equals(webview)) continue;   // on Android 8/9 Chrome IS the WebView: check once
            try {
                PackageInfo pi = c.getPackageManager().getPackageInfo(b[0], 0);
                if (pi.applicationInfo == null || !pi.applicationInfo.enabled) continue;   // disabled = rolled back on purpose, not a risk
                // a browser still running from the phone's own system has a made-up file date (often 2009): then the system's date counts
                int fl = pi.applicationInfo.flags;
                boolean factory = (fl & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
                        && (fl & android.content.pm.ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0;
                long date = factory ? Math.max(pi.lastUpdateTime, android.os.Build.TIME) : pi.lastUpdateTime;
                // both made up (before 2018): the age isn't known, so nothing is claimed about it. The version is still compared.
                long days = date < 1_514_764_800_000L ? 0 : (System.currentTimeMillis() - date) / 86_400_000L;
                // other makers number their own WebView differently: only Google's numbers can be compared
                Integer cmp = b[0].matches("com\\.(google\\.android\\.webview|android\\.webview|android\\.chrome)")
                        ? compareVersions(pi.versionName, CHROMIUM_FIXED) : null;
                if (cmp != null && cmp < 0) {
                    Finding f = new Finding(days > 120 ? Sev.HIGH : Sev.MEDIUM, "Update " + b[1] + " (bug used in real attacks)",
                            "Your " + b[1] + " (version " + pi.versionName + ") has a bug that a web page can use to run an attacker's code "
                                    + "(CVE-2026-125350; the US government confirmed real attacks in November 2026). Spyware like "
                                    + "Predator breaks in through the browser this way. Play Store → profile → Manage apps → Update all. "
                                    + "If no update is offered, this Android version may be too old to get it.");
                    f.pkg = b[0];
                    f.act(new Act(Act.APP_INFO, "App info", b[0], null));
                    Scanner.findingFor(r, f);
                } else if (days > 45) {
                    Finding f = new Finding(days > 120 ? Sev.HIGH : Sev.MEDIUM, b[1] + " hasn't updated in " + days + " days",
                            "Spyware like Predator breaks in through the browser engine with a single link or even an ad. Google fixes "
                                    + "these attacks through Play Store updates of " + b[1] + " (version " + pi.versionName + " here). "
                                    + "Play Store → profile → Manage apps → Update all.");
                    f.pkg = b[0];
                    f.act(new Act(Act.APP_INFO, "App info", b[0], null));
                    Scanner.findingFor(r, f);
                }
            } catch (Exception ignored) { }
        }
        // Pegasus for Android (Chrysaor) and other mercenary spyware package names are matched by Scanner through
        // ThreatDb's built-in list (one finding per app, never auto-removed). "com.binary.sms.receiver" was dropped: no public source.
        // Spyware leftovers published as system properties or Android file paths in the MVT indicator files.
        ThreatDb db = ThreatDb.get(c);
        List<String> traces = new ArrayList<>();
        String famName = null;
        for (java.util.Map.Entry<String, Integer> e : db.prop.entrySet()) {
            String v = Scanner.prop(e.getKey());
            if (v != null && !v.isEmpty()) { traces.add("System setting " + e.getKey() + " = " + v); famName = db.families.get(e.getValue()).name; }
        }
        for (java.util.Map.Entry<String, Integer> e : db.path.entrySet()) {
            try {
                if (new java.io.File(e.getKey()).exists()) { traces.add("File " + e.getKey()); famName = db.families.get(e.getValue()).name; }
            } catch (Exception ignored) { }
        }
        if (!traces.isEmpty()) {
            Finding f = new Finding(Sev.HIGH, "Traces of government-grade spyware found (" + famName + ")",
                    "This matches government-grade spyware found by Amnesty/Citizen Lab-type researchers. Don't delete it "
                            + "(evidence); contact Amnesty Security Lab or Access Now's helpline (help@accessnow.org).");
            f.reasons.addAll(traces);
            f.knownThreat = true;   // no uninstall button: nothing is ever auto-removed from this finding
            r.findings.add(f);
        }
        // (restart reminder already comes from Scanner's uptime check: not repeated here)
        // Android 16 Advanced Protection: one switch that turns on Google's strongest anti-spyware settings.
        if (Build.VERSION.SDK_INT >= 36) {
            Boolean on = advancedProtection(c);
            if (Boolean.FALSE.equals(on)) {
                Finding f = new Finding(Sev.LOW, "Advanced Protection is off",
                        "Android 16 has one switch built for people targeted by spyware: blocks 2G fake towers, sideloading, risky "
                                + "Chrome features and more. " + (samsung
                                ? "Samsung: Settings → Google → All services → Advanced Protection (or Security and privacy). It works alongside Auto Blocker."
                                : "Settings → Security & privacy → Advanced Protection."));
                f.act(Act.open("Open security settings", Scanner.settings(android.provider.Settings.ACTION_SECURITY_SETTINGS)));
                r.findings.add(f);
            }
        }
    }

    /** AdvancedProtectionManager (API 36) through reflection, so the app still builds against older SDKs. */
    static Boolean advancedProtection(Context c) {
        try {
            Object m = c.getSystemService("advanced_protection");
            if (m == null) return null;
            return (Boolean) m.getClass().getMethod("isAdvancedProtectionEnabled").invoke(m);
        } catch (Throwable t) { return null; }
    }
}
