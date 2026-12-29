package com.okie.pegasaurus;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;
import android.os.PowerManager;
import android.os.SystemClock;
import android.os.UserManager;
import android.provider.Settings;
import android.provider.Telephony;
import android.telecom.TelecomManager;
import android.view.accessibility.AccessibilityManager;
import android.view.inputmethod.InputMethodInfo;
import android.view.inputmethod.InputMethodManager;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.AppRecord;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;
import com.okie.pegasaurus.Model.Verdict;

/** Runs every check on the phone itself. No root and no computer needed. */
final class Scanner {
    interface Progress { void update(String msg); }

    static final Set<String> STORES = new HashSet<>();
    static {
        Collections.addAll(STORES, "com.android.vending", "com.sec.android.app.samsungapps", "com.amazon.venezia",
                "com.huawei.appmarket", "com.xiaomi.market", "com.xiaomi.mipicks", "com.oppo.market", "com.heytap.market",
                "com.bbk.appstore", "com.vivo.appstore", "com.oneplus.market", "com.motorola.ccc.ota",
                "com.google.android.feedback", "org.fdroid.fdroid", "com.aurora.store");
    }

    /** Samsung pre-load / carrier / Smart Switch installers. Counted as a store ONLY when the installer is itself a
     *  built-in system app, because on another phone anyone could sideload an app using one of these names. */
    static final Set<String> OEM_INSTALLERS = new HashSet<>(java.util.Arrays.asList(
            "com.samsung.android.app.omcagent", "com.sec.android.preloadinstaller"));
    // Smart Switch (easyMover) and Samsung Cloud restore copy apps from an old phone, sideloaded ones included: never "a store"
    static final String COPIED_FROM_OLD_PHONE = "com.sec.android.easyMover";

    /** "adb shell": an app put on the phone from a computer over a cable. */
    static final String SHELL = "com.android.shell";

    /**
     * Installer name only. Spoofable (`adb install -i com.android.vending` sets any name), so prefer
     * {@link #trustedInstaller(PackageManager, AppRecord)}, which also checks who really started the install.
     */
    static boolean trustedInstaller(PackageManager pm, String inst) {
        if (inst == null) return false;
        if (STORES.contains(inst)) return true;
        if (!OEM_INSTALLERS.contains(inst)) return false;
        return isSystemPkg(pm, inst);
    }

    /** Counts as "from an app store" only if the store itself started the install (Android 11+ records who did). */
    static boolean trustedInstaller(PackageManager pm, AppRecord a) {
        return a != null && trustedSource(pm, a.installer, a.initiator);
    }

    static boolean trustedSource(PackageManager pm, String installer, String initiator) {
        if (!trustedInstaller(pm, installer)) return false;
        if (Build.VERSION.SDK_INT < 30) return true;   // older Android doesn't record who started the install
        if (initiator == null || initiator.equals(installer)) return true;
        if (SHELL.equals(initiator)) return false;     // a computer pretended to be the store
        return STORES.contains(initiator) || isSystemPkg(pm, initiator);
    }

    /** Store name given, but someone else really started the install (Android 11+). */
    static boolean spoofedStore(PackageManager pm, AppRecord a) {
        return a != null && trustedInstaller(pm, a.installer) && !trustedInstaller(pm, a);
    }

    /** Installed from a computer: Android 11+ records the shell as the one who started it (the installer name is often empty or fake). */
    static boolean fromComputer(AppRecord a) {
        return a != null && (SHELL.equals(a.installer) || SHELL.equals(a.initiator));
    }

    static boolean isSystemPkg(PackageManager pm, String p) {
        try { return (pm.getApplicationInfo(p, 0).flags & ApplicationInfo.FLAG_SYSTEM) != 0; }
        catch (Exception e) { return false; }
    }

    /** True for factory apps and for apps that really came from an app store. */
    static boolean isBuiltIn(PackageManager pm, String p) {
        try {
            if (isSystemPkg(pm, p)) return true;
            if (Build.VERSION.SDK_INT >= 30) {
                InstallSourceInfo is = pm.getInstallSourceInfo(p);
                return trustedSource(pm, is.getInstallingPackageName(), is.getInitiatingPackageName());
            }
            return trustedInstaller(pm, pm.getInstallerPackageName(p));
        } catch (Exception e) {
            return false;
        }
    }

    /** Copied from the old phone by the real (built-in) Smart Switch. */
    static boolean copiedFromOldPhone(PackageManager pm, AppRecord a) {
        return a != null && COPIED_FROM_OLD_PHONE.equals(a.installer) && isBuiltIn(pm, COPIED_FROM_OLD_PHONE);
    }

    /**
     * One card per app: if the app already has a finding, the new one is merged into it (reasons added, severity raised to
     * the higher one, buttons added without repeats). Otherwise the new finding is added. Returns the card that holds it.
     */
    static Finding findingFor(ScanResult r, Finding nf) {
        if (nf.pkg == null) { r.findings.add(nf); return nf; }
        Finding e = null;
        for (Finding f : r.findings) if (nf.pkg.equals(f.pkg) && !f.fromFiles) { e = f; break; }
        if (e == null) { r.findings.add(nf); return nf; }
        List<String> add = new ArrayList<>();
        // a card that deliberately has no Uninstall button (government spyware, disguised spyware: evidence) keeps it that way.
        // Decided from the card as it was, before this merge (a later known-threat card must not take its Uninstall away).
        // Evidence means government-grade spyware, or a "disguised spyware" guess (Safety plan first) that a known
        // stalkerware/malware card doesn't overrule: known malware keeps its Uninstall button.
        boolean nfMalware = nf.knownThreat && hasAct(nf, Act.UNINSTALL);
        boolean evidence = !hasAct(e, Act.UNINSTALL) && (e.gov || (hasSafetyPlan(e) && !nfMalware));
        if (evidence) {
            // evidence keeps its own title and advice ("don't delete it"); the new problem is only a reason, minus any "remove it"
            if (nf.sev.rank > e.sev.rank) e.sev = nf.sev;
            String d = withoutRemoveAdvice(nf.detail);
            add.add(d.isEmpty() ? nf.title : nf.title + ": " + d);
            for (String s : nf.reasons) add.add(withoutRemoveAdvice(s));
        } else if (nf.sev.rank > e.sev.rank || (nfMalware && !e.knownThreat)) {
            // the new problem is worse: it leads the card, the old one becomes a reason
            add.add(e.title + ": " + e.detail);
            e.sev = nf.sev;
            e.title = nf.title;
            e.detail = nf.detail;
            add.addAll(nf.reasons);
        } else {
            add.add(nf.title + ": " + nf.detail);
            add.addAll(nf.reasons);
        }
        for (String s : add) if (!s.isEmpty() && !e.reasons.contains(s)) e.reasons.add(s);
        // A monitoring (family/parental) app stays "monitoring" (never auto-removed) unless a card for the same app
        // says it is real stalkerware, spyware or malware.
        boolean realThreat = (e.knownThreat && !e.monitoring) || (nf.knownThreat && !nf.monitoring);
        e.monitoring = (e.monitoring || nf.monitoring) && !realThreat;
        e.knownThreat |= nf.knownThreat;
        e.gov |= nf.gov;
        e.isNew |= nf.isNew;
        e.stillAdmin |= nf.stillAdmin;
        e.risk = Math.max(e.risk, nf.risk);
        for (Act a : nf.acts) {
            if (evidence && (a.type == Act.UNINSTALL || a.type == Act.TRUST)) continue;
            if (e.knownThreat && !e.monitoring && a.type == Act.TRUST) continue;
            boolean dup = false;
            for (Act b : e.acts) {
                if (a.type != b.type) continue;
                if (a.type == Act.FIX || a.type == Act.OPEN) {
                    if (a.type == Act.FIX ? String.valueOf(a.arg).equals(String.valueOf(b.arg)) : a.label.equals(b.label)) dup = true;
                } else dup = true;
            }
            if (!dup) e.acts.add(a);
        }
        if (e.knownThreat && !e.monitoring)   // now on the known-threat list: "trust" can't clear it
            for (java.util.Iterator<Act> it = e.acts.iterator(); it.hasNext(); ) if (it.next().type == Act.TRUST) it.remove();
        if (e.knownThreat && !e.gov && hasAct(e, Act.UNINSTALL)) {
            // a known stalkerware/malware card won: the "disguised spyware, keep it as evidence" guess no longer applies
            for (java.util.Iterator<Act> it = e.acts.iterator(); it.hasNext(); ) {
                Act a = it.next();
                if (a.type == Act.OPEN && SAFETY_FIRST.equals(a.label)) it.remove();
            }
            for (java.util.Iterator<String> it = e.reasons.iterator(); it.hasNext(); )
                if (it.next().startsWith(DISGUISED_REASON)) it.remove();
        }
        return e;
    }

    static final String SAFETY_FIRST = "Safety plan first";
    static final String DISGUISED_REASON = "Looks like disguised spyware";

    /** Drops the sentences that tell the person to remove or uninstall the app (used on evidence cards). */
    static String withoutRemoveAdvice(String text) {
        if (text == null) return "";
        StringBuilder out = new StringBuilder();
        for (String sentence : text.split("(?<=[.!?])\\s+")) {
            if (java.util.regex.Pattern.compile("\\b(remove|uninstall)\\b", java.util.regex.Pattern.CASE_INSENSITIVE).matcher(sentence).find()) continue;
            if (out.length() > 0) out.append(' ');
            out.append(sentence);
        }
        return out.toString().trim();
    }

    private static boolean hasAct(Finding f, int type) {
        for (Act a : f.acts) if (a.type == type) return true;
        return false;
    }

    private static boolean hasSafetyPlan(Finding f) {
        for (Act a : f.acts)
            if (a.type == Act.OPEN && a.intent != null && a.intent.getComponent() != null
                    && a.intent.getComponent().getClassName().endsWith(".SafetyActivity")) return true;
        return false;
    }

    static final String[] ROOT_FILES = {"/system/app/Superuser.apk", "/sbin/su", "/system/bin/su", "/system/xbin/su",
            "/data/local/xbin/su", "/data/local/bin/su", "/system/sd/xbin/su", "/system/bin/failsafe/su",
            "/data/local/su", "/su/bin/su", "/system/bin/.ext/su", "/system/sbin/su", "/vendor/bin/su", "/data/adb/magisk"};
    static final String[] ROOT_APPS = {"com.topjohnwu.magisk", "eu.chainfire.supersu", "com.koushikdutta.superuser",
            "com.noshufou.android.su", "com.kingroot.kinguser", "com.kingo.root", "me.weishu.kernelsu",
            "com.thirdparty.superuser", "com.yellowes.su"};

    static final Pattern SYSTEM_LOOKING = Pattern.compile(
            "^(android\\.|com\\.android\\.|com\\.google\\.android\\.|com\\.samsung\\.android\\.|com\\.sec\\.android\\.|"
                    + "com\\.qualcomm\\.|com\\.mediatek\\.)");
    static final Pattern SUSPICIOUS_NAME = Pattern.compile(
            "(spy|stealth|keylog|sms.?forward|callrecord|call.?recorder|remote.?control|monitor|tracker|tracking|"
                    + "systemservice|system.?update|sysupdate|wifi.?service|sync.?service|device.?health|android.?service|"
                    + "hidden|parental)", Pattern.CASE_INSENSITIVE);

    /** Mercenary spyware (NoviSpy, ResidentBat, Hermit) hides as a phone-maker or carrier "service": brand word + role word. */
    static final Pattern POSES_BRAND = Pattern.compile(
            "(google|samsung|galaxy|huawei|hihonor|honor|oneplus|xiaomi|carrier|verizon|t-?mobile|at&t|vodafone|"
                    + "telekom|orange|movistar|sprint)", Pattern.CASE_INSENSITIVE);
    static final Pattern POSES_ROLE = Pattern.compile(
            "(service|support|core|safety|security|sync|framework)", Pattern.CASE_INSENSITIVE);

    // capabilities: key -> permissions, phrase
    static final String[][] CAPS = {
            {"sms", "Apps that can read your text messages", "can read your texts",
                    "android.permission.READ_SMS,android.permission.RECEIVE_SMS"},
            {"calls", "Apps that can see your call history", "can see your call history",
                    "android.permission.READ_CALL_LOG,android.permission.PROCESS_OUTGOING_CALLS"},
            {"location", "Apps that can track your location in the background", "tracks your location in the background",
                    "android.permission.ACCESS_BACKGROUND_LOCATION"},
            {"mic", "Apps that can use your microphone", "can use the microphone", "android.permission.RECORD_AUDIO"},
            {"camera", "Apps that can use your camera", "can use the camera", "android.permission.CAMERA"},
            {"contacts", "Apps that can read your contacts", "can read your contacts", "android.permission.READ_CONTACTS"},
    };

    private final Context c;
    private final PackageManager pm;
    private final ContentResolver cr;
    private final ThreatDb db;
    private final Progress progress;
    private final Set<String> trusted;
    private final ScanResult r = new ScanResult();

    Scanner(Context c, Progress progress) {
        this.c = c.getApplicationContext();
        this.pm = c.getPackageManager();
        this.cr = c.getContentResolver();
        this.db = ThreatDb.get(c);
        this.progress = progress;
        this.trusted = Prefs.trusted(c);
    }

    private void say(String m) { if (progress != null) progress.update(m); }

    // ------------------------------------------------------------- helpers

    static String secure(ContentResolver cr, String key) {
        try { return Settings.Secure.getString(cr, key); } catch (Exception e) { return null; }
    }

    /** A proxy setting that holds a real value (not empty, "null", or the ":0" that switches it off). */
    static boolean proxySet(String v) {
        return v != null && !v.trim().isEmpty() && !"null".equals(v) && !":0".equals(v);
    }

    static String global(ContentResolver cr, String key) {
        try { return Settings.Global.getString(cr, key); } catch (Exception e) { return null; }
    }

    static String prop(String name) {
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"/system/bin/getprop", name});
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String l = br.readLine();
                return l == null ? "" : l.trim();
            }
        } catch (Exception e) {
            return "";
        }
    }

    static boolean isInstalled(Context c, String pkg) {
        try { c.getPackageManager().getPackageInfo(pkg, 0); return true; } catch (Exception e) { return false; }
    }

    static boolean isDeviceAdmin(Context c, String pkg) {
        android.app.admin.DevicePolicyManager dpm =
                (android.app.admin.DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        java.util.List<android.content.ComponentName> l = dpm == null ? null : dpm.getActiveAdmins();
        if (l != null) for (android.content.ComponentName cn : l) if (cn.getPackageName().equals(pkg)) return true;
        return false;
    }

    static Intent settings(String action) { return new Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK); }

    static Intent appInfo(String pkg) {
        return new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + pkg))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }

    static Intent web(String url) {
        return new Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }

    static String pkgOf(String component) {
        if (component == null) return null;
        ComponentName cn = ComponentName.unflattenFromString(component);
        if (cn != null) return cn.getPackageName();
        int i = component.indexOf('/');
        return i > 0 ? component.substring(0, i) : component;
    }

    static Set<String> pkgsOf(String list) {
        Set<String> s = new HashSet<>();
        if (list == null) return s;
        for (String x : list.split(":")) if (!x.trim().isEmpty()) s.add(pkgOf(x.trim()));
        return s;
    }

    static String fmtDate(long t) { return new SimpleDateFormat("MMM d, yyyy", Locale.getDefault()).format(new Date(t)); }

    private Finding add(Sev s, String title, String detail) {
        Finding f = new Finding(s, title, detail);
        r.findings.add(f);
        return f;
    }

    private Act fixOrOpen(String fixId, String openLabel, Intent open) {
        return Fixer.canFix(c) ? Act.fix("Fix it for me", fixId) : Act.open(openLabel, open);
    }

    private String nameOf(String pkg) {
        try {
            return pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString();
        } catch (Exception e) {
            return pkg;
        }
    }

    // ------------------------------------------------------------- scan

    ScanResult run() {
        r.at = System.currentTimeMillis();
        r.threatListLoaded = db.parsed && db.updated > 0;   // the built-in mercenary list alone doesn't count
        r.threatListInfo = r.threatListLoaded
                ? db.describe() + " (list from " + fmtDate(db.updated) + ")"
                : "Known-threat list: NOT LOADED, tap Update threat list";
        say("Reading apps…");
        List<AppRecord> apps = collectApps();
        say("Checking phone settings…");
        checkDevice();
        say("Checking " + apps.size() + " apps…");
        checkApps(apps);
        say("Checking SIM, call forwarding and screen sharing…");
        try { SimGuard.check(c, r, apps); } catch (Exception ignored) { }
        say("Checking AI apps and the latest threat rules…");
        try { AiGuard.check(c, r, apps); } catch (Exception ignored) { }
        try { MailGuard.check(c, r, apps); } catch (Exception ignored) { }
        try { AppGuard.check(c, r, apps); } catch (Exception ignored) { }
        try { ZeroClick.check(c, r); } catch (Exception ignored) { }
        try { GapGuard.check(c, r, apps); } catch (Exception ignored) { }
        try { LiveRules.apply(c, r, apps); } catch (Exception ignored) { }
        finish();
        return r;
    }

    private List<AppRecord> collectApps() {
        int flags = PackageManager.GET_PERMISSIONS
                | (Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES);
        List<PackageInfo> pis;
        boolean noCerts = false;
        try {
            pis = pm.getInstalledPackages(flags);
        } catch (Exception e) {
            // too many apps for one answer (TransactionTooLargeException): ask for less, then one app at a time
            try {
                pis = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
                noCerts = true;
            } catch (Exception e2) {
                pis = new ArrayList<>();
                List<String> names = new ArrayList<>();
                try { for (PackageInfo p : pm.getInstalledPackages(0)) names.add(p.packageName); }
                catch (Exception e3) {
                    try { for (ApplicationInfo ai : pm.getInstalledApplications(0)) names.add(ai.packageName); } catch (Exception ignored) { }
                }
                for (String name : names) {
                    try { pis.add(pm.getPackageInfo(name, flags)); continue; } catch (Exception ignored) { }
                    try { pis.add(pm.getPackageInfo(name, PackageManager.GET_PERMISSIONS)); noCerts = true; } catch (Exception ignored) { }
                }
            }
        }
        if (noCerts) r.limits.add("Android couldn't hand over every app's signing certificate (too many apps at once), so some "
                + "apps were checked by name, file fingerprint and behaviour only, not by certificate.");
        Set<String> launcher = new HashSet<>();
        Intent li = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        for (ResolveInfo ri : pm.queryIntentActivities(li, PackageManager.MATCH_DISABLED_COMPONENTS))
            launcher.add(ri.activityInfo.packageName);
        PowerManager pw = (PowerManager) c.getSystemService(Context.POWER_SERVICE);
        List<AppRecord> out = new ArrayList<>();
        int n = 0;
        for (PackageInfo pi : pis) {
            ApplicationInfo ai = pi.applicationInfo;
            if (ai == null || pi.packageName.equals(c.getPackageName())) continue;
            AppRecord a = new AppRecord();
            a.pkg = pi.packageName;
            a.uid = ai.uid;
            a.system = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            a.updatedSystem = (ai.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
            a.enabled = ai.enabled;
            a.firstInstall = pi.firstInstallTime;
            a.versionName = pi.versionName;
            a.lastUpdate = pi.lastUpdateTime;
            a.sourceDir = ai.sourceDir;
            a.launcher = launcher.contains(a.pkg);
            a.label = String.valueOf(pm.getApplicationLabel(ai));
            if (pi.requestedPermissions != null) {
                for (int i = 0; i < pi.requestedPermissions.length; i++) {
                    a.requested.add(pi.requestedPermissions[i]);
                    if (pi.requestedPermissionsFlags != null
                            && (pi.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0)
                        a.granted.add(pi.requestedPermissions[i]);
                }
            }
            installer(a);
            certs(pi, a);
            if (a.system) {
                try { a.platformSigned = pm.checkSignatures("android", a.pkg) == PackageManager.SIGNATURE_MATCH; } catch (Exception ignored) { }
            }
            try { a.batteryExempt = !a.system && pw != null && pw.isIgnoringBatteryOptimizations(a.pkg); } catch (Exception ignored) { }
            if (!a.system) {
                File f = new File(a.sourceDir);
                a.apkSize = f.length();
                a.sha256 = Prefs.hashCache(c, a.pkg, a.lastUpdate);
                if (a.sha256 == null && a.apkSize > 0 && a.apkSize < 150L * 1024 * 1024) {
                    say("Taking app fingerprints… " + a.label + " (" + (n + 1) + "/" + pis.size() + ")");
                    a.sha256 = sha256(f);
                    if (a.sha256 != null) Prefs.putHashCache(c, a.pkg, a.lastUpdate, a.sha256);
                }
            }
            out.add(a);
            if (++n % 20 == 0) say("Reading apps… " + n + "/" + pis.size());
        }
        return out;
    }

    private void installer(AppRecord a) {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                InstallSourceInfo is = pm.getInstallSourceInfo(a.pkg);
                a.installer = is.getInstallingPackageName();
                a.initiator = is.getInitiatingPackageName();
            } else {
                a.installer = pm.getInstallerPackageName(a.pkg);
            }
        } catch (Exception ignored) { }
    }

    private static void certs(PackageInfo pi, AppRecord a) {
        Signature[] sigs = null;
        if (Build.VERSION.SDK_INT >= 28) {
            SigningInfo si = pi.signingInfo;
            if (si != null) sigs = si.hasMultipleSigners() ? si.getApkContentsSigners() : si.getSigningCertificateHistory();
        } else {
            sigs = pi.signatures;
        }
        if (sigs == null) return;
        for (Signature s : sigs) {
            try {
                byte[] der = s.toByteArray();
                a.certSha1.add(hex(MessageDigest.getInstance("SHA-1").digest(der)).toUpperCase(Locale.ROOT));
                a.certSha256.add(hex(MessageDigest.getInstance("SHA-256").digest(der)).toLowerCase(Locale.ROOT));
            } catch (Exception ignored) { }
        }
    }

    static String sha256(File f) {
        try (InputStream in = new FileInputStream(f)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[1 << 16];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            return hex(md.digest());
        } catch (Exception e) {
            return null;
        }
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    // ------------------------------------------------------------- device checks

    private void checkDevice() {
        KeyguardManager km = (KeyguardManager) c.getSystemService(Context.KEYGUARD_SERVICE);
        DevicePolicyManager dpm = (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);

        // Security patch age
        String patch = Build.VERSION.SECURITY_PATCH;
        long days = patchAgeDays(patch);
        r.checked.add("Security patch age (" + patch + ")");
        if (days > 365) {
            add(Sev.HIGH, "Security updates are " + (days / 30) + " months old",
                    "Your last security patch is from " + patch + ". Old phones have publicly known holes that spyware "
                            + "like Pegasus uses. Install updates; if none are offered, this phone no longer gets fixes and a "
                            + "newer one is safer for banking and private chats.")
                    .act(Act.open("Check for updates", settings(Settings.ACTION_SETTINGS)));
        } else if (days > 90) {
            add(Sev.MEDIUM, "Security updates are " + (days / 30) + " months old",
                    "Your last security patch is from " + patch + ". Check whether a newer update is waiting.")
                    .act(Act.open("Check for updates", settings(Settings.ACTION_SETTINGS)));
        }

        // Screen lock
        r.checked.add("Screen lock");
        if (km != null && !km.isDeviceSecure()) {
            add(Sev.HIGH, "No screen lock",
                    "Anyone who picks up your phone can install spyware in a couple of minutes. Set a PIN or password "
                            + "that nobody else knows (not your birthday), and don't share it.")
                    .act(Act.open("Set a screen lock", settings("android.app.action.SET_NEW_PASSWORD")));
        }

        // Encryption
        r.checked.add("Storage encryption");
        try {
            int es = dpm.getStorageEncryptionStatus();
            if (es == DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE || es == DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED) {
                add(Sev.MEDIUM, "Storage is not encrypted",
                        "If someone gets your phone, they can copy your data straight off it. Setting a screen lock "
                                + "usually turns encryption on.");
            }
        } catch (Exception ignored) { }

        // Root
        r.checked.add("Root files and root manager apps");
        List<String> root = new ArrayList<>();
        for (String f : ROOT_FILES) if (new File(f).exists()) root.add("Root file found: " + f);
        for (String p : ROOT_APPS) if (installed(p)) root.add("Root manager app installed: " + p);
        if (!root.isEmpty()) {
            Finding f = add(Sev.HIGH, "This phone looks rooted",
                    "Rooting removes Android's protections, so spyware can do anything and hide itself. If you didn't "
                            + "root it yourself, someone else did. A factory reset or reflash is the fix.");
            f.reasons.addAll(root);
        }

        // Official build
        r.checked.add("Official software (release keys)");
        if (Build.TAGS != null && Build.TAGS.contains("test-keys")) {
            add(Sev.MEDIUM, "Unofficial Android software",
                    "This phone's software is signed with test keys, which means it isn't the maker's official build. "
                            + "Custom software isn't bad by itself, but it may be missing security fixes.");
        }

        // Verified boot, bootloader, Knox fuse (Samsung)
        r.checked.add("Verified boot, bootloader lock and Samsung Knox tamper fuse");
        String vb = prop("ro.boot.verifiedbootstate"), locked = prop("ro.boot.flash.locked"),
                vbstate = prop("ro.boot.vbmeta.device_state"), warranty = prop("ro.boot.warranty_bit");
        List<String> boot = new ArrayList<>();
        if ("orange".equals(vb) || "red".equals(vb) || "yellow".equals(vb)) boot.add("Start-up integrity check: " + vb + " (should be green)");
        if ("0".equals(locked) || "unlocked".equals(vbstate)) boot.add("Bootloader: unlocked");
        if ("1".equals(warranty)) boot.add("Samsung Knox tamper fuse: tripped");
        if (!boot.isEmpty()) {
            Finding f = add(Sev.HIGH, "The phone's system software was modified",
                    "The phone reports that it no longer runs only the maker's original software. That allows changes "
                            + "below anything an app can check. If you didn't do this yourself, treat the phone as untrusted: "
                            + "back up photos only and factory reset it, or replace it.");
            f.reasons.addAll(boot);
        } else if (vb.isEmpty() && locked.isEmpty()) {
            r.limits.add("Bootloader and verified-boot state (Android wouldn't say).");
        }

        // USB debugging / wireless debugging / developer options
        String adb = global(cr, "adb_enabled"), adbWifi = global(cr, "adb_wifi_enabled"),
                dev = global(cr, "development_settings_enabled");
        r.checked.add("USB debugging, wireless debugging and developer options");
        boolean pcMode = Prefs.pcMode(c);
        // Old-style "adb tcpip" debugging on a fixed port (5555): the MOTT.ADB botnet (CloudSEK) scans the internet for it.
        // Only reported when Android lets us read it (getprop); a positive number means the phone is listening.
        String tcpPort = prop("service.adb.tcp.port");
        boolean tcpOpen = tcpPort.matches("[1-9][0-9]{0,4}");
        if ("1".equals(adbWifi)) {
            Finding wf = add(pcMode ? Sev.MEDIUM : Sev.HIGH, "Wireless debugging is on",
                    "Any computer on the same Wi-Fi that was ever allowed can control this phone and install apps "
                            + "without touching it. Unless you're a developer using it right now, switch it off.");
            if (!pcMode) {
                // TZRat (ESET, Dec 2026) turns on wireless debugging and pairs the phone with ITSELF, so it can give
                // itself powers no normal app gets. Turning it off isn't enough: the saved pairing has to be wiped too.
                wf.reasons.add("Some spy malware (TZRat, found by ESET in December 2026) secretly turns this on and pairs your "
                        + "phone with itself, which gives it full control without a computer. You're in Phone-only mode, "
                        + "so Pegasaurus doesn't need it.");
                wf.reasons.add("What to do: Settings → Developer options → turn off Wireless debugging, then tap "
                        + "\"Revoke USB debugging authorizations\" in the same menu. That wipes every computer (or app) "
                        + "that was ever allowed in.");
            }
            if (tcpOpen) wf.reasons.add("The phone is also listening for debugging connections on port " + tcpPort
                    + (tcpPort.equals("5555") ? ". Botnets like MOTT.ADB search the internet for phones open on 5555." : "."));
            wf.act(fixOrOpen(Fixer.ADB_WIFI_OFF, "Open developer options",
                    settings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
        } else if (tcpOpen) {
            Finding tf = add(pcMode ? Sev.MEDIUM : Sev.HIGH, "The phone accepts debugging over the network (port " + tcpPort + ")",
                    "Someone switched on the old network debugging mode. Anyone who can reach this phone over the network may "
                            + "be able to control it and install apps."
                            + (tcpPort.equals("5555") ? " Botnets like MOTT.ADB search the internet for phones open on port 5555." : "")
                            + " Restarting the phone usually turns this mode off. Then tap \"Revoke USB debugging authorizations\" in "
                            + "Developer options and turn USB debugging off.");
            tf.act(Act.open("Open developer options", settings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
        }
        if ("1".equals(adb)) {
            add(pcMode ? Sev.LOW : Sev.MEDIUM, "USB debugging is on",
                    "This lets a computer plugged into your phone install apps and read data without asking you. "
                            + "Turn it off when you're done with Pegasaurus setup or a PC scan.")
                    .act(fixOrOpen(Fixer.USB_OFF, "Open developer options",
                            settings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
        }
        if ("1".equals(dev) && !pcMode) {
            add(Sev.LOW, "Developer options are turned on",
                    "Not dangerous by itself, but if you never turned this on, someone else did. You can switch it off.")
                    .act(fixOrOpen(Fixer.DEV_OFF, "Open developer options",
                            settings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
        }

        // Play Protect app verification
        r.checked.add("Play Protect app checking");
        if (Build.VERSION.SDK_INT >= 30) {
            // Android 11+: Play Protect's own switch lives inside Google Play services and can't be read here;
            // this setting is the real one for apps installed from a computer
            if ("0".equals(global(cr, "verifier_verify_adb_installs")))
                add(Sev.MEDIUM, "Apps installed from a computer are no longer checked",
                        "Someone with your phone and a computer could install an app without Play Protect looking at it. "
                        + "Also open Play Protect and make sure 'Scan apps with Play Protect' is on.")
                        .act(fixOrOpen(Fixer.VERIFIER_ON, "Open Play Protect", playProtect()));
        } else if ("0".equals(global(cr, "package_verifier_enable"))) {
            add(Sev.HIGH, "Play Protect app checking was switched off",
                    "Harmful apps can now install without any warning. Spyware installers often switch this off.")
                    .act(fixOrOpen(Fixer.VERIFIER_ON, "Open Play Protect", playProtect()));
        }

        // Stay awake
        String stay = global(cr, "stay_on_while_plugged_in");
        r.checked.add("Stay awake while charging");
        if (stay != null && !"0".equals(stay)) {
            add(Sev.LOW, "The screen never locks while charging",
                    "'Stay awake' keeps the phone unlocked whenever it's plugged in, so anyone nearby can use it.")
                    .act(fixOrOpen(Fixer.STAY_AWAKE_OFF, "Open developer options",
                            settings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
        }

        // Screen timeout
        r.checked.add("Screen timeout");
        try {
            int to = Settings.System.getInt(cr, Settings.System.SCREEN_OFF_TIMEOUT);
            if (to > 5 * 60 * 1000) {
                add(Sev.LOW, "The screen stays on " + (to / 60000) + " minutes when idle",
                        "The longer it stays unlocked, the easier it is for someone to grab it. 1 minute is safer.")
                        .act(fixOrOpen(Fixer.TIMEOUT, "Open display settings", settings(Settings.ACTION_DISPLAY_SETTINGS)));
            }
        } catch (Exception ignored) { }

        // Lock-screen notifications
        r.checked.add("Message contents on the lock screen");
        String showN = secure(cr, "lock_screen_show_notifications"), privN = secure(cr, "lock_screen_allow_private_notifications");
        if (!"0".equals(showN) && "1".equals(privN)) {
            add(Sev.LOW, "Messages and login codes show on the lock screen",
                    "Anyone holding the locked phone can read texts and the codes banks send you.")
                    .act(fixOrOpen(Fixer.LOCK_NOTIF, "Open lock screen settings",
                            settings(Settings.ACTION_SECURITY_SETTINGS)));
        }

        // Smart Lock / trust agents: Android keeps this list in lock settings, which apps can't read, and a downloaded
        // app can't become a trust agent anyway (it needs a permission only system apps get), so it isn't checked here

        // Proxy
        r.checked.add("Hidden internet proxy");
        // Pegasaurus's own fix leaves http_proxy at ":0", so a proxy set in the other keys must still be seen
        String proxy = null, pac = null;
        String hp = global(cr, "http_proxy"), gh = global(cr, "global_http_proxy_host"),
                gp = global(cr, "global_http_proxy_port"), gpac = global(cr, "global_proxy_pac_url");
        if (proxySet(hp)) proxy = hp;
        else if (proxySet(gh)) proxy = gh + (proxySet(gp) ? ":" + gp : "");
        else if (proxySet(gpac)) proxy = pac = gpac;
        boolean globalProxy = proxy != null;
        if (!globalProxy) {
            String h = System.getProperty("http.proxyHost");
            String port = System.getProperty("http.proxyPort");
            proxy = (h == null || h.isEmpty()) ? null : h + (port == null ? "" : ":" + port);
        }
        if (proxy != null && !proxy.isEmpty() && !":0".equals(proxy)) {
            String host = proxy.replaceFirst("(?i)^[a-z]+://", "");
            if (host.contains("/")) host = host.substring(0, host.indexOf('/'));
            if (host.contains(":")) host = host.substring(0, host.lastIndexOf(':'));
            ThreatDb.Family fam = db.matchDomain(host);
            Finding f = add(fam != null ? Sev.HIGH : Sev.MEDIUM, "Your web traffic goes through a proxy",
                    (pac != null ? "Your phone is sending internet traffic through whatever proxy the set-up file at "
                            + pac + " picks." : "Your phone is sending internet traffic through " + proxy + ".")
                            + " That's someone else's server, which "
                            + "can watch it. Unless your work set this up, remove it."
                            + (fam != null ? " This server is on the known list for " + fam.name + "." : ""));
            if (fam != null && !"watchware".equals(fam.type)) f.knownThreat = true;   // a family app is not spyware
            f.act(globalProxy ? fixOrOpen(Fixer.PROXY_OFF, "Open Wi-Fi settings", settings(Settings.ACTION_WIFI_SETTINGS))
                    : Act.open("Open Wi-Fi settings (tap your network → Proxy → None)", settings(Settings.ACTION_WIFI_SETTINGS)));
        }

        // Private DNS
        r.checked.add("Private DNS server (checked against " + db.dom.size() + " spyware servers)");
        String dnsMode = global(cr, "private_dns_mode"), dnsHost = global(cr, "private_dns_specifier");
        if ("hostname".equals(dnsMode) && dnsHost != null && !dnsHost.isEmpty()) {
            ThreatDb.Family fam = db.matchDomain(dnsHost);
            if (fam != null && "watchware".equals(fam.type)) {
                add(Sev.MEDIUM, "Your website lookups go to " + fam.name,
                        "Private DNS is set to " + dnsHost + ", which belongs to " + fam.name + ", a family-monitoring app. "
                                + "Whoever manages it can see every website you visit. Fine if you agreed to that.")
                        .act(Act.open("Open network settings", settings(Settings.ACTION_WIRELESS_SETTINGS)));
            } else if (fam != null) {
                Finding f = add(Sev.HIGH, "Your website lookups go to a spyware server",
                        "Private DNS is set to " + dnsHost + ", which is on the known list for " + fam.name + ". "
                                + "Whoever runs it sees every website you visit and can send you to fake ones.");
                f.knownThreat = true;
                f.act(Act.open("Open network settings", settings(Settings.ACTION_WIRELESS_SETTINGS)));
            } else if (!knownDns(dnsHost)) {
                add(Sev.LOW, "Private DNS is set to " + dnsHost,
                        "Every website lookup goes to this server. That's fine if you chose it; if not, set Private DNS "
                                + "back to Automatic or a provider you trust.")
                        .act(Act.open("Open network settings", settings(Settings.ACTION_WIRELESS_SETTINGS)));
            }
        } else if (!"hostname".equals(dnsMode)) {
            add(Sev.INFO, "Encrypted DNS is not turned on",
                    "Optional extra: Private DNS hides which websites you visit from your Wi-Fi and mobile network.")
                    .act(Fixer.canFix(c) ? Act.fix("Turn it on (Cloudflare)", Fixer.PRIVATE_DNS)
                            : Act.open("Open network settings", settings(Settings.ACTION_WIRELESS_SETTINGS)));
        }

        // VPN
        r.checked.add("VPN");
        boolean vpn = false;
        try {
            ConnectivityManager cm = (ConnectivityManager) c.getSystemService(Context.CONNECTIVITY_SERVICE);
            for (Network nw : cm.getAllNetworks()) {
                NetworkCapabilities nc = cm.getNetworkCapabilities(nw);
                if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) vpn = true;
            }
        } catch (Exception ignored) { }
        if (vpn) {
            Finding f = add(Sev.LOW, "A VPN is handling your internet traffic",
                    "All your internet traffic goes through a VPN. That's fine if you set it up yourself. If you didn't, "
                            + "whoever runs it can see where you browse.");
            f.act(Act.open("Open VPN settings", settings(Settings.ACTION_VPN_SETTINGS)));
        }

        // User CA certificates
        r.checked.add("Extra security certificates");
        List<String> cas = userCaCertificates();
        if (!cas.isEmpty()) {
            Finding f = add(Sev.HIGH, "Extra security certificate installed",
                    "Someone added a certificate that lets them read your “secure” internet traffic (logins, messages) "
                            + "as it passes through a network they control. Work and school phones sometimes have one; "
                            + "otherwise remove it.");
            f.reasons.addAll(cas);
            f.act(Act.open("Certificate settings", settings("com.android.settings.TRUSTED_CREDENTIALS_USER")));
        }

        // Extra profiles (work profile, Secure Folder, guest)
        r.checked.add("Work profiles and extra users");
        try {
            UserManager um = (UserManager) c.getSystemService(Context.USER_SERVICE);
            int profiles = um.getUserProfiles().size();
            if (profiles > 1) {
                add(Sev.LOW, "This phone has " + (profiles - 1) + " extra profile(s)",
                        "A work profile or Samsung Secure Folder is a separate space with its own apps, which this scan "
                                + "can't look inside. Fine if you set it up; if not, someone could hide apps there.")
                        .act(Act.open("Open accounts settings", settings(Settings.ACTION_SYNC_SETTINGS)));
            }
        } catch (Exception ignored) { }

        // Uptime
        long upDays = SystemClock.elapsedRealtime() / 86_400_000L;
        r.checked.add("Days since the phone last restarted (" + upDays + ")");
        if (upDays >= 7) {
            add(Sev.LOW, "Phone hasn't restarted in " + upDays + " days",
                    "Some advanced spyware lives only in memory and is wiped out by a restart, so the attacker has to "
                            + "break in all over again. The NSA recommends restarting at least once a week. Hold the power "
                            + "button and tap Restart.");
        }
    }

    static boolean knownDns(String h) {
        String x = h.toLowerCase(Locale.ROOT);
        return x.endsWith("dns.google") || x.contains("cloudflare") || x.equals("one.one.one.one") || x.contains("quad9")
                || x.contains("adguard") || x.contains("nextdns") || x.contains("mullvad") || x.contains("controld");
    }

    private static long patchAgeDays(String patch) {
        try {
            Date d = new SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(patch);
            return (System.currentTimeMillis() - d.getTime()) / 86_400_000L;
        } catch (Exception e) {
            return -1;
        }
    }

    private static List<String> userCaCertificates() {
        List<String> out = new ArrayList<>();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidCAStore");
            ks.load(null, null);
            Enumeration<String> al = ks.aliases();
            while (al.hasMoreElements()) {
                String a = al.nextElement();
                if (a.startsWith("user:")) {
                    java.security.cert.Certificate cert = ks.getCertificate(a);
                    String name = cert instanceof java.security.cert.X509Certificate
                            ? ((java.security.cert.X509Certificate) cert).getSubjectX500Principal().getName() : a;
                    out.add(name);
                }
            }
        } catch (Exception ignored) { }
        return out;
    }

    static Intent playProtect() {
        return new Intent("com.google.android.gms.settings.VERIFY_APPS_SETTINGS").setPackage("com.google.android.gms")
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }

    private boolean installed(String p) {
        try { pm.getPackageInfo(p, 0); return true; } catch (Exception e) { return false; }
    }

    private boolean isBuiltIn(String p) { return isBuiltIn(pm, p); }

    // ------------------------------------------------------------- app checks

    private void checkApps(List<AppRecord> apps) {
        Set<String> lastPkgs = Prefs.seenPackages(c);
        Map<String, Set<String>> lastGrants = Prefs.seenGrants(c);
        boolean firstScan = Prefs.lastScanAt(c) == 0;
        DevicePolicyManager dpm = (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);

        // Who holds the powerful roles
        Set<String> acc = new HashSet<>(pkgsOf(secure(cr, "enabled_accessibility_services")));
        try {
            AccessibilityManager am = (AccessibilityManager) c.getSystemService(Context.ACCESSIBILITY_SERVICE);
            for (AccessibilityServiceInfo si : am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
                // a service Android can't resolve (being updated or removed) must not stop the rest of the list
                if (si == null || si.getResolveInfo() == null || si.getResolveInfo().serviceInfo == null) continue;
                acc.add(si.getResolveInfo().serviceInfo.packageName);
            }
        } catch (Exception ignored) { }
        String nlRaw = secure(cr, "enabled_notification_listeners");
        Set<String> nl = pkgsOf(nlRaw);
        Set<String> admins = new HashSet<>();
        try {
            List<ComponentName> a = dpm.getActiveAdmins();
            if (a != null) for (ComponentName cn : a) admins.add(cn.getPackageName());
        } catch (Exception ignored) { }
        Set<String> keyboards = new HashSet<>();
        try {
            InputMethodManager imm = (InputMethodManager) c.getSystemService(Context.INPUT_METHOD_SERVICE);
            for (InputMethodInfo im : imm.getEnabledInputMethodList()) keyboards.add(im.getPackageName());
        } catch (Exception ignored) { }
        String defaultKeyboard = pkgOf(secure(cr, "default_input_method"));
        String autofill = pkgOf(secure(cr, "autofill_service"));
        String assistant = pkgOf(secure(cr, "assistant"));
        String sms = null, dialer = null, home = null;
        try { sms = Telephony.Sms.getDefaultSmsPackage(c); } catch (Exception ignored) { }
        try { dialer = ((TelecomManager) c.getSystemService(Context.TELECOM_SERVICE)).getDefaultDialerPackage(); } catch (Exception ignored) { }
        try {
            ResolveInfo ri = pm.resolveActivity(new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),
                    PackageManager.MATCH_DEFAULT_ONLY);
            if (ri != null) home = ri.activityInfo.packageName;
        } catch (Exception ignored) { }

        r.checked.add("Every app's package name, signing certificate and app file fingerprint against " + db.describe());
        r.checked.add("Apps with Accessibility turned on (" + acc.size() + ")");
        r.checked.add(nlRaw != null ? "Apps that can read your notifications (" + nl.size() + ")"
                : "Which apps read your notifications (Android blocked the check on this phone).");
        r.checked.add("Device administrators and phone/work-profile managers (" + admins.size() + ")");
        r.checked.add("Keyboards that can see what you type (" + keyboards.size() + ")");
        r.checked.add("Password autofill service, digital assistant, default texting, phone and home-screen apps");
        r.checked.add("Apps hidden from your app drawer, with fake system names, suspicious names, or installed outside an app store");
        r.checked.add("Apps that start at boot, run non-stop in the background, or can forward texts and record calls");
        r.checked.add("Who can read your texts, calls, contacts, microphone, camera and background location");
        r.checked.add("New apps and newly granted sensitive permissions since your last scan");
        if (nlRaw == null) {
            add(Sev.LOW, "Check notification access yourself",
                    "Android didn't let this app see which apps can read your notifications. Open the list and make sure "
                            + "you recognize every app in it.")
                    .act(Act.open("Notification access", settings("android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS")));
        }

        Map<String, List<String>> capLists = new LinkedHashMap<>();
        for (String[] cap : CAPS) capLists.put(cap[0], new ArrayList<>());
        List<String> newApps = new ArrayList<>();
        int hashed = 0;
        Map<String, Set<String>> vendorCerts = vendorCerts(apps);

        for (AppRecord a : apps) {
            r.packages.add(a.pkg);
            if (a.sha256 != null) hashed++;
            ThreatDb.Match m = db.matchApp(a);
            // copied from the old phone by Smart Switch: neither "store" nor "sideloaded" (it came from wherever the old phone got it)
            boolean copied = copiedFromOldPhone(pm, a);
            boolean store = trustedInstaller(pm, a) || copied;
            boolean builtIn = a.system || store;
            boolean isNew = !firstScan && !lastPkgs.contains(a.pkg);

            // sensitive grants snapshot
            Set<String> sens = new HashSet<>();
            for (String[] cap : CAPS) for (String p : cap[3].split(",")) if (a.granted.contains(p)) sens.add(cap[0]);
            if (!a.system) r.grants.put(a.pkg, sens);

            if (m != null) {
                knownThreat(a, m, admins.contains(a.pkg));
                continue;
            }
            if (a.system && !a.updatedSystem) continue;   // untouched factory apps
            if (a.system) continue;                       // updated factory apps: matched above, skip behaviour
            r.appCount++;
            if (isNew) newApps.add(a.label + " (" + a.pkg + ")");
            boolean isTrusted = trusted.contains(a.pkg);

            for (String[] cap : CAPS) {
                for (String p : cap[3].split(",")) {
                    if (a.granted.contains(p)) { capLists.get(cap[0]).add(a.label + " (" + a.pkg + ")"); break; }
                }
            }
            if (isTrusted) continue;
            // Samsung's or Google's own apps from a store (Galaxy Watch plugins, Wear OS parts): same signing key as the
            // phone's factory apps from that maker, so their watch/phone powers aren't scored as spying. "store" includes apps
            // Smart Switch copied from the old phone: the maker's own signing key proves where they came from either way.
            if (store && vendorSigned(a, vendorCerts)) continue;

            // ---- risk score
            List<String> why = new ArrayList<>();
            int risk = 0;
            boolean owner = false, profileOwner = false;
            try { owner = dpm.isDeviceOwnerApp(a.pkg); profileOwner = dpm.isProfileOwnerApp(a.pkg); } catch (Exception ignored) { }
            if (owner) { risk += 45; why.add("Fully controls this phone as its “device owner”. Normal on a work phone, a red flag on a personal one."); }
            else if (profileOwner) { risk += 15; why.add("Manages a work profile on this phone."); }
            if (acc.contains(a.pkg)) { risk += 35; why.add("Has Accessibility turned on, so it can read everything on your screen and tap buttons for you. This is the #1 feature stalkerware abuses."); }
            if (admins.contains(a.pkg)) { risk += 25; why.add("Is a device administrator, which can lock or wipe the phone and blocks normal uninstalling."); }
            if (nl.contains(a.pkg)) { risk += 20; why.add("Can read all your notifications, including message previews and login codes."); }
            if (a.pkg.equals(defaultKeyboard) && !store) { risk += 30; why.add("Is the keyboard you're typing with, so it sees every word and password you type."); }
            else if (keyboards.contains(a.pkg) && !store) { risk += 10; why.add("Is a switched-on keyboard that can see what you type when selected."); }
            if (a.pkg.equals(autofill) && !store) { risk += 30; why.add("Is your password autofill service, so it sees passwords you save and type."); }
            if (a.pkg.equals(assistant) && !store) { risk += 20; why.add("Is your digital assistant, which can see your screen and listen when called."); }
            if (!a.launcher && a.enabled) { risk += 20; why.add("Has no icon in your app drawer, so you'd never notice it."); }
            if (SYSTEM_LOOKING.matcher(a.pkg).find() && !store) { risk += 25; why.add("Its package name (" + a.pkg + ") pretends to be part of Android or the phone maker, but it isn't."); }
            if (SUSPICIOUS_NAME.matcher(a.pkg + " " + a.label).find()) { risk += 15; why.add("Its name contains words used by spy and monitoring apps."); }
            if (fromComputer(a)) {
                risk += 15; why.add("Was installed from a computer over a USB cable, not from an app store.");
                if (spoofedStore(pm, a)) { risk += 10; why.add("It claims to come from " + nameOf(a.installer) + ", but a computer really installed it. Spy installers fake this to look trustworthy."); }
            }
            else if (copied) why.add("Was copied over from your old phone by Smart Switch.");
            else if (!store) {
                risk += 15;
                String src = a.installer != null && !spoofedStore(pm, a) ? a.installer : a.initiator != null ? a.initiator : a.installer;
                String via = src == null ? "an unknown source" : nameOf(src);
                why.add("Was installed from outside an app store (via " + via + ").");
                if (spoofedStore(pm, a)) { risk += 10; why.add("It claims to come from " + nameOf(a.installer) + ", but " + via + " really installed it."); }
                if (src != null && !isBuiltIn(src)) { risk += 10; why.add("The app that installed it was itself installed from outside an app store."); }
            }
            boolean sendSms = a.granted.contains("android.permission.SEND_SMS"), readSms = a.granted.contains("android.permission.RECEIVE_SMS") || a.granted.contains("android.permission.READ_SMS");
            if (sendSms && readSms && !a.pkg.equals(sms)) { risk += 15; why.add("Can both read and send text messages, so it could forward your texts and login codes."); }
            else if (readSms) { risk += 10; why.add("Can read your texts."); }
            boolean mic = a.granted.contains("android.permission.RECORD_AUDIO"), phone = a.granted.contains("android.permission.READ_PHONE_STATE");
            if (mic && phone && a.granted.contains("android.permission.READ_CALL_LOG")) { risk += 15; why.add("Has microphone, phone state and call history together, everything needed to record calls."); }
            else {
                if (a.granted.contains("android.permission.READ_CALL_LOG")) { risk += 8; why.add("Can see your call history."); }
                if (mic) { risk += 4; why.add("Can use the microphone."); }
            }
            if (a.granted.contains("android.permission.ACCESS_BACKGROUND_LOCATION")) { risk += 12; why.add("Tracks your location in the background."); }
            if (a.requested.contains("android.permission.PACKAGE_USAGE_STATS")) { risk += 12; why.add("Asks to see which apps you use and when."); }
            if (a.requested.contains("android.permission.REQUEST_INSTALL_PACKAGES") && !store) { risk += 8; why.add("Asks to install other apps."); }
            if (a.requested.contains("android.permission.SYSTEM_ALERT_WINDOW") && !store) { risk += 5; why.add("Asks to draw on top of other apps (can fake login screens)."); }
            if (a.requested.contains("android.permission.MANAGE_EXTERNAL_STORAGE") && !store) { risk += 8; why.add("Asks for access to all your files and photos."); }
            if (a.requested.contains("android.permission.WRITE_SETTINGS") && !store) { risk += 4; why.add("Asks to change system settings."); }
            if (a.requested.contains("android.permission.RECEIVE_BOOT_COMPLETED") && !store) { risk += 4; why.add("Starts itself every time the phone turns on."); }
            if (a.batteryExempt) { risk += 6; why.add("Is allowed to run non-stop in the background."); }
            if (!store && (a.pkg.equals(sms) || a.pkg.equals(dialer) || a.pkg.equals(home))) {
                risk += 15;
                why.add("Is your default " + (a.pkg.equals(sms) ? "texting" : a.pkg.equals(dialer) ? "phone" : "home-screen") + " app, but didn't come from an app store.");
            }
            if (isNew) { risk += 8; why.add("Is new since your last scan."); }
            // Heuristic (combined signals): poses as a Google/Samsung/carrier "service", came from no store, has no icon,
            // and holds screen control or device admin. Adds a reason to this app's single finding; floors it at "Check".
            String nameText = a.pkg + " " + a.label;
            boolean disguised = !store && !copied && !a.launcher && (acc.contains(a.pkg) || admins.contains(a.pkg))
                    && POSES_BRAND.matcher(nameText).find() && POSES_ROLE.matcher(nameText).find();
            if (disguised) {
                risk = Math.max(risk, 40);
                why.add(0, DISGUISED_REASON + ": it calls itself a phone-maker or carrier service, has no icon, didn't come "
                        + "from an app store, and has " + (acc.contains(a.pkg) ? "screen control (Accessibility)" : "device admin")
                        + ". Government-grade spyware like NoviSpy, ResidentBat and Hermit hid exactly this way. Don't delete it yet "
                        + "(it may be evidence): contact Amnesty Security Lab or Access Now's helpline (help@accessnow.org).");
            }
            Set<String> before = lastGrants.get(a.pkg);
            if (before != null) {
                Set<String> gained = new HashSet<>(sens);
                gained.removeAll(before);
                if (!gained.isEmpty()) { risk += 8; why.add("Was given new access since your last scan: " + capPhrases(gained) + "."); }
            }
            if (store && !copied && !a.pkg.equals(defaultKeyboard)) risk = risk * 2 / 3;   // store apps get the benefit of the doubt
            if (!a.enabled) { risk = risk / 2; why.add("Is currently disabled."); }
            if (disguised) risk = Math.max(risk, 40);
            risk = Math.min(100, risk);
            if (risk < 25) continue;

            Sev sev = risk >= 60 ? Sev.HIGH : risk >= 40 ? Sev.MEDIUM : Sev.LOW;
            Finding f = add(sev, a.label + " " + headline(a, acc, admins, nl), sev == Sev.LOW
                    ? "Probably fine. Just make sure you know what this app is and that you installed it."
                    : "If you don't recognize this app or didn't set it up yourself, it may be watching you. If it's "
                    + "yours and you trust it, tap “I trust this app” and it won't be flagged again.");
            f.pkg = a.pkg;
            f.risk = risk;
            f.isNew = isNew;
            f.stillAdmin = admins.contains(a.pkg);
            f.reasons.add("Risk score: " + risk + "/100");
            f.reasons.addAll(why);
            if (acc.contains(a.pkg) && Fixer.canFix(c)) f.act(Act.fix("Remove screen access", Fixer.ACC_REMOVE + a.pkg));
            // Android keeps notification access in its own file (the setting is only a copy), so an app can't take it
            // away by writing the setting: send the person to the real switch (the PC companion can remove it)
            if (nl.contains(a.pkg)) f.act(Act.open("Turn off notification access",
                    settings(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)));
            if (!disguised) f.act(new Act(Act.UNINSTALL, "Uninstall", a.pkg, null));   // disguised spyware: keep it as evidence first
            else f.act(Act.open(SAFETY_FIRST, new android.content.Intent(c, SafetyActivity.class)));
            f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
            f.act(new Act(Act.TRUST, "I trust this app", a.pkg, null));
        }
        r.checked.add("App file fingerprints taken: " + hashed);

        if (!newApps.isEmpty()) {
            Finding f = add(Sev.LOW, newApps.size() + " app(s) added since your last scan",
                    "Make sure you installed every one of these yourself.");
            f.reasons.addAll(newApps);
        }
        for (String[] cap : CAPS) {
            List<String> l = capLists.get(cap[0]);
            if (l.isEmpty()) continue;
            Collections.sort(l);
            Finding f = add(Sev.INFO, cap[1] + " (" + l.size() + ")",
                    "These are probably apps you use. Make sure you recognize each one and that it makes sense for it to have this.");
            f.reasons.addAll(l);
            f.act(Act.open("Open permission manager", settings("android.intent.action.MANAGE_PERMISSIONS")));
        }
        Finding hidden = add(Sev.INFO, "Settings only you can check",
                "Which apps have Usage access, Install unknown apps, or Display over other apps. Android keeps those private "
                        + "from apps; open each list and make sure you recognize every app in it. (The Pegasaurus PC "
                        + "companion can check these over USB.)");
        hidden.act(Act.open("Usage access", settings(Settings.ACTION_USAGE_ACCESS_SETTINGS)));
        hidden.act(Act.open("Install unknown apps", settings(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES)));
        hidden.act(Act.open("Display over apps", settings(Settings.ACTION_MANAGE_OVERLAY_PERMISSION)));
        hidden.act(Act.open("Device admin apps", settings(Settings.ACTION_SECURITY_SETTINGS)));

        if (!trusted.isEmpty()) {
            Finding f = add(Sev.INFO, trusted.size() + " app(s) you marked as trusted",
                    "Trusted apps skip the behavior checks but are still checked against the known-threat list.");
            for (String p : trusted) {
                f.reasons.add(nameOf(p) + " (" + p + ")");
            }
            for (String p : trusted) f.act(new Act(Act.UNTRUST, "Stop trusting " + nameOf(p), p, null));
        }
    }

    /** Vendor name prefixes whose factory apps' signing keys we learn from this phone itself. */
    static final String[][] VENDORS = {{"samsung", "com.samsung.", "com.sec."}, {"google", "com.google."}};

    private static String vendorOf(String pkg) {
        for (String[] v : VENDORS) for (int i = 1; i < v.length; i++) if (pkg.startsWith(v[i])) return v[0];
        return null;
    }

    /** Signing certificates of this phone's own factory apps from Samsung and Google: cert -> makers (a key can be shared). */
    private Map<String, Set<String>> vendorCerts(List<AppRecord> apps) {
        Map<String, Set<String>> m = new HashMap<>();
        if (Build.TAGS != null && Build.TAGS.contains("test-keys")) return m;   // public test keys: anyone can sign with them
        for (AppRecord a : apps) {
            if (!a.system || db.matchApp(a) != null) continue;   // never learn a key from something on the threat list
            String v = vendorOf(a.pkg);
            if (v == null) continue;
            for (String cs : a.certSha256) {
                Set<String> makers = m.get(cs);
                if (makers == null) m.put(cs, makers = new HashSet<>());
                makers.add(v);
            }
        }
        return m;
    }

    /** A store app signed with the same key as that maker's factory apps on this phone (and named like that maker's apps). */
    private static boolean vendorSigned(AppRecord a, Map<String, Set<String>> vendorCerts) {
        String v = vendorOf(a.pkg);
        if (v == null || a.certSha256.isEmpty()) return false;
        for (String cs : a.certSha256) { Set<String> makers = vendorCerts.get(cs); if (makers == null || !makers.contains(v)) return false; }
        return true;
    }

    private static String capPhrases(Set<String> keys) {
        StringBuilder sb = new StringBuilder();
        for (String[] cap : CAPS) if (keys.contains(cap[0])) sb.append(sb.length() > 0 ? ", " : "").append(cap[2]);
        return sb.toString();
    }

    private String headline(AppRecord a, Set<String> acc, Set<String> admins, Set<String> nl) {
        if (acc.contains(a.pkg)) return "can see your screen";
        if (admins.contains(a.pkg)) return "is a device administrator";
        if (nl.contains(a.pkg)) return "reads your notifications";
        if (!a.launcher) return "is hidden from your app drawer";
        if (fromComputer(a)) return "was installed from a computer";
        return "behaves like it could be spying";
    }

    private void knownThreat(AppRecord a, ThreatDb.Match m, boolean admin) {
        ThreatDb.Family fam = m.family;
        if (fam.isSpyware()) {
            // Government-grade spyware: never offered for removal or auto-removed. It's evidence.
            Finding f = add(Sev.HIGH, "Government-grade spyware found: " + a.label + " (" + fam.name + ")",
                    "This matches government-grade spyware found by Amnesty/Citizen Lab-type researchers. Don't delete it "
                            + "(evidence); contact Amnesty Security Lab or Access Now's helpline (help@accessnow.org). Until then, "
                            + "use a different phone for anything private, and don't tell anyone about it on this phone.");
            f.pkg = a.pkg;
            f.knownThreat = true;
            f.gov = true;
            f.stillAdmin = admin;
            f.risk = 100;
            f.reasons.add("Matched by " + m.how + ".");
            if (!fam.aliases.isEmpty()) f.reasons.add("Also known as: " + fam.aliases);
            if (a.system) f.reasons.add("It is installed as part of the phone's system software, which takes deep access to put there.");
            if (trusted.contains(a.pkg)) f.reasons.add("You marked this app as trusted, but it is on the spyware list, so it stays flagged.");
            f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
            f.act(Act.open("Safety plan and helplines", new Intent(c, SafetyActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)));
            return;
        }
        boolean bad = !"watchware".equals(fam.type);
        boolean malware = fam.isMalware();
        Finding f = add(bad ? Sev.HIGH : Sev.MEDIUM,
                (malware ? "Spy malware found: " : bad ? "Stalkerware found: " : "Monitoring app: ") + a.label + " is "
                        + (malware ? "known malware" : fam.kind()) + " (" + fam.name + ")",
                malware ? "Researchers caught this exact app letting criminals watch and control phones: your screen, texts, "
                        + "passwords and bank apps. It usually arrives as a fake app or a link. Uninstall it, then change your "
                        + "banking and email passwords from a different, clean device."
                : bad ? "This app is built to secretly spy on the phone it is on: messages, location, calls, photos. Someone "
                        + "with access to your phone most likely installed it."
                        : "This is a monitoring app (like parental-control or employee tracking). It doesn't hide, but it can "
                        + "report what you do to someone else. If you didn't set it up, someone else did.");
        f.pkg = a.pkg;
        f.knownThreat = true;
        f.monitoring = !bad;
        f.stillAdmin = admin;
        f.risk = 100;
        f.reasons.add("Matched by " + m.how + ".");
        if (!fam.aliases.isEmpty()) f.reasons.add((malware ? "Also known as: " : "Also sold as: ") + fam.aliases);
        if (trusted.contains(a.pkg) && !bad) {
            // a family/parental app the person said they set up: keep it visible, but not as an alarm
            f.sev = Sev.INFO;
            f.knownThreat = false;
            f.reasons.add("You said you set this up yourself. It still reports what this phone does to whoever controls it.");
        } else if (trusted.contains(a.pkg)) f.reasons.add("You marked this app as trusted, but it is on the spyware list, so it stays flagged.");
        if (admin) f.reasons.add("It is a device administrator: turn that off first (Settings → Security → Device admin apps), then uninstall.");
        if (malware && a.system) {   // Android has no way to uninstall these: don't offer a button that can't work
            f.detail = "Researchers caught this exact malware built into some cheap phones and TV boxes before they're sold. It can't be "
                    + "uninstalled from here. The Pegasaurus PC app can switch it off, but the safest choice is to stop using this "
                    + "device for banking, email and passwords, and to return or replace it.";
        } else f.act(new Act(Act.UNINSTALL, "Uninstall", a.pkg, null));
        f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
        if (!bad) f.act(new Act(Act.TRUST, "I set this up myself", a.pkg, null));
    }

    // ------------------------------------------------------------- verdict

    private void finish() {
        score(r);
        r.limits.add("Government-grade spyware (like Pegasus) hides inside Android itself, below what any app can see. "
                + "Pegasaurus checks its known traces, but the PC companion and a factory reset go further.");
        r.limits.add("Brand-new stalkerware that isn't on the list yet. The behavior checks (hidden icon, accessibility, "
                + "fake names, risk score) are there to catch these.");
        r.limits.add("Your online accounts. Someone logged into your Google account can see your location, photos and email "
                + "without touching your phone. See the Account checklist.");
        r.limits.add("Which apps have Usage access, Install unknown apps or Display over other apps (Android keeps these "
                + "private; the PC companion can check them).");
        r.limits.add("Other apps' private folders (Android/data). Android blocks every app, including Pegasaurus, from "
                + "reading them; the file scan covers everything else in your storage.");
    }

    /** Sorts findings and works out counts, score and verdict. Called again after a file scan adds findings. */
    static void score(ScanResult r) {
        Collections.sort(r.findings, (x, y) -> {
            if (x.knownThreat != y.knownThreat) return x.knownThreat ? -1 : 1;
            if (x.sev.rank != y.sev.rank) return y.sev.rank - x.sev.rank;
            return y.risk - x.risk;
        });
        r.highCount = r.mediumCount = r.lowCount = r.fixableCount = 0;
        boolean threat = false;
        int score = 100;
        for (Finding f : r.findings) {
            if (f.knownThreat && !f.monitoring && f.sev == Sev.HIGH) threat = true;
            switch (f.sev) {
                case HIGH: r.highCount++; score -= 20; break;
                case MEDIUM: r.mediumCount++; score -= 8; break;
                case LOW: r.lowCount++; score -= 2; break;
                default: break;
            }
            for (Act a : f.acts) if (a.type == Act.FIX) r.fixableCount++;
        }
        if (!r.threatListLoaded) score -= 10;
        if (threat) score = Math.min(score, 10);
        r.score = Math.max(0, Math.min(100, score));
        if (threat) {
            r.verdict = Verdict.THREAT;
            boolean appHit = false;
            for (Finding f : r.findings) if (f.knownThreat && !f.monitoring && f.sev == Sev.HIGH && f.pkg != null) appHit = true;
            r.summary = appHit ? "This phone has an app on the known spyware, stalkerware or malware list. Read the safety note before removing it."
                    : "Something on this phone matches the known spyware list (a file, server or setting). See the red items below.";
        } else if (r.highCount > 0) {
            r.verdict = Verdict.WARNING;
            r.summary = "No known spyware matched, but " + r.highCount + " high-risk item(s) found. Go through each one below.";
        } else if (r.mediumCount + r.lowCount > 0) {
            r.verdict = Verdict.REVIEW;
            r.summary = "Nothing matched known spyware. " + (r.mediumCount + r.lowCount)
                    + " thing(s) deserve a look. Most turn out to be apps you use; mark those as trusted.";
        } else {
            r.verdict = Verdict.CLEAN;
            r.summary = "Checked " + r.appCount + " apps and your security settings. Nothing matched known spyware and "
                    + "nothing showed spyware warning signs.";
        }
    }
}
