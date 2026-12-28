package com.okie.pegasaurus;

import android.Manifest;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.provider.Settings;
import android.telephony.PhoneStateListener;
import android.telephony.ServiceState;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.AppRecord;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/**
 * "Is someone watching my screen or getting my texts and calls?"
 *  - apps that let someone view or control the screen remotely (mirroring)
 *  - apps/services that copy texts and calls to another device
 *  - call forwarding switched on (how calls and verification codes get hijacked)
 *  - SIM / eSIM changes since the last scan, and "SIM in but no service" (the main sign of a SIM swap)
 */
final class SimGuard {
    static final Map<String, String> REMOTE = new LinkedHashMap<>();
    static final Map<String, String> MIRROR_TEXTS = new LinkedHashMap<>();
    static final Map<String, String> LOCATION = new LinkedHashMap<>();
    static {
        REMOTE.put("com.teamviewer.quicksupport.market", "TeamViewer QuickSupport");
        REMOTE.put("com.teamviewer.host.market", "TeamViewer Host");
        REMOTE.put("com.anydesk.anydeskandroid", "AnyDesk");
        REMOTE.put("com.carriez.flutter_hbb", "RustDesk");
        REMOTE.put("com.sand.airdroid", "AirDroid");
        REMOTE.put("com.sand.airmirror", "AirMirror");
        REMOTE.put("com.sand.airdroidkidp", "AirDroid Kids (monitoring)");
        REMOTE.put("com.sand.airdroidbiz", "AirDroid Business");
        REMOTE.put("com.splashtop.streamer.addon.knox", "Splashtop Streamer");
        REMOTE.put("com.splashtop.sos", "Splashtop SOS");
        REMOTE.put("com.zoho.assist.agent", "Zoho Assist");
        REMOTE.put("com.logmein.rescuemobile", "LogMeIn Rescue");
        REMOTE.put("com.bomgar.thinclient.android", "BeyondTrust Support");
        REMOTE.put("com.apowersoft.mirror", "ApowerMirror");
        REMOTE.put("com.koushikdutta.vysor", "Vysor");
        REMOTE.put("com.rsupport.mobizen.sec", "Mobizen Mirroring");
        REMOTE.put("com.realvnc.server", "VNC Server");
        REMOTE.put("net.christianbeier.droidvnc_ng", "droidVNC-NG (screen server)");
        REMOTE.put("com.sand.airsos", "AirDroid Remote Support");
        LOCATION.put("com.life360.android.safetymapd", "Life360");
        LOCATION.put("com.glympse.android.glympse", "Glympse");
        LOCATION.put("org.findmykids.app", "Find My Kids");
        LOCATION.put("org.findmykids.child", "Find My Kids (child)");
        LOCATION.put("com.geozilla.family", "GeoZilla");
        LOCATION.put("com.fsp.android.c", "Family Locator");
        LOCATION.put("com.sygic.familygps", "Family GPS Tracker");
        LOCATION.put("com.wondershare.famisafe", "FamiSafe");
        LOCATION.put("com.wondershare.famisafe.kids", "FamiSafe Kids");
        LOCATION.put("com.kaspersky.safekids", "Kaspersky Safe Kids");
        LOCATION.put("com.qustodio.qustodioapp", "Qustodio");
        LOCATION.put("com.bark.android", "Bark");
        LOCATION.put("com.google.android.apps.kids.familylinkhelper", "Google Family Link (supervised)");
        LOCATION.put("com.mmguardian.childapp", "MMGuardian");
        LOCATION.put("com.locategy.family", "Locategy");
        MIRROR_TEXTS.put("com.microsoft.appmanager", "Link to Windows (Phone Link): texts, calls, photos on a PC");
        MIRROR_TEXTS.put("org.kde.kdeconnect_tp", "KDE Connect: texts and notifications on a computer");
        MIRROR_TEXTS.put("com.pushbullet.android", "Pushbullet: texts and notifications on other devices");
        MIRROR_TEXTS.put("com.joaomgcd.join", "Join: texts and notifications on other devices");
        MIRROR_TEXTS.put("com.samsung.android.mdecservice", "Samsung \"Call & text on other devices\"");
        MIRROR_TEXTS.put("com.frzinapps.smsforward", "SMS Forwarder: sends your texts (and bank alerts) to another phone or email");
        MIRROR_TEXTS.put("cn.ppps.forwarder", "SmsForwarder: sends your texts to another phone, email or server");
        MIRROR_TEXTS.put("tech.bogomolov.incomingsmsgateway", "SMS to URL forwarder: sends your texts to a web server");
        MIRROR_TEXTS.put("me.capcom.smsgateway", "SMS Gateway: lets a computer read and send your texts");
    }

    static void check(Context c, ScanResult r, List<AppRecord> apps) {
        mirroring(c, r, apps);
        telephony(c, r);
        newSimCards(c, r);
        otherDisplays(c, r);
    }

    // ------------------------------------------------------------- SIM cards ever seen (catches a swap to the same carrier)

    private static final String NEW_SIM = "A SIM card this phone has never had was put in", SIM_CHANGED = "Your SIM changed since the last scan";

    private static android.content.SharedPreferences simPrefs(Context c) { return c.getSharedPreferences("sim_ids", Context.MODE_PRIVATE); }

    /**
     * SIM news is written down the moment it's found and stays until a scan the person really saw showed it, so a background
     * scan, a second scan inside PROTECT ME, or Android stopping the app halfway can't swallow a SIM swap.
     */
    static synchronized void shown(Context c, ScanResult r) {
        android.content.SharedPreferences p = simPrefs(c);
        android.content.SharedPreferences.Editor e = p.edit();
        for (Finding f : r.findings) {   // only what was on the screen: something newer may have come in since
            if (NEW_SIM.equals(f.title) && String.join("\n", f.reasons).equals(p.getString("alert", ""))) e.remove("alert").remove("tell");
            if (SIM_CHANGED.equals(f.title) && String.join("\n", f.reasons).equals(p.getString("change", ""))) e.remove("change").remove("tell");
        }
        e.apply();
    }

    /** True once when a scan found a SIM this phone hasn't had before, and nobody has been told yet. */
    static boolean takeAlert(Context c) {
        boolean tell = simPrefs(c).getBoolean("tell", false);
        if (tell) simPrefs(c).edit().remove("tell").apply();
        return tell;
    }

    /** Adds a line to the unseen SIM news (the newest 8 lines are kept). */
    private static String addNews(String old, String more) {
        List<String> l = new ArrayList<>(java.util.Arrays.asList((old.isEmpty() ? more : old + "\n" + more).split("\n")));
        return String.join("\n", l.subList(Math.max(0, l.size() - 8), l.size()));
    }

    /** Every SIM/eSIM card gets its own subscription id; a NEW id means a SIM card this phone has never had before. */
    static synchronized java.util.List<String> recordNewSims(Context c, boolean fromScan) {
        java.util.List<String> fresh = new ArrayList<>();
        if (Build.VERSION.SDK_INT < 34) return fresh;
        try {
            SubscriptionManager sm = c.getSystemService(SubscriptionManager.class);
            List<SubscriptionInfo> all;
            try { all = sm == null ? null : sm.getAllSubscriptionInfoList(); }
            catch (SecurityException e) { all = sm.getActiveSubscriptionInfoList(); }   // the cards in use are still watched
            if (all == null || all.isEmpty()) return fresh;
            android.content.SharedPreferences p = c.getSharedPreferences("sim_ids", Context.MODE_PRIVATE);
            java.util.Set<String> known = new java.util.HashSet<>(p.getStringSet("ids", new java.util.HashSet<>()));
            boolean first = known.isEmpty();
            for (SubscriptionInfo s : all) {
                String id = String.valueOf(s.getSubscriptionId());
                if (known.add(id) && !first)
                    fresh.add((s.isEmbedded() ? "eSIM" : "SIM card") + " from " + s.getCarrierName()
                            + (s.getSimSlotIndex() >= 0 ? " (slot " + (s.getSimSlotIndex() + 1) + ")" : " (not active)"));
            }
            android.content.SharedPreferences.Editor e = p.edit().putStringSet("ids", known);
            if (!fresh.isEmpty()) {   // together with the ids: either both are saved or neither
                e.putString("alert", addNews(p.getString("alert", ""), String.join("\n", fresh)));
                if (fromScan) e.putBoolean("tell", true);   // the instant watcher sends its own alert
            }
            e.commit();
        } catch (Exception ignored) { }
        return fresh;
    }

    private static void newSimCards(Context c, ScanResult r) {
        if (Build.VERSION.SDK_INT < 34) return;
        r.checked.add("New SIM cards and eSIM profiles (even from the same carrier)");
        recordNewSims(c, true);
        String news = simPrefs(c).getString("alert", "");   // from this scan, or an earlier one nobody saw
        if (news.isEmpty()) return;
        Finding f = add(r, Sev.MEDIUM, NEW_SIM,
                "A new SIM or eSIM showed up. Fine if you got a new SIM or eSIM. If you didn't, someone may have moved your number "
                        + "or added an eSIM to receive your texts and codes: call your carrier from another phone and ask about any SIM "
                        + "change or eSIM transfer, then change your email and bank passwords.");
        f.reasons.addAll(java.util.Arrays.asList(news.split("\n")));
    }

    // ------------------------------------------------------------- screen shown somewhere else (Smart View, Miracast, HDMI)

    private static void otherDisplays(Context c, ScanResult r) {
        r.checked.add("Your screen showing on another display right now (casting, Smart View)");
        try {
            android.hardware.display.DisplayManager dm = c.getSystemService(android.hardware.display.DisplayManager.class);
            List<String> shown = new ArrayList<>();
            for (android.view.Display d : dm.getDisplays()) {
                if (d.getDisplayId() == android.view.Display.DEFAULT_DISPLAY) continue;
                String n = String.valueOf(d.getName());
                String l = n.toLowerCase(java.util.Locale.ROOT);
                if ((d.getFlags() & android.view.Display.FLAG_PRESENTATION) != 0 || l.contains("smart view") || l.contains("scrcpy")
                        || l.contains("wifi") || l.contains("vnc") || l.contains("cast")) shown.add(n);
            }
            if (shown.isEmpty()) return;
            Finding f = add(r, Sev.INFO, "Your screen is showing on another display: " + String.join(", ", shown),
                    "Normal if you're casting to your own TV, using DeX or a car screen. If you didn't start this, swipe down from the "
                            + "top and stop Smart View / casting.");
            f.reasons.addAll(shown);
        } catch (Exception ignored) { }
    }

    private static Finding add(ScanResult r, Sev s, String t, String d) {
        Finding f = new Finding(s, t, d);
        r.findings.add(f);
        return f;
    }

    // ------------------------------------------------------------- screen + texts copied elsewhere

    private static void mirroring(Context c, ScanResult r, List<AppRecord> apps) {
        java.util.Set<String> trusted = Prefs.trusted(c);   // "I set this up myself" earlier: not flagged again
        r.checked.add("Screen-sharing / remote-control apps");
        r.checked.add("Apps that copy your texts and calls to another device");
        r.checked.add("Family-tracker and location-sharing apps");
        for (AppRecord a : apps) {
            if (!a.enabled || trusted.contains(a.pkg)) continue;
            String remote = REMOTE.get(a.pkg);
            // vendor add-ons (per-phone-maker plugins) that let someone else in; the "control other devices" apps are skipped
            if (remote == null && !a.system && !a.pkg.equals("com.teamviewer.teamviewer.market.mobile")
                    && a.pkg.matches("(com\\.teamviewer\\.(quicksupport|host)|com\\.anydesk\\.adcontrol|com\\.splashtop\\.streamer|com\\.logmein\\.rescue|com\\.oray\\.sunlogin\\.(client|remote)).*"))
                remote = a.label + " (remote-access add-on)";
            if (remote != null) {
                Finding f = new Finding(Sev.MEDIUM, remote + " can show or control your screen",
                        "With this app, someone on another device can watch your screen live, and often control it, "
                                + "including your texts, banking and photos. Remove it unless you set it up yourself for a reason "
                                + "you remember.");
                f.pkg = a.pkg;
                f.act(new Act(Act.UNINSTALL, "Remove", a.pkg, null));
                f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
                f.act(new Act(Act.TRUST, "I set this up myself", a.pkg, null));
                Scanner.findingFor(r, f);   // one card per app (an evidence card never gets a Remove button)
            }
            String loc = LOCATION.get(a.pkg);
            if (loc != null) {
                Finding f = new Finding(Sev.MEDIUM, loc + " can share where you are",
                        "This app sends your live location (often also apps used, messages or web history) to someone else's "
                                + "phone. Fine if you agreed to it with family. If you didn't, someone is tracking you. "
                                + "Safety first: if it's an abuser, removing it may alert them.");
                f.pkg = a.pkg;
                f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
                f.act(new Act(Act.UNINSTALL, "Remove", a.pkg, null));
                f.act(new Act(Act.TRUST, "I set this up myself", a.pkg, null));
                Scanner.findingFor(r, f);
            }
            String mt = MIRROR_TEXTS.get(a.pkg);
            if (mt != null) {
                // built into the phone (Link to Windows ships on every Galaxy as a system app) → just information
                Finding f = new Finding(a.system ? Sev.INFO : Sev.LOW, "Texts can be copied to another device: " + mt.split(":")[0],
                        mt + ". It's normal if you linked your own computer or tablet. If you didn't, someone could be "
                                + "reading your texts there. Open the app (or Settings → Connected devices) and remove any device "
                                + "you don't recognize.");
                f.pkg = a.pkg;
                f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
                f.act(new Act(Act.TRUST, "I set this up myself", a.pkg, null));
                Scanner.findingFor(r, f);
            }
        }
        r.limits.add("Google Messages \"Device pairing\", WhatsApp \"Linked devices\", and your Google and Samsung account device "
                + "lists, and Google Maps location sharing. They can copy your messages or location without any extra app. Open SIM & number lock-down → step 6 to check them.");
    }

    // ------------------------------------------------------------- SIM, forwarding, SIM swap

    static boolean hasPhonePermission(Context c) {
        return c.checkSelfPermission(Manifest.permission.READ_PHONE_STATE) == PackageManager.PERMISSION_GRANTED;
    }

    static Intent dial(String code) {
        return new Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode(code))).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
    }

    private static void telephony(Context c, ScanResult r) {
        TelephonyManager tm = (TelephonyManager) c.getSystemService(Context.TELEPHONY_SERVICE);
        if (tm == null || !c.getPackageManager().hasSystemFeature(PackageManager.FEATURE_TELEPHONY)) return;
        if (!hasPhonePermission(c)) {
            add(r, Sev.INFO, "SIM and call-forwarding checks are off",
                    "Allow \"Phone\" access for Pegasaurus (it only reads SIM status, never calls or your number) so it can "
                            + "warn you about call forwarding and SIM swaps. PROTECT ME asks for it.")
                    .act(new Act(Act.APP_INFO, "Allow in app settings", c.getPackageName(), null));
            return;
        }
        // 1. Call forwarding
        r.checked.add("Call forwarding");
        Boolean cfi = forwarding(tm);
        if (Boolean.TRUE.equals(cfi)) {
            add(r, Sev.HIGH, "Your calls are being forwarded to another number",
                    "Every call (and voice verification codes) goes to someone else's number. If you didn't set this up, someone "
                            + "may be intercepting your calls. Dial *#21# to see the number, then ##21# to turn it off. Your "
                            + "voicemail keeps working. Deleting the app does NOT turn forwarding off. Dial ##002# or check with "
                            + "your carrier (##002# clears every kind of forwarding, so you may need to set voicemail up again). "
                            + "Malware like CorpMDM \"Cargo Hijack\" (Cyble, December 2026) switches forwarding on and leaves it on.")
                    .act(Act.open("See the number (*#21#)", dial("*#21#")))
                    .act(Act.open("Turn forwarding off (##21#)", dial("##21#")));
        }
        // 2. SIM / eSIM changes
        r.checked.add("SIM and eSIM changes");
        try {
            SubscriptionManager sm = (SubscriptionManager) c.getSystemService(Context.TELEPHONY_SUBSCRIPTION_SERVICE);
            List<SubscriptionInfo> subs = sm == null ? null : sm.getActiveSubscriptionInfoList();
            TreeSet<String> now = new TreeSet<>();
            List<String> esims = new ArrayList<>();
            if (subs != null) for (SubscriptionInfo s : subs) {
                boolean esim = Build.VERSION.SDK_INT >= 28 && s.isEmbedded();
                String mccmnc = Build.VERSION.SDK_INT >= 29 ? s.getMccString() + "-" + s.getMncString() : s.getMcc() + "-" + s.getMnc();
                // only stable facts: carrier display names change with roaming and signal, so they're left out of the comparison
                String id = (esim ? "eSIM " : "SIM ") + "slot " + (s.getSimSlotIndex() + 1) + " (" + mccmnc + ")";
                now.add(id);
                if (esim) esims.add(id);
            }
            String fp = String.join("\n", now);
            String before = Prefs.simFingerprint(c);
            if (before != null && before.contains(", #")) before = null;   // saved by an older version in the old format: start fresh, no false alarm
            boolean changed = before != null && !before.isEmpty() && !fp.isEmpty() && !before.equals(fp);
            android.content.SharedPreferences sp = simPrefs(c);
            java.util.Set<String> seen = new java.util.HashSet<>(sp.getStringSet("slots", new java.util.HashSet<>()));
            if (before != null) for (String l : before.split("\n")) if (!l.isEmpty()) seen.add(l);
            android.content.SharedPreferences.Editor e = sp.edit();
            if (changed) e.putString("change", addNews(sp.getString("change", ""),
                    "Before: " + before.replace("\n", "; ") + "\nNow: " + fp.replace("\n", "; ")));
            // alert only for a SIM never seen here: one that's off for a while or slow to start must not alarm again and again
            // (Android 14+ has the better check in recordNewSims, and must not alarm twice)
            if (Build.VERSION.SDK_INT < 34 && changed && !seen.containsAll(now)) e.putBoolean("tell", true);
            seen.addAll(now);
            e.putStringSet("slots", seen).commit();
            // saved after the news above; an empty list (SIM still starting up) is never saved or compared
            if (!fp.isEmpty()) Prefs.setSimFingerprint(c, fp);
            String news = sp.getString("change", "");   // from this scan, or an earlier one nobody saw
            if (!news.isEmpty()) {
                Finding f = add(r, Sev.MEDIUM, SIM_CHANGED,
                        "A SIM or eSIM was added, removed or replaced. Fine if you did it. If you didn't, call your carrier from "
                                + "another phone and ask whether a SIM change or eSIM transfer was made on your account.");
                f.reasons.addAll(java.util.Arrays.asList(news.split("\n")));
            }
            if (!esims.isEmpty()) {
                Finding f = add(r, Sev.INFO, esims.size() + " eSIM profile(s) on this phone",
                        "Make sure you added these yourself. An eSIM someone else added can receive a phone number's texts.");
                f.reasons.addAll(esims);
            }
        } catch (SecurityException ignored) { }
        // 3. SIM in, but no service: the main sign of a SIM swap
        r.checked.add("SIM swap warning sign (SIM in but no service)");
        try {
            boolean airplane = Settings.Global.getInt(c.getContentResolver(), Settings.Global.AIRPLANE_MODE_ON, 0) == 1;
            ServiceState ss = tm.getServiceState();
            if (!airplane && ss != null && tm.getSimState() == TelephonyManager.SIM_STATE_READY
                    && (ss.getState() == ServiceState.STATE_OUT_OF_SERVICE || ss.getState() == ServiceState.STATE_EMERGENCY_ONLY)) {
                add(r, Sev.INFO, "Your SIM has no service right now",
                        "If this lasts more than a few minutes where you normally have signal, or you suddenly get \"SOS only\" "
                                + "or \"Emergency calls only\", your number may have been moved to someone else's SIM (a \"SIM swap\"). "
                                + "Call your carrier right away from another phone. Then change your email and bank passwords.");
            }
        } catch (Exception ignored) { }
        r.limits.add("Whether your SIM has a PIN lock and whether your carrier account has a number lock. Android keeps these "
                + "private. SIM & number lock-down walks you through both.");
    }

    /** Asks Android for the call-forwarding indicator; null if it can't tell. */
    @SuppressWarnings("deprecation")
    private static Boolean forwarding(TelephonyManager tm) {
        if (Build.VERSION.SDK_INT < 29) return null;
        final Boolean[] val = {null};
        CountDownLatch latch = new CountDownLatch(1);
        PhoneStateListener l = new PhoneStateListener(Runnable::run) {
            @Override public void onCallForwardingIndicatorChanged(boolean on) { val[0] = on; latch.countDown(); }
        };
        try {
            tm.listen(l, PhoneStateListener.LISTEN_CALL_FORWARDING_INDICATOR);
            latch.await(3, TimeUnit.SECONDS);
        } catch (Exception ignored) {
        } finally {
            try { tm.listen(l, PhoneStateListener.LISTEN_NONE); } catch (Exception ignored) { }
        }
        return val[0];
    }
}
