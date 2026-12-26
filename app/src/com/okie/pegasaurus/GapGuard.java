package com.okie.pegasaurus;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.view.accessibility.AccessibilityManager;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.AppRecord;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/**
 * Newer tricks (2025-26): tap-to-pay card relays (NGate, SuperCard X), remote-control accessibility (BTMOB, ClayRat,
 * Herodotus), call interception apps, and sideloaded VPNs. Each is flagged only for apps NOT installed from an app store,
 * because the real versions (Google Wallet, banks, Truecaller, big VPNs) come from stores.
 */
final class GapGuard {
    static void check(Context c, ScanResult r, List<AppRecord> apps) {
        PackageManager pm = c.getPackageManager();
        Map<String, AppRecord> byPkg = new HashMap<>();
        java.util.Set<String> trusted = Prefs.trusted(c);
        for (AppRecord a : apps)
            if (!trusted.contains(a.pkg) && !Scanner.trustedInstaller(pm, a)
                    && !Scanner.copiedFromOldPhone(pm, a)) byPkg.put(a.pkg, a);   // real Smart Switch copies: bank/wallet apps would false-alarm
        for (Finding f : r.findings)   // already on the known-threat list: that card says it all
            if (f.pkg != null && f.knownThreat) byPkg.remove(f.pkg);
        // other apps that already have a card get these reasons added to it (Scanner.findingFor), never a second card

        // 2026: fake ChatGPT/Meta apps pushed through "tester invitations" (Firebase App Distribution) skip Google Play's review
        r.checked.add("Apps installed through \"tester invitations\" (a 2026 trick for fake AI apps)");
        for (AppRecord a : apps) {
            if (a.system || !"dev.firebase.appdistribution".equals(a.installer) || !byPkg.containsKey(a.pkg)) continue;
            Finding f = new Finding(Sev.MEDIUM, "Installed through a tester invitation: " + a.label,
                    "This app came from a \"you're invited to test\" link (Firebase App Tester), not from the Play Store, so Google never "
                            + "reviewed it. In 2026 criminals sent fake ChatGPT and Meta apps this way to steal accounts. Keep it only if a "
                            + "company you know asked you to test it.");
            f.pkg = a.pkg;
            f.act(new Act(Act.UNINSTALL, "Uninstall", a.pkg, null));
            f.act(new Act(Act.TRUST, "I set this up myself", a.pkg, null));
            Scanner.findingFor(r, f);
        }

        r.checked.add("Tap-to-pay card stealers (NFC relay apps)");
        flagServices(c, r, pm, byPkg, "android.nfc.cardemulation.action.HOST_APDU_SERVICE", Sev.HIGH,
                "can act as a tap-to-pay card",
                "Apps installed outside an app store that pretend to be a payment card are how NGate and SuperCard X steal money: "
                        + "they ask you to tap your real card on the phone \"to verify it\" and relay it to a thief at an ATM. "
                        + "Never tap your card on your phone for an app or a caller. Remove it unless you know exactly what it is.");

        r.checked.add("Apps that can screen or redirect your calls");
        flagServices(c, r, pm, byPkg, "android.telecom.CallScreeningService", Sev.MEDIUM, "can see and block your incoming calls",
                "Call-screening apps see every incoming call. From a store (Truecaller, your carrier) that's normal; installed from "
                        + "elsewhere, it can hide calls from your bank or redirect them.");
        flagServices(c, r, pm, byPkg, "android.telecom.CallRedirectionService", Sev.HIGH, "can redirect the calls you make",
                "This app can silently send the calls YOU dial to a different number: banking scammers use this so \"calling your "
                        + "bank\" reaches them instead.");

        r.checked.add("VPN apps installed outside an app store");
        flagServices(c, r, pm, byPkg, "android.net.VpnService", Sev.MEDIUM, "can run a VPN (all your internet traffic)",
                "A VPN sees and can redirect everything you do online. Use one from a well-known company, installed from an app store.");

        r.checked.add("Screen-control power of each accessibility app");
        try {
            AccessibilityManager am = (AccessibilityManager) c.getSystemService(Context.ACCESSIBILITY_SERVICE);
            for (AccessibilityServiceInfo s : am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
                if (s.getResolveInfo() == null || s.getResolveInfo().serviceInfo == null) continue;
                String pkg = s.getResolveInfo().serviceInfo.packageName;
                AppRecord a = byPkg.get(pkg);
                if (a == null || a.system || pkg.equals(c.getPackageName())) continue;
                int caps = s.getCapabilities();
                boolean taps = (caps & AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES) != 0;
                boolean reads = (caps & AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT) != 0;
                boolean shots = android.os.Build.VERSION.SDK_INT >= 30 && (caps & AccessibilityServiceInfo.CAPABILITY_CAN_TAKE_SCREENSHOT) != 0;
                // isAccessibilityTool() is the app's own claim (only checked for Play Store apps), so it never excuses a sideloaded app
                if (!(taps && reads)) continue;
                Finding f = new Finding(Sev.HIGH, "Remote-control power: " + a.label,
                        "This app, installed outside an app store, can read everything on your screen AND tap and type for you"
                                + (shots ? " AND take screenshots" : "") + ". That's exactly how remote-control spyware (BTMOB, "
                                + "ClayRat, Herodotus) empties bank accounts and reads private chats. Unless it's a tool you set up "
                                + "yourself, turn its accessibility off and remove it.");
                f.pkg = pkg;
                f.act(Act.open("Accessibility settings", Scanner.settings(android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS)));
                f.act(new Act(Act.UNINSTALL, "Uninstall", pkg, null));
                f.act(new Act(Act.TRUST, "I set this up myself", pkg, null));
                Scanner.findingFor(r, f);
            }
        } catch (Exception ignored) { }
    }

    private static void flagServices(Context c, ScanResult r, PackageManager pm, Map<String, AppRecord> byPkg, String action,
                                     Sev sev, String what, String why) {
        try {
            java.util.Set<String> done = new java.util.HashSet<>();
            for (ResolveInfo ri : pm.queryIntentServices(new Intent(action), 0)) {
                if (ri.serviceInfo == null) continue;
                String pkg = ri.serviceInfo.packageName;
                AppRecord a = byPkg.get(pkg);
                if (a == null || a.system || pkg.equals(c.getPackageName()) || !done.add(pkg)) continue;
                Finding f = new Finding(sev, a.label + " " + what, why);
                f.pkg = pkg;
                f.reasons.add("Installed by: " + (Scanner.fromComputer(a) ? "a computer over USB"
                        + (a.installer != null && !Scanner.SHELL.equals(a.installer) ? " (pretending to be " + a.installer + ")" : "")
                        : a.installer == null ? (a.initiator != null ? a.initiator : "unknown (a file or another app)")
                        : Scanner.spoofedStore(pm, a) ? a.initiator + " (pretending to be " + a.installer + ")" : a.installer));
                f.act(new Act(Act.APP_INFO, "App info", pkg, null));
                f.act(new Act(Act.UNINSTALL, "Uninstall", pkg, null));
                f.act(new Act(Act.TRUST, "I set this up myself", pkg, null));
                Scanner.findingFor(r, f);
            }
        } catch (Exception ignored) { }
    }
}
