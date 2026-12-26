package com.okie.pegasaurus;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import java.security.MessageDigest;

/**
 * Anti-tamper: checks that THIS copy of Pegasaurus is signed with the official certificate (CN=Pegasaurus, O=okie).
 * Anyone who changes the app and re-packs it can't sign with our key, so the fingerprint won't match and the person is warned
 * to delete it. Android itself also refuses to install a re-signed copy over the real one.
 */
final class Genuine {
    /** SHA-256 of the official signing certificate. Add the Google Play app-signing certificate here once it exists. */
    static final String[] OFFICIAL = {
            "A1AFB4EDEDD9398D3021C4409D96055562BE72629CB0ACEC1FFF1296B5B97157",
    };

    /** Returns true if genuine, or if it can't be checked (never false-alarms on a read error). */
    static boolean check(Context c) {
        try {
            // Android 11+: who really started the install (the installer name alone can be faked with adb install -i)
            String inst = null, installing = null;
            if (Build.VERSION.SDK_INT >= 30) {
                android.content.pm.InstallSourceInfo si = c.getPackageManager().getInstallSourceInfo(c.getPackageName());
                installing = si.getInstallingPackageName();
                inst = si.getInitiatingPackageName();
                if (inst == null) inst = si.getInstallingPackageName();   // unknown starter (e.g. carried over): use the installer
            } else inst = c.getPackageManager().getInstallerPackageName(c.getPackageName());
            Signature[] sigs;
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo pi = c.getPackageManager().getPackageInfo(c.getPackageName(), PackageManager.GET_SIGNING_CERTIFICATES);
                sigs = pi.signingInfo == null ? null : pi.signingInfo.getApkContentsSigners();
            } else {
                sigs = c.getPackageManager().getPackageInfo(c.getPackageName(), PackageManager.GET_SIGNATURES).signatures;
            }
            if (sigs == null || sigs.length == 0) return true;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (Signature s : sigs) {
                StringBuilder h = new StringBuilder();
                for (byte b : md.digest(s.toByteArray())) h.append(String.format("%02X", b));
                for (String ok : OFFICIAL) if (ok.equals(h.toString())) return true;
            }
            // Google Play re-signs apps with its own key; until that key is listed above, a Play install is trusted
            // (Smart Switch restores record itself as the starter but keep the Play Store as the installer)
            // ("adb install -i com.android.vending" fakes the installer name, but Android records the shell as the starter)
            return "com.android.vending".equals(inst)
                    || ("com.android.vending".equals(installing) && !"com.android.shell".equals(inst));
        } catch (Exception e) {
            return true;
        }
    }
}
