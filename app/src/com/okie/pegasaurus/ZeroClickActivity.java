package com.okie.pegasaurus;

import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;

/** Zero-click shields: every setting that closes a door zero-click spyware has used. Opens each screen; changes nothing itself. */
public class ZeroClickActivity extends StepActivity {
    Intent app(String pkg) {
        Intent i = getPackageManager().getLaunchIntentForPackage(pkg);
        return i != null ? i : new Intent(Settings.ACTION_SETTINGS);
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        boolean samsung = Build.MANUFACTURER.equalsIgnoreCase("samsung");
        int n = 0;   // steps are numbered as they're added, so phones that get both step 3s (One UI 8) don't show "3." twice
        content.addView(text("Zero-click shields", 22, true));
        content.addView(text("Zero-click spyware like Pegasus needs no tap: it arrives as a message, photo, voice note, call or ad. "
                + "The truth: no app can see inside your modem or inside WhatsApp's private files, so no app can promise you're "
                + "clean. What really works is closing the doors these attacks use. Each step below closed a door used in a real "
                + "attack. None of them will break your phone.", 14, false));

        step("zc_update", (++n) + ". Update everything",
                "Every zero-click on Android used a bug that an update later fixed. Settings → Software update, then Play Store → "
                        + "Manage apps → Update all (this updates Chrome and WebView, which spyware like Predator goes through).",
                "Open settings", () -> go(new Intent(Settings.ACTION_SETTINGS)));
        step("zc_restart", (++n) + ". Restart every day",
                "Most zero-click spyware lives only in memory. A restart wipes it and forces the attacker to try again."
                        + (samsung ? " Samsung: Settings → Device care → Auto optimization → Auto restart → Restart on schedule." : ""), null, null);
        if (samsung) step("zc_autoblock", (++n) + ". Samsung Auto Blocker → Maximum restrictions",
                "Auto Blocker extends Message Guard (which opens incoming images in a sealed box) to WhatsApp, Telegram and "
                        + "Messenger. Booby-trapped images are exactly how the LANDFALL spyware attacked Samsung phones (2024-25). "
                        + "Maximum restrictions also blocks attachments and link previews from unknown senders and auto-joining open "
                        + "Wi-Fi. Settings → Security and privacy → Auto Blocker.",
                "Open security settings", () -> go(new Intent(Settings.ACTION_SECURITY_SETTINGS)));
        if (!samsung || Build.VERSION.SDK_INT >= 36) step("zc_ap", (++n) + ". Android Advanced Protection (Android 16+)",
                "Google's one switch for people targeted by spyware. Settings → Security & privacy → Advanced Protection"
                        + (samsung ? " (on Samsung it may be under Settings → Google → All services → Advanced Protection; it works alongside Auto Blocker)." : "."),
                "Open security settings", () -> go(new Intent(Settings.ACTION_SECURITY_SETTINGS)));
        step("zc_wa", (++n) + ". WhatsApp: Strict account settings",
                "WhatsApp → Settings → Privacy → Advanced → turn on Strict account settings (blocks media and links from strangers, "
                        + "silences unknown callers). Also: \"Protect IP address in calls\" and \"Disable link previews\". Then Settings → "
                        + "Storage and data → Media auto-download → No media for all. WhatsApp was the door for NSO (2019, missed "
                        + "call), Paragon (2025, PDF in a group) and likely LANDFALL (images).",
                "Open WhatsApp", () -> go(app("com.whatsapp")));
        step("zc_msg", (++n) + ". Google Messages: no auto-download",
                "Messages → profile → Messages settings → Advanced → Auto-download MMS: off. Automatic previews: off. "
                        + "Project Zero took over a Pixel with a voice note that was processed before it was opened (2025).",
                "Open Messages", () -> go(app("com.google.android.apps.messaging")));
        step("zc_tg", (++n) + ". Telegram and Signal: no auto-download",
                "Telegram → Settings → Data and Storage → turn off automatic media download; Privacy → Calls → Peer-to-peer: Never. "
                        + "Signal → Settings → Data and storage → media auto-download off; Privacy → Advanced → Always relay calls.", null, null);
        step("zc_chrome", (++n) + ". Chrome: JavaScript optimizer off",
                "Chrome → Settings → Privacy and security → JavaScript optimization and security → off. Most browser spyware chains "
                        + "attack this exact part. Sites still work, a little slower.",
                "Open Chrome", () -> go(app("com.android.chrome")));
        step("zc_2g", (++n) + ". Turn off 2G",
                "Fake cell towers force phones down to 2G to spy and attack the modem. "
                        + (samsung ? "Settings → Connections → Mobile networks → look for \"Allow 2G\" (some carriers hide it), or Network mode → 5G/LTE."
                        : "Settings → Network & internet → SIMs → Allow 2G → off."),
                "Open network settings", () -> goFirst(new Intent(Settings.ACTION_NETWORK_OPERATOR_SETTINGS), new Intent(Settings.ACTION_WIRELESS_SETTINGS)));
        step("zc_share", (++n) + ". Quick Share: Contacts only. Bluetooth and NFC off when not used",
                "Quick Share set to \"Everyone\" accepts files from strangers nearby (the 2024 QuickShell attack). Bluetooth and Wi-Fi "
                        + "chips have had over-the-air takeover bugs; off means unreachable.",
                "Open connection settings", () -> go(new Intent(Settings.ACTION_BLUETOOTH_SETTINGS)));
        step("zc_calls", (++n) + ". Unpatched Samsung Exynos or Pixel 6/7? Turn off Wi-Fi calling and VoLTE",
                "Project Zero showed these modems could be taken over with just your phone number (2023). Only needed until "
                        + "you've installed the 2023-04 update or later.", null, null);
        step("zc_lock", (++n) + ". Lockdown when you hand over or leave your phone",
                "Hold power → Lockdown: turns off fingerprint/face unlock until your PIN is typed. Police and forensic tools rely on "
                        + "phones that are unlocked or unlocked recently.", null, null);
        content.addView(text("Want a full forensic check? Free experts: Access Now Helpline (help@accessnow.org, 24/7, many languages) "
                + "and Amnesty International's Security Lab. They use MVT and AndroidQF, the same tools that found Pegasus and "
                + "Predator. Save a Pegasaurus report first.", 13, false));
    }
}
