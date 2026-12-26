package com.okie.pegasaurus;

import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Elite protection: what journalists, activists, politicians and survivors are told to do by digital-security experts.
 * Every step opens the right screen; nothing is changed behind the person's back.
 */
public class EliteActivity extends StepActivity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        boolean samsung = Build.MANUFACTURER.equalsIgnoreCase("samsung");
        content.addView(text("Elite protection", 22, true));
        content.addView(text("For anyone who could be targeted on purpose: politicians, journalists, activists, lawyers, people "
                + "leaving an abuser. These are the same steps digital-security experts give them. Tick each one off.", 14, false));

        passwordCard();

        step("el_restart", "1. Restart your phone every day",
                "The most advanced spyware (including Pegasus) often lives only in memory and is wiped by a restart, so attackers "
                        + "have to break in again. A daily restart makes that harder and riskier for them."
                        + (samsung ? "\nSamsung: Settings → Device care → Auto optimization → Auto restart → Restart on schedule, every day."
                        : "\nHold the power button → Restart. Set a daily alarm to remind you."),
                samsung ? "Open Device care" : null,
                () -> goFirst(new Intent().setClassName("com.samsung.android.lool", "com.samsung.android.sm.ui.dashboard.SmartManagerDashBoardActivity"),
                        new Intent(Settings.ACTION_SETTINGS)));

        step("el_update", "2. Install every update the day it comes out",
                "Updates close the holes spyware breaks in through. Settings → Software update (and Google Play system update). "
                        + "If your phone no longer gets security updates, a newer phone is the single biggest upgrade you can make.",
                "Open updates", () -> goFirst(new Intent("android.settings.SYSTEM_UPDATE_SETTINGS"), new Intent(Settings.ACTION_DEVICE_INFO_SETTINGS)));

        step("el_block", samsung ? "3. Turn on Auto Blocker → Maximum restrictions" : "3. Turn on Android Advanced Protection",
                samsung
                        ? "Settings → Security and privacy → Auto Blocker → on, then Maximum restrictions. It blocks apps from "
                          + "outside the Galaxy Store/Play Store, USB attacks, and strips risky attachments and link previews from "
                          + "messages: exactly how zero-click spyware like Pegasus gets in."
                          + (Build.VERSION.SDK_INT >= 36 ? " Your phone also has Google's Advanced Protection (Settings → Google → All "
                          + "services → Advanced Protection, or Security and privacy): turn it on too. They work together." : "")
                        : "Android 16+: Settings → Security & privacy → Advanced Protection → on. Google's strongest mode: blocks "
                          + "unknown apps, 2G, risky Wi-Fi and dangerous message content in one switch.",
                "Open security settings",
                () -> goFirst(new Intent("android.settings.ADVANCED_PROTECTION_SETTINGS"), new Intent(Settings.ACTION_SECURITY_SETTINGS)));

        step("el_2g", "4. Turn off 2G",
                "Fake cell towers (\"stingrays\", IMSI catchers) used to track and intercept phones work by forcing your phone "
                        + "onto old 2G. "
                        + (samsung ? "Settings → Connections → Mobile networks → turn OFF \"Allow 2G\" (Android 12+; on some phones "
                                     + "it's in Network mode → choose 5G/LTE only)."
                                   : "Settings → Network & internet → SIMs → turn OFF \"Allow 2G\" (Android 12+; some carriers hide it)."),
                "Open mobile network settings",
                () -> goFirst(new Intent(Settings.ACTION_NETWORK_OPERATOR_SETTINGS), new Intent(Settings.ACTION_WIRELESS_SETTINGS)));

        step("el_lockdown", "5. Know Lockdown",
                (samsung ? (Build.VERSION.SDK_INT >= 36
                                ? "Settings → Lock screen and AOD → Secure lock settings → Show Lockdown option → on. "
                                : "Settings → Lock screen → Secure lock settings → Show Lockdown option → on. ")
                         : "Settings → Display → Lock screen → Show lockdown option → on. ")
                        + "If you're ever forced to hand over your phone, or worried at a "
                        + "border or arrest, hold power → Lockdown. Fingerprint and face unlock stop working until you type your PIN.",
                "Open lock screen settings", () -> go(new Intent(Settings.ACTION_SECURITY_SETTINGS)));

        step("el_pin", "6. Use a 6+ digit PIN or a password, not a pattern",
                "Patterns can be guessed from smudges or seen over your shoulder. A long PIN also protects your data if the phone "
                        + "is taken. Turn off lock-screen notification previews so texts and codes don't show while locked.",
                "Open screen lock", () -> go(new Intent(Settings.ACTION_SECURITY_SETTINGS)));

        step("el_account", "7. Lock your Google account like a pro",
                "• Use passkeys or a hardware security key (a few dollars) instead of text-message codes, which a SIM swap can steal.\n"
                        + "• Google's Advanced Protection Program (free) at landing.google.com/advancedprotection: their strongest "
                        + "account security, made for people at risk of targeted attacks.\n"
                        + "• Google account → Security → Your devices and Third-party connections: remove anything you don't recognize.",
                "Open Google account security", () -> goFirst(
                        new Intent().setClassName("com.google.android.gms", "com.google.android.gms.app.settings.GoogleSettingsLink"),
                        new Intent(Settings.ACTION_SYNC_SETTINGS)));

        step("el_msg", "8. Talk on encrypted apps",
                "Use Signal for sensitive calls and texts, with disappearing messages on. Normal texts (SMS) can be read by the "
                        + "carrier and by fake cell towers. Never open attachments or links you weren't expecting, even from people "
                        + "you know: their phone may be the one that's hacked. Check them first in \"Is this link safe?\".",
                null, null);

        step("el_radio", "9. Turn off what you're not using",
                "Bluetooth, Wi-Fi and NFC are all ways in. Turn them off when you don't need them, and forget public Wi-Fi networks "
                        + "so the phone doesn't auto-join fake ones with the same name.",
                "Open connections", () -> go(new Intent(Settings.ACTION_WIRELESS_SETTINGS)));

        step("el_ai", "10. Lock down the AI on your phone",
                "AI assistants can be tricked by a booby-trapped email, calendar invite or notification into acting for someone else "
                        + "(proven against Gemini, Copilot, ChatGPT and AI browsers). Give them as little as possible:\n"
                        + "• Gemini: profile → Apps: turn off Phone, Messages, WhatsApp, Google Home unless needed. Settings → turn off "
                        + "\"Use Gemini without unlocking\" (a 2026 bug let people send texts from a locked phone).\n"
                        + "• Google Calendar: Settings → Add invitations → \"Only if the sender is known\".\n"
                        + (samsung ? "• Galaxy AI: Settings → Galaxy AI → \"Process data only on device\".\n" : "")
                        + "• ChatGPT / Copilot / Perplexity / Meta AI: turn off Memory, disconnect Gmail/Drive/Calendar connectors you "
                        + "don't use, never press \"share\" on a private chat.\n"
                        + "• WhatsApp: in sensitive chats, chat info → Advanced chat privacy → on (blocks Meta AI in that chat).\n"
                        + "• Give screen or notification access to at most ONE AI, and never ask an AI to summarize emails or pages "
                        + "from strangers while it's connected to your accounts.",
                "Open Gemini", () -> goFirst(getPackageManager().getLaunchIntentForPackage("com.google.android.apps.bard") == null
                        ? new Intent(Settings.ACTION_SETTINGS) : getPackageManager().getLaunchIntentForPackage("com.google.android.apps.bard")));

        step("el_pc", "11. Do a Phone + PC deep scan once a month",
                "The PC deep scan reads Android's own system records, the method researchers used to catch Pegasus. Once a month, "
                        + "and any time something feels off.",
                "Set up the PC scan", () -> startActivity(new Intent(this, PcSetupActivity.class)));

        step("el_reset", "If you're sure you were hacked",
                "1. Use a different, clean device to change your email, Apple/Google and bank passwords first.\n2. Back up only "
                        + "photos and contacts (not apps).\n3. Factory reset: "
                        + (samsung ? "Settings → General management → Reset → Factory data reset.\n"
                                   : "Settings → System → Reset options → Erase all data (factory reset).\n")
                        + "4. Set it up as new; don't restore an app backup.\n5. If you're in danger, contact Access Now's free "
                        + "Digital Security Helpline (accessnow.org/help) or, in the US, the National DV Hotline 1-800-799-7233. "
                        + "They help people targeted by spyware for free.",
                null, null);
    }

    private void passwordCard() {
        LinearLayout c = card(0);
        c.addView(text("Has your password leaked?", 16, true));
        c.addView(text("Type a password to see if it's in a known data breach. It never leaves your phone: only the first "
                + "5 characters of a scrambled fingerprint of it are sent to the free Pwned Passwords service.", 13, false));
        EditText pw = new EditText(this);
        pw.setHint("Password to check");
        pw.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        c.addView(pw);
        TextView res = text("", 14, true);
        c.addView(button("Check password", () -> {
            String p = pw.getText().toString();
            if (p.isEmpty()) return;
            res.setText("Checking…");
            Handler ui = new Handler(Looper.getMainLooper());
            new Thread(() -> {
                String msg;
                try {
                    int n = PasswordCheck.timesLeaked(p);
                    msg = n > 0 ? "⚠ Leaked " + String.format("%,d", n) + " times. Criminals have this password in their lists. "
                            + "Stop using it everywhere and change it now, starting with your email."
                            : "✓ Not found in any known breach. Still use a different password for every account.";
                } catch (Exception e) {
                    msg = "Couldn't check. Are you online?";
                }
                String m = msg;
                ui.post(() -> { res.setText(m); pw.setText(""); });
            }).start();
        }));
        c.addView(res);
        content.addView(c);
    }
}
