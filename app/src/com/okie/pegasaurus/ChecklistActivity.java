package com.okie.pegasaurus;

import android.app.Activity;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/** What no app can check: accounts, location sharing and protected settings. Ticks are saved on the phone only. */
public class ChecklistActivity extends Activity {
    private boolean dark;
    private int done, total;
    private TextView progress;

    static final class Item {
        final String id, title, why, button;
        final Intent open;
        Item(String id, String title, String why, String button, Intent open) {
            this.id = id; this.title = title; this.why = why; this.button = button; this.open = open;
        }
    }

    static final class Section {
        final String title, intro;
        final Item[] items;
        Section(String title, String intro, Item... items) { this.title = title; this.intro = intro; this.items = items; }
    }

    static Intent s(String action) { return Scanner.settings(action); }
    static Intent w(String url) { return Scanner.web(url); }

    static final Section[] SECTIONS = {
            new Section("1. Lock down your Google account",
                    "Someone logged into your Google account can see your location, photos, email and backups without ever "
                            + "touching your phone. Do these from a device you trust.",
                    new Item("g_checkup", "Run Google's Security Checkup", "Google's own walk-through of the steps below.",
                            "Open Security Checkup", w("https://myaccount.google.com/security-checkup")),
                    new Item("g_devices", "Sign out devices you don't recognize",
                            "Check which devices are on your account and whether you share any of them with someone.",
                            "Open your devices", w("https://myaccount.google.com/device-activity")),
                    new Item("g_password", "Change your Google password",
                            "Use a new password you've never used anywhere else and that nobody could guess. Do this AFTER "
                                    + "signing out unknown devices.", "Change password",
                            w("https://myaccount.google.com/signinoptions/password")),
                    new Item("g_2sv", "Turn on 2-Step Verification or a passkey",
                            "Even if someone learns your password, they can't get in without your phone.",
                            "Open 2-Step Verification", w("https://myaccount.google.com/signinoptions/two-step-verification")),
                    new Item("g_recovery", "Check your recovery phone number and email",
                            "If someone added their own number or email here, they can take your account back any time they want.",
                            "Open security", w("https://myaccount.google.com/security")),
                    new Item("g_apps", "Remove apps connected to your account",
                            "Third-party apps with access to your Google account can read mail, contacts or location.",
                            "Open connections", w("https://myaccount.google.com/connections")),
                    new Item("g_family", "Google Family Link / Family group",
                            "If someone added you to a family group or Family Link, they may be able to see your location and apps.",
                            "Open family group", w("https://myaccount.google.com/family/details")),
                    new Item("s_account", "Check your Samsung account devices",
                            "A Samsung account can locate, lock and back up this phone. Remove devices you don't know and "
                                    + "change its password too.", "Open Samsung account", w("https://account.samsung.com/membership/contents/devices"))),
            new Section("2. Check who can see where you are", null,
                    new Item("maps", "Google Maps location sharing",
                            "Open Google Maps → tap your profile picture → Location sharing. Stop sharing with anyone you didn't choose.",
                            "Open Google Maps", w("https://www.google.com/maps")),
                    new Item("findhub", "Google Find Hub (Find My Device) and Samsung SmartThings Find",
                            "Anyone signed into your account here can see where the phone is. Make sure that's only you.",
                            "Open Find Hub", w("https://www.google.com/android/find")),
                    new Item("otherloc", "Other apps that share location",
                            "Life360, Snapchat Map, Instagram, WhatsApp live location. Open each one you have and turn off "
                                    + "location sharing you didn't set up.", null, null),
                    new Item("trackers", "Scan for hidden trackers (AirTags, Tiles)",
                            "Android can find unknown trackers traveling with you: Settings → Safety & emergency → Unknown "
                                    + "tracker alerts → Scan now.", "Open Settings", s(Settings.ACTION_SETTINGS))),
            new Section("3. Phone settings Android won't let an app read",
                    "Open each list and make sure you recognize every app in it.",
                    new Item("playprotect", "Google Play Protect is ON",
                            "Play Store → profile picture → Play Protect → Settings → Scan apps with Play Protect: on. Then tap Scan.",
                            "Open Play Protect", Scanner.playProtect()),
                    new Item("admins", "Device admin apps",
                            "Settings → Security (or Security & privacy) → More → Device admin apps. Only Find My Device "
                                    + "should normally be there.", "Open security settings", s(Settings.ACTION_SECURITY_SETTINGS)),
                    new Item("usage", "Usage access", "Apps here can see which apps you use and when. Stalkerware almost always asks for this.",
                            "Open usage access", s(Settings.ACTION_USAGE_ACCESS_SETTINGS)),
                    new Item("unknown", "Install unknown apps",
                            "Apps here can install other apps. Turn it off for everything you don't actively need.",
                            "Install unknown apps", s(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES)),
                    new Item("overlay", "Display over other apps",
                            "Apps here can draw on top of your screen, which can be used to fake login pages.",
                            "Display over other apps", s(Settings.ACTION_MANAGE_OVERLAY_PERMISSION)),
                    new Item("2g", "Turn off 2G",
                            "Fake cell towers force phones onto old 2G to listen in. Settings → Connections → Mobile networks "
                                    + "(or Network & internet → SIMs) → Allow 2G: off, where your phone offers it.",
                            "Open network settings", s(Settings.ACTION_WIRELESS_SETTINGS)),
                    new Item("simpin", "Protect your phone number",
                            "Call your carrier and ask for a port-out / number-transfer PIN so nobody can steal your number to "
                                    + "get your login codes.", null, null)),
            new Section("4. Max protection against advanced attacks",
                    "These make you a much harder target, even for expensive government-grade spyware.",
                    new Item("updates", "Install every update right away",
                            "Updates seal the secret holes that spyware like Pegasus uses. This is the single most important thing.",
                            "Check for updates", s(Settings.ACTION_SETTINGS)),
                    new Item("restart", "Restart your phone at least once a week (daily is better)",
                            "Some advanced spyware can't survive a restart, so the attacker has to break in again. The NSA recommends this.",
                            null, null),
                    new Item("lock", "Use a strong screen lock nobody knows",
                            "6+ digit PIN or a password, not your birthday. Don't let anyone watch you type it. Turn off Smart "
                                    + "Lock / trusted devices you didn't set up.", "Set a screen lock",
                            s("android.app.action.SET_NEW_PASSWORD")),
                    new Item("autoblocker", "Samsung Auto Blocker",
                            "On One UI 6 and newer: Settings → Security and privacy → Auto Blocker → on. Blocks apps from "
                                    + "outside the stores, USB commands and malicious images in messages. Turn on “Maximum "
                                    + "restrictions” too if you may be targeted.", "Open security settings",
                            s(Settings.ACTION_SECURITY_SETTINGS)),
                    new Item("aap", "Max protection: Google Advanced Protection Program",
                            "Google's strongest account lock, built for people who may be targeted. Logins need a passkey or "
                                    + "security key, so a stolen password is useless. Free.", "Open Advanced Protection",
                            w("https://landing.google.com/advancedprotection/")),
                    new Item("aandroid", "Turn on Android Advanced Protection (Android 16+)",
                            "Settings → Security & privacy → Advanced Protection. Blocks sideloaded apps, USB data attacks "
                                    + "and 2G, and hardens the browser.", "Open security settings",
                            s(Settings.ACTION_SECURITY_SETTINGS))),
            new Section("5. If you need certainty: start fresh", "This is as close to 100% as it gets for a phone.",
                    new Item("fresh_accounts", "First, secure your accounts (section 1) from a different, trusted device",
                            "Otherwise whoever got in can just get back in after the reset.", null, null),
                    new Item("fresh_backup", "Back up photos and contacts only",
                            "Don't save a full phone backup to restore later. It could bring the spy app back.", null, null),
                    new Item("fresh_reset", "Factory reset the phone",
                            "Settings → General management → Reset → Factory data reset. This removes every app anyone "
                                    + "installed, stalkerware included.", "Open Settings", s(Settings.ACTION_SETTINGS)),
                    new Item("fresh_new", "Set it up as a new phone",
                            "Don't restore from backup. Reinstall your apps one by one from the Play Store, then run Pegasaurus again.",
                            null, null),
                    new Item("fresh_phone", "The real 100%: a new phone plus new passwords",
                            "If you're up against someone with serious resources, a brand-new phone that has never been out "
                                    + "of your hands, with fresh account passwords, is the only true clean slate.", null, null)),
            new Section("6. If someone close to you is doing this",
                    "You're not overreacting. Getting help is smart, and it's free.",
                    new Item("hotline", "US: National Domestic Violence Hotline, 1-800-799-7233",
                            "24/7, confidential, and they help with tech abuse too. If you can, use a phone or computer the "
                                    + "other person has never had access to.", "Open thehotline.org", w("https://www.thehotline.org/")),
                    new Item("cas", "Coalition Against Stalkerware", "Advice for people who think they're being watched, and support services by country.",
                            "Open stopstalkerware.org", w("https://stopstalkerware.org/")),
                    new Item("evidence", "Keep evidence",
                            "Save or screenshot what Pegasaurus finds (Save report) before removing anything. Installing "
                                    + "spyware on someone's phone without consent is a crime in the US and many other countries.",
                            null, null)),
    };

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        ScrollView sv = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(14), dp(10), dp(14), dp(40));
        sv.addView(root);
        setContentView(sv);
        Safety.apply(this);
        android.widget.Button exitBtn = new android.widget.Button(this);
        exitBtn.setText("✕ Quick exit");
        exitBtn.setAllCaps(false);
        exitBtn.setTextColor(0xFFFFFFFF);
        exitBtn.setBackgroundColor(0xFFB71C1C);
        exitBtn.setOnClickListener(x -> Safety.quickExit(this));
        root.addView(exitBtn);

        root.addView(text("A phone scan can't see your online accounts or some protected settings. Work through this list "
                + "once, and again any time you're worried. Your ticks are saved on this phone only.", 14, false));
        progress = text("", 14, true);
        root.addView(progress);
        for (Section sec : SECTIONS) {
            TextView h = text(sec.title, 18, true);
            h.setPadding(0, dp(18), 0, dp(2));
            root.addView(h);
            if (sec.intro != null) root.addView(text(sec.intro, 13, false));
            for (Item it : sec.items) {
                total++;
                if (Prefs.checked(this, it.id)) done++;
                root.addView(itemCard(it));
            }
        }
        updateProgress();
    }

    private void updateProgress() { progress.setText(done + " of " + total + " done"); }

    private LinearLayout itemCard(Item it) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(12), dp(10), dp(12), dp(10));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(12));
        bg.setColor(dark ? 0xFF1E1E1E : 0xFFFFFFFF);
        bg.setStroke(dp(1), dark ? 0xFF333333 : 0xFFE0E0E0);
        c.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(5), 0, dp(5));
        c.setLayoutParams(lp);
        CheckBox cb = new CheckBox(this);
        cb.setText(it.title);
        cb.setTextSize(15);
        cb.setTypeface(Typeface.DEFAULT_BOLD);
        cb.setTextColor(dark ? 0xFFEEEEEE : 0xFF212121);
        cb.setChecked(Prefs.checked(this, it.id));
        cb.setOnCheckedChangeListener((v, on) -> {
            Prefs.setChecked(this, it.id, on);
            done += on ? 1 : -1;
            updateProgress();
        });
        c.addView(cb);
        c.addView(text(it.why, 13, false));
        if (it.button != null && it.open != null) {
            Button bt = new Button(this);
            bt.setText(it.button);
            bt.setAllCaps(false);
            bt.setOnClickListener(v -> {
                try {
                    startActivity(it.open);
                } catch (Exception e) {
                    Toast.makeText(this, "Couldn't open that screen on this phone. Look for it in Settings.", Toast.LENGTH_LONG).show();
                }
            });
            c.addView(bt);
        }
        return c;
    }

    private int dp(int v) { return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()); }

    private TextView text(String s, int sp, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(dark ? 0xFFDDDDDD : 0xFF333333);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, dp(2), 0, dp(2));
        return t;
    }

    @Override
    protected void onResume() { super.onResume(); Safety.apply(this); Safety.watchRecording(this, true); }

    @Override
    protected void onPause() { Safety.watchRecording(this, false); super.onPause(); }
}
