package com.okie.pegasaurus;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.CheckBox;
import android.widget.LinearLayout;

/**
 * Safety plan, written with what survivor advocates (Coalition Against Stalkerware, NNEDV Safety Net, Refuge) tell people:
 * removing stalkerware can tip off the person watching, so plan first, keep evidence, and check the accounts too.
 */
public class SafetyActivity extends StepActivity {
    void web(String u) { go(new Intent(Intent.ACTION_VIEW, Uri.parse(u))); }
    void call(String n) { go(new Intent(Intent.ACTION_DIAL, Uri.parse("tel:" + Uri.encode(n)))); }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        content.addView(text("Safety plan", 22, true));
        content.addView(text("If someone you know may be watching your phone, you are not alone and it is not your fault. "
                + "Pegasaurus can say \"no known stalkerware found\", but no app can promise a phone is 100% clean, so trust your gut too.", 14, false));

        LinearLayout priv = card(0);
        priv.addView(text("Keep this app private", 16, true));
        CheckBox shot = new CheckBox(this);
        shot.setText("Block screenshots and screen recording of Pegasaurus (stops spy apps that record your screen)");
        shot.setChecked(Prefs.privacyScreen(this));
        shot.setOnCheckedChangeListener((v, on) -> { Prefs.setPrivacyScreen(this, on); Safety.apply(this); });
        priv.addView(shot);
        CheckBox dis = new CheckBox(this);
        dis.setText("Disguise the icon as \"Notes\" (the app still works the same; your launcher may take a minute to update)");
        dis.setChecked(Prefs.disguised(this));
        dis.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(android.widget.CompoundButton v, boolean on) {
                if (!Safety.setDisguised(SafetyActivity.this, on)) {
                    toast("Couldn't change the icon on this phone");
                    v.setOnCheckedChangeListener(null); v.setChecked(!on); v.setOnCheckedChangeListener(this);
                }
            }
        });
        priv.addView(dis);
        priv.addView(text("While disguised, alerts say only \"Reminder\". Android still shows the real app name in the alert's "
                + "header and in Settings → Apps, so for full cover also turn off this app's notifications.", 13, false));
        priv.addView(text("Tip: the \"Quick exit\" button at the top of every screen jumps straight to your home screen and "
                + "clears Pegasaurus from recent apps.", 13, false));
        content.addView(priv);

        step("sp_plan", "1. Plan before you remove anything",
                "Removing a spy app can alert the person who installed it, and some people react badly. If you feel unsafe, talk to "
                        + "an advocate first (numbers below). It can be safer to leave the app for now, use a different phone they "
                        + "don't know about for private talks, and remove it when you're ready.", null, null);
        step("sp_evidence", "2. Keep evidence",
                "Before removing: in Pegasaurus tap \"Save report\". Screenshot what you find (if the privacy screen above is on, "
                        + "turn it off for a moment). Write down dates of things that felt wrong. Police and courts can use this.", null, null);
        step("sp_accounts", "3. Check the accounts, not just the phone",
                "Many people are tracked without any spy app, through shared accounts:\n"
                        + "• Google: Maps → profile → Location sharing; myaccount.google.com → Security → Your devices; Family Link.\n"
                        + "• Samsung: Settings → your name → Devices, and SmartThings Find.\n"
                        + "• Apple ID / iCloud if you ever had an iPhone: Find My, shared albums.\n"
                        + "• Phone carrier: family plan owner can often see your location and call log.\n"
                        + "• Car apps, smart speakers, cameras, doorbells, shared Netflix/Spotify (shows where you log in).\n"
                        + "• Change passwords from a device they never touched, and turn on 2-step verification.",
                "Open Google security", () -> web("https://myaccount.google.com/security-checkup"));
        step("sp_trackers", "4. Check for physical trackers",
                "AirTags, Tiles and SmartTags can be hidden in bags and cars. Use \"Find trackers\" on the main screen.", null, null);
        step("sp_scams", "5. Watch for the second scam",
                "• Anyone who CHARGES to \"hack back\", trace the hacker or recover your accounts is a scam. Real help below is free.\n"
                        + "• If your mobile data suddenly dies and then a text, call or app tells you to install an \"update\" or a "
                        + "carrier app, don't. Real updates only come from Settings → Software update.\n"
                        + "• If someone on the phone is telling you to turn on settings, install an app or read out a code: hang up.",
                null, null);

        content.addView(text("Free, confidential help", 18, true));
        String[][] lines = {
                {"USA: National Domestic Violence Hotline", "18007997233", "Or text START to 88788"},
                {"UK: Refuge 24h helpline", "08082000247", null},
                {"UK: National Stalking Helpline", "08088020300", null},
                {"Australia: 1800RESPECT", "1800737732", null},
                {"Canada: ShelterSafe directory", null, "https://www.sheltersafe.ca"},
                {"Germany: Gewalt gegen Frauen", "116016", null},
                {"France: Violences Femmes Info", "3919", null},
                {"Spain: 016", "016", null},
                {"Anywhere: Access Now Digital Security Helpline (24/7, free, many languages)", null, "mailto:help@accessnow.org"},
                {"Anywhere: Coalition Against Stalkerware", null, "https://stopstalkerware.org/information-for-survivors/"},
        };
        for (String[] l : lines) {
            LinearLayout c = card(0);
            c.addView(text(l[0], 15, true));
            if (l[1] != null) c.addView(button("Call " + l[1], () -> call(l[1])));
            if (l[2] != null && l[2].startsWith("Or")) c.addView(text(l[2], 13, false));
            else if (l[2] != null) c.addView(button("Open", () -> web(l[2])));
            content.addView(c);
        }
        content.addView(text("Calls to these numbers may show in your call log and carrier bill. If someone checks those, "
                + "use a friend's phone or a public phone, or delete the call from your log afterwards.", 13, false));
    }
}
