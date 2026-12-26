package com.okie.pegasaurus;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/**
 * SIM & phone-number lock-down. Guides the person through every step and opens the right screen,
 * but never changes the SIM itself, so the phone can't get locked out by mistake.
 */
public class SimActivity extends Activity {
    private LinearLayout content;
    private boolean dark;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        dark = (getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        ScrollView sv = new ScrollView(this);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(14), dp(10), dp(14), dp(40));
        sv.addView(content);
        setContentView(sv);
        Safety.apply(this);
        android.widget.Button exitBtn = new android.widget.Button(this);
        exitBtn.setText("✕ Quick exit");
        exitBtn.setAllCaps(false);
        exitBtn.setTextColor(0xFFFFFFFF);
        exitBtn.setBackgroundColor(0xFFB71C1C);
        exitBtn.setOnClickListener(x -> Safety.quickExit(this));
        content.addView(exitBtn);
        if (!SimGuard.hasPhonePermission(this))
            requestPermissions(new String[]{"android.permission.READ_PHONE_STATE"}, 1);
        build();
    }

    private void build() {
        TextView h = text("SIM & phone-number lock-down", 22, true);
        content.addView(h);
        content.addView(text("Criminals take over phone numbers to get your texts, calls and bank codes. They forward your calls, "
                + "or talk your carrier into moving your number to their SIM (a \"SIM swap\"). Modern SIM cards are practically "
                + "impossible to copy (\"clone\"), so the SIM swap is the real danger. Do these 6 steps once. Tick each one off.", 14, false));

        step("1", "Check for call forwarding",
                "Opens your dialer with *#21#. Press call. The answer says \"not forwarded\" or shows a number. If it shows a "
                        + "number you don't know, do step 2.",
                "Check now (*#21#)", () -> go(SimGuard.dial("*#21#")));

        step("2", "Turn off forwarding to other numbers",
                "Opens your dialer with ##21#. Press call. This only stops \"forward every call\". Your voicemail keeps working.\n\n"
                        + "Deleting the app does NOT turn forwarding off: if an app you removed set it up, dial ##002# or check "
                        + "with your carrier. (##002# clears every kind of forwarding, so you may need to set voicemail up again.)",
                "Turn it off (##21#)", () -> go(SimGuard.dial("##21#")));

        step("3", "Lock your SIM with a PIN",
                "Then nobody can put your SIM in another phone and use your number. You'll type the PIN only when the phone restarts.\n\n"
                        + "Before you start: find your SIM's starting PIN on the card your SIM came on or your carrier's website "
                        + "(often 1234 or 0000).\n⚠ Three wrong tries locks the SIM until you get a PUK code from your carrier. "
                        + "Don't guess. If you're not sure, call your carrier first.",
                "Open SIM lock", this::simLock);

        step("4", "Lock your number with your carrier (stops SIM swaps)",
                "This is the most important step. It stops anyone, even with your name and birthday, from moving your number "
                        + "to their SIM or another carrier.",
                "Show me how for my carrier", this::carrierLock);

        step("5", "Know the warning signs of a SIM swap",
                "• Your phone suddenly shows \"No service\", \"SOS only\" or \"Emergency calls only\" where it normally works\n"
                        + "• Texts and calls stop arriving, or friends say you're not answering\n"
                        + "• You get a text or email about a SIM change, eSIM transfer or new device you didn't ask for\n"
                        + "• You can't log in to your email or bank\n\n"
                        + "If this happens: call your carrier immediately from another phone, then change your email password "
                        + "first and your bank passwords next. Pegasaurus checks for the first two signs on every scan.",
                null, null);

        step("6", "Make sure your texts aren't copied to another device",
                "These can copy your messages to someone else's computer without any app on your phone. Open each one and "
                        + "remove any device you don't recognize:\n"
                        + "• Google Messages → your profile picture → Device pairing\n"
                        + "• WhatsApp → ⋮ → Linked devices (also Telegram, Signal: Settings → Devices)\n"
                        + "• Settings → Connected devices → Link to Windows, and \"Call & text on other devices\"\n"
                        + "• Google account → Security → Your devices; Samsung account → Devices\n"
                        + "• Change the passwords of any account where you remove a device you don't recognize",
                "Open Connected devices", () -> go(new Intent(Settings.ACTION_BLUETOOTH_SETTINGS)));

        TextView foot = text("Pegasaurus never changes your SIM itself, so it can't lock you out. Every step above opens "
                + "the right screen and you stay in control.", 12, false);
        foot.setPadding(0, dp(12), 0, 0);
        content.addView(foot);
    }

    private void simLock() {
        String[][] screens = {
                {"com.android.settings", "com.android.settings.Settings$IccLockSettingsActivity"},
                {"com.android.settings", "com.android.settings.IccLockSettings"},
        };
        for (String[] s : screens) {
            try { startActivity(new Intent().setClassName(s[0], s[1])); return; } catch (Exception ignored) { }
        }
        Toast.makeText(this, "Go to: Security and privacy → More security settings → Set up SIM card lock", Toast.LENGTH_LONG).show();
        go(new Intent(Settings.ACTION_SECURITY_SETTINGS));
    }

    private void carrierLock() {
        new AlertDialog.Builder(this).setTitle("Lock your number")
                .setMessage("Do this in your carrier's app, on their website, or by calling them (dial 611 in the US). "
                        + "Ask for each of these by name:\n\n"
                        + "T-Mobile / Metro: \"SIM Protection\" and \"Port Out Protection\" (T-Life app or My T-Mobile → Account "
                        + "→ Privacy & security)\n\n"
                        + "Verizon / Visible: \"Number Lock\" and \"SIM Protection\" (My Verizon → Account → Security)\n\n"
                        + "AT&T / Cricket: \"Wireless Account Lock\" and an account passcode (myAT&T → Profile → Sign-in info / Security)\n\n"
                        + "Any other carrier: ask for a port-out PIN, a SIM-change lock, and a passcode that must be given "
                        + "before any change to your account.\n\n"
                        + "Also: never read a verification code to someone who calls you, even if they say they're your carrier.")
                .setPositiveButton("Got it", null).show();
    }

    // ------------------------------------------------------------- tiny UI kit

    private void step(String n, String title, String body, String button, Runnable action) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(12));
        bg.setColor(dark ? 0xFF263238 : 0xFFECEFF1);
        card.setBackground(bg);
        CheckBox done = new CheckBox(this);
        done.setText("Step " + n + ": " + title);
        done.setTextSize(16);
        done.setTypeface(Typeface.DEFAULT_BOLD);
        done.setChecked(Prefs.checked(this, "sim_" + n));
        done.setOnCheckedChangeListener((cb, v) -> Prefs.setChecked(this, "sim_" + n, v));
        card.addView(done);
        card.addView(text(body, 14, false));
        if (button != null) {
            Button bt = new Button(this);
            bt.setText(button);
            bt.setAllCaps(false);
            bt.setOnClickListener(x -> action.run());
            card.addView(bt);
        }
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(10), 0, 0);
        content.addView(card, lp);
    }

    private TextView text(String s, int size, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(dark ? Color.WHITE : 0xFF212121);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, dp(4), 0, dp(4));
        return t;
    }

    private void go(Intent i) {
        try { startActivity(i); } catch (Exception e) { Toast.makeText(this, "Couldn't open that screen", Toast.LENGTH_SHORT).show(); }
    }

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }

    @Override
    protected void onResume() { super.onResume(); Safety.apply(this); Safety.watchRecording(this, true); }

    @Override
    protected void onPause() { Safety.watchRecording(this, false); super.onPause(); }
}
