package com.okie.pegasaurus;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/** Plain-words, step-by-step PC setup: developer mode, USB or wireless debugging, the PC side, the first run. */
public class PcSetupActivity extends Activity {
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
        quickExitBtn = exitBtn;
    }

    private android.widget.Button quickExitBtn;

    @Override
    protected void onPause() { Safety.watchRecording(this, false); super.onPause(); }

    @Override
    protected void onResume() {
        super.onResume();
        Safety.watchRecording(this, true);
        content.removeAllViews();   // rebuild so the ✓ marks update when they come back from Settings
        Safety.apply(this);
        content.addView(quickExitBtn);
        build();
    }

    private boolean on(String key) {
        try { return Settings.Global.getInt(getContentResolver(), key, 0) == 1; } catch (Exception e) { return false; }
    }

    private void build() {
        boolean dev = on(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED), usb = on(Settings.Global.ADB_ENABLED),
                wifi = on("adb_wifi_enabled");
        boolean samsung = Build.MANUFACTURER.equalsIgnoreCase("samsung");

        content.addView(text("Set up the PC scan", 22, true));
        TextView easy = text("It's simple: about 2 minutes, one time. You're just flipping two switches that come with every "
                + "Android phone. It's not hacking, it doesn't void your warranty, and you can turn it all back off when you're "
                + "done.", 15, false);
        content.addView(easy);

        step("1", "Turn on Developer mode", dev,
                (samsung
                        ? "Settings → About phone → Software information → tap \"Build number\" 7 times fast."
                        : "Settings → About phone → tap \"Build number\" 7 times fast. (On Pixel and some phones it's under "
                          + "About phone; on Xiaomi tap \"MIUI/OS version\".)")
                        + " Enter your screen PIN if asked. You'll see \"Developer mode has been turned on.\" That's it.",
                "Open About phone", () -> go(new Intent(Settings.ACTION_DEVICE_INFO_SETTINGS)));

        step("2", "Turn on USB debugging", usb,
                "Go to Settings → Developer options (now at the very bottom of Settings"
                        + (samsung ? "" : ", or in System") + ") → switch on \"USB debugging\" → tap OK.",
                "Open Developer options", () -> go(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));

        step("3", "Get the PC ready (one time)", false,
                "On a Windows, Mac or Linux computer:\n"
                        + "• Install Python (free) from python.org. On Windows, tick \"Add Python to PATH\" on the first screen.\n"
                        + "• Put pegasaurus.py and Pegasaurus-2.0.apk in one folder.\n"
                        + "Pegasaurus downloads everything else it needs by itself.",
                null, null);

        step("4", "Plug in and run it", false,
                "Plug the phone into the computer with a USB cable. In that folder, open a terminal (Windows: click the "
                        + "address bar, type cmd, press Enter) and run:\n\n    python pegasaurus.py --everything"
                        + (Prefs.autoRemove(this) ? " --auto-remove" : "") + "\n\n"
                        + "Your phone will ask \"Allow USB debugging?\". Tick \"Always allow from this computer\" and tap Allow. "
                        + "If nothing happens, pull down the notification bar, tap the USB notice and pick \"File transfer\".",
                "Copy the command", () -> {
                    String cmd = "python pegasaurus.py --everything" + (Prefs.autoRemove(this) ? " --auto-remove" : "");
                    ((ClipboardManager) getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("cmd", cmd));
                    Toast.makeText(this, "Copied", Toast.LENGTH_SHORT).show();
                });

        if (Build.VERSION.SDK_INT >= 30) {
            step("No cable?", "Use Wireless debugging instead", wifi,
                    "Phone and computer must be on the same Wi-Fi.\n"
                            + "1. Developer options → turn on \"Wireless debugging\" → tap the words \"Wireless debugging\".\n"
                            + "2. Tap \"Pair device with pairing code\". You'll see an IP address & port and a 6-digit code.\n"
                            + "3. On the computer run:  python pegasaurus.py --wireless --everything\n"
                            + "   and type in what the phone shows. It asks for the pairing numbers first, then the IP "
                            + "address & port shown on the main Wireless debugging screen.",
                    "Open Developer options", () -> go(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
        }

        step("5", "When you're done: switch it back off", false,
                "Developer options → turn off USB debugging (and Wireless debugging). Leaving them off is safer. "
                        + "Turn them back on next time you want a PC scan; Developer mode stays unlocked, so it's one switch.",
                "Open Developer options", () -> go(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
    }

    private void step(String n, String title, boolean done, String body, String button, Runnable action) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(12));
        bg.setColor(done ? (dark ? 0xFF1B5E20 : 0xFFC8E6C9) : (dark ? 0xFF263238 : 0xFFECEFF1));
        card.setBackground(bg);
        card.addView(text((done ? "✓ " : "") + (n.matches("\\d+") ? "Step " + n : n) + ": " + title + (done ? " (done)" : ""), 16, true));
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
        t.setTextIsSelectable(!bold);
        t.setPadding(0, dp(4), 0, dp(4));
        return t;
    }

    private void go(Intent i) {
        try { startActivity(i); } catch (Exception e) {
            Toast.makeText(this, "Open Settings and follow the steps above", Toast.LENGTH_LONG).show();
            try { startActivity(new Intent(Settings.ACTION_SETTINGS)); } catch (Exception ignored) { }
        }
    }

    private int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }
}
