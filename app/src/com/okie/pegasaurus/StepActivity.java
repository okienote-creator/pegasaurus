package com.okie.pegasaurus;

import android.app.Activity;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/** Shared look for the tool screens: a scrolling column of rounded cards. */
abstract class StepActivity extends Activity {
    LinearLayout content;
    boolean dark;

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
        Button exit = button("✕ Quick exit", () -> Safety.quickExit(this));
        exit.setTextColor(Color.WHITE);
        exit.setBackgroundColor(0xFFB71C1C);
        content.addView(exit);
    }

    @Override
    protected void onPause() {
        Safety.watchRecording(this, false);
        super.onPause();
    }

    @Override
    protected void onResume() {
        super.onResume();
        Safety.apply(this);
        Safety.watchRecording(this, true);   // picks up a privacy-screen change made on another screen
    }

    LinearLayout card(int color) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(12));
        bg.setColor(color != 0 ? color : (dark ? 0xFF263238 : 0xFFECEFF1));
        card.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.setMargins(0, dp(10), 0, 0);
        card.setLayoutParams(lp);
        return card;
    }

    /** A step card with a tick box that's remembered (key), body text and an optional button. */
    LinearLayout step(String key, String title, String body, String button, Runnable action) {
        LinearLayout card = card(0);
        if (key != null) {
            CheckBox done = new CheckBox(this);
            done.setText(title);
            done.setTextSize(16);
            done.setTypeface(Typeface.DEFAULT_BOLD);
            done.setChecked(Prefs.checked(this, key));
            done.setOnCheckedChangeListener((cb, v) -> Prefs.setChecked(this, key, v));
            card.addView(done);
        } else {
            card.addView(text(title, 16, true));
        }
        card.addView(text(body, 14, false));
        if (button != null) card.addView(button(button, action));
        content.addView(card);
        return card;
    }

    Button button(String label, Runnable action) {
        Button bt = new Button(this);
        bt.setText(label);
        bt.setAllCaps(false);
        bt.setOnClickListener(x -> action.run());
        return bt;
    }

    TextView text(String s, int size, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(dark ? Color.WHITE : 0xFF212121);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, dp(4), 0, dp(4));
        return t;
    }

    TextView white(String s, int size, boolean bold) {
        TextView t = text(s, size, bold);
        t.setTextColor(Color.WHITE);
        return t;
    }

    void go(Intent i) {
        try { startActivity(i); } catch (Exception e) { toast("Couldn't open that screen on this phone"); }
    }

    /** Tries each settings screen in turn (phone makers name them differently). */
    void goFirst(Intent... options) {
        for (Intent i : options) {
            try { startActivity(i); return; } catch (Exception ignored) { }
        }
        toast("Couldn't open that screen on this phone");
    }

    void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }

    int dp(int v) { return (int) (v * getResources().getDisplayMetrics().density + 0.5f); }
}
