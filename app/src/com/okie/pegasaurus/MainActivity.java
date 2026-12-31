package com.okie.pegasaurus;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

public class MainActivity extends Activity {
    private static ScanResult last;
    private static FileScanner.Result lastFiles;
    private static final int REQ_SAVE = 7, REQ_NOTIF = 8, REQ_FILES = 9, REQ_REMOVE = 10, REQ_PHONE = 11;
    private boolean askedPhone;
    private final java.util.ArrayDeque<String> removeQueue = new java.util.ArrayDeque<>();
    private int removeTotal;
    private boolean filesOnResume, protectOnResume;
    private static String protectReport;
    private boolean askedFiles;
    static final String SAFETY = "Safety first: removing spy software can alert the person who installed it, and they may "
            + "notice it stopped reporting. If that person could hurt you, make a plan before removing anything. Use a safe "
            + "phone or computer to get help (US: National Domestic Violence Hotline, 1-800-799-7233 or thehotline.org; "
            + "anywhere: stopstalkerware.org). Screenshot this finding first if you may want evidence.";

    private final Handler ui = new Handler(Looper.getMainLooper());
    private LinearLayout content;
    private boolean scanning, rescanOnResume;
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
        ScanJob.ensureChannel(this);
        if (last != null) render(last); else scan();
    }

    @Override
    protected void onPause() {
        front = false;
        Safety.watchRecording(this, false);
        super.onPause();
    }

    private boolean genuineChecked, front;

    /** SIM and new-app news is only marked as seen when a finished scan is really on the screen in front of the person. */
    private void simShown() {
        if (front && !scanning && !removing && removeQueue.isEmpty() && last != null) {
            SimGuard.shown(this, last);
            Prefs.setSeen(this, last);
            // Only now has the person really seen the file results: someone who left mid-scan must still get the alert.
            // Older than the background check's last look: that one knows more, so leave its list alone.
            if (lastFiles != null && lastFiles.at >= Prefs.lastFileWalk(this)) WatchJob.seen(this, lastFiles);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        front = true;
        Safety.apply(this);
        Safety.watchRecording(this, true);
        TrackerWatch.rearm(this);
        ScanJob.ensureJobs(this);
        if (!removeQueue.isEmpty() && !scanning && !removing) { rescanOnResume = false; nextRemoval(); return; }
        if (!genuineChecked) {
            genuineChecked = true;
            if (!Genuine.check(this))
                new android.app.AlertDialog.Builder(this)
                        .setTitle("⚠ This is not the real Pegasaurus")
                        .setMessage("This copy was changed and re-packed by someone else. It could be fake or carry spyware. "
                                + "Uninstall it and download Pegasaurus only from the official GitHub page or Google Play.")
                        .setPositiveButton("Uninstall", (d, w) -> startActivity(new android.content.Intent(
                                android.content.Intent.ACTION_DELETE, android.net.Uri.parse("package:" + getPackageName()))))
                        .setNegativeButton("Close", null).show();
        }   // a Bluetooth restart drops the chip's scan; opening the app picks it back up
        if (protectOnResume) { protectOnResume = false; protectAll(); }
        else if (rescanOnResume) { rescanOnResume = false; scan(); }
        else if (filesOnResume) { filesOnResume = false; if (FileScanner.hasAccess(this) && last != null) scanFiles(); }
        // an alert must never open an old "nothing found" screen, and hours-old results give way to a newer background scan
        else if (!scanning && !removing && last != null && (Prefs.alertAt(this) > last.at
                || Prefs.lastScanAt(this) - last.at > 6L * 3_600_000L)) scan(true);
        else simShown();
    }

    // ------------------------------------------------------------- scanning

    private void scan() { scan(false); }

    private static final long FILES_FRESH = 30L * 60_000;

    /**
     * File results belong to the same screen, so a new scan of apps and settings must not make a "spyware file found"
     * card vanish. A recent file check is carried over; an older one (or one from before an alert) is done again.
     */
    private void addFiles(ScanResult r, FileScanner.Progress p) {
        FileScanner.Result fr = lastFiles;
        boolean access = FileScanner.hasAccess(this);
        long now = System.currentTimeMillis();
        boolean fresh = fr != null && now - fr.at < FILES_FRESH && highFiles(fr) == 0 && Prefs.lastFileHigh(this) == 0   // danger: always look again
                && Prefs.alertAt(this) <= fr.at;
        if (access && !fresh && (fr != null || Prefs.lastFileHigh(this) > 0)) {
            try {
                fr = new FileScanner(this, p).run();
                lastFiles = fr;
                Prefs.setLastFileHigh(this, highFiles(fr));
            } catch (Throwable e) {
                r.limits.add("Your files couldn't be checked again just now, so any file results shown are from before.");
            }
        }
        if (fr == null) {
            if (Prefs.lastFileHigh(this) > 0) r.limits.add("An earlier check found dangerous files, but Pegasaurus can't look at "
                    + "your files right now. Turn on file scanning in Settings to see them.");
            return;
        }
        if (!access) r.limits.add("Pegasaurus can't look at your files right now, so the file results are from "
                + Report.when(fr.at) + ". A file you deleted since then may still be listed.");
        for (Finding f : fr.findings) { f.fromFiles = true; r.findings.add(f); }
        r.checked.add("Every file and photo in storage (" + fr.files + " files, " + fr.photos + " photos)");
        Scanner.score(r);
    }

    private static int highFiles(FileScanner.Result fr) {
        int n = 0;
        for (Finding f : fr.findings) if (f.sev == Sev.HIGH) n++;
        return n;
    }

    private void scan(boolean keepReport) {
        if (scanning) return;
        if (!keepReport) protectReport = null;
        scanning = true;
        content.removeAllViews();
        addQuickExit();   // always reachable, even mid-scan
        LinearLayout box = card(0);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        ProgressBar pb = new ProgressBar(this);
        box.addView(pb);
        TextView t = text("Scanning…", 16, true);
        t.setGravity(Gravity.CENTER);
        box.addView(t);
        content.addView(box);
        new Thread(() -> {
            ScanResult r;
            try {
                r = new Scanner(this, msg -> post(() -> t.setText(msg))).run();
                Prefs.saveScan(this, r);
                addFiles(r, msg -> post(() -> t.setText(msg)));
            } catch (Throwable e) {
                post(() -> {
                    scanning = false;
                    t.setText("Scan failed: " + e);
                });
                return;
            }
            post(() -> {
                scanning = false;
                last = r;
                render(r);
                simShown();
            });
        }).start();
    }

    // ------------------------------------------------------------- rendering

    private void addQuickExit() {
        Button exit = button("✕ Quick exit", x -> Safety.quickExit(this));
        exit.setTextColor(Color.WHITE);
        exit.setBackgroundColor(0xFFB71C1C);
        content.addView(exit);
    }

    /** Folded sections the person opened, kept open across re-renders. */
    private static final java.util.Set<String> opened = new java.util.HashSet<>();

    /**
     * Main screen, simplest first: the verdict, ONE big button, then only what needs the person. Tools are big tiles;
     * settings, minor findings and the report are folded away so a beginner never has to scroll past them.
     */
    private void render(ScanResult r) {
        content.removeAllViews();
        addQuickExit();
        tripwireCard();

        // 1. verdict
        LinearLayout v = card(r.verdict.color);
        TextView head = text(r.verdict.headline, 24, true);
        head.setTextColor(Color.WHITE);
        v.addView(head);
        TextView sum = text(r.summary, 15, false);
        sum.setTextColor(Color.WHITE);
        v.addView(sum);
        TextView meta = text("Checked " + Report.when(r.at) + " · " + r.appCount + " apps · score " + r.score + "/100", 12, false);
        meta.setTextColor(0xDDFFFFFF);
        meta.setPadding(0, dp(6), 0, 0);
        v.addView(meta);
        content.addView(v);

        // 2. the choices first (core design: toggles before the button), then the one button
        boolean pcMode = Prefs.pcMode(this);
        LinearLayout mode = row();
        mode.addView(button((pcMode ? "" : "✓ ") + "Phone only", x -> { Prefs.setPcMode(this, false); render(last); }),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        mode.addView(button((pcMode ? "✓ " : "") + "Phone + PC", x -> {
                    Prefs.setPcMode(this, true); opened.add("settings"); render(last); }),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        content.addView(mode);
        content.addView(autoRemoveCard());
        Button big = new Button(this);
        big.setText("🛡  PROTECT ME");
        big.setTextSize(22);
        big.setAllCaps(false);
        big.setTypeface(Typeface.DEFAULT_BOLD);
        big.setTextColor(Color.WHITE);
        big.getBackground().setTint(0xFF1565C0);
        big.setPadding(dp(8), dp(22), dp(8), dp(22));
        big.setOnClickListener(x -> protectAll());
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(-1, -2);
        blp.setMargins(0, dp(8), 0, 0);
        content.addView(big, blp);
        TextView bh = text("One tap: checks every app, file and setting, and fixes what it safely can.", 13, false);
        bh.setGravity(Gravity.CENTER);
        bh.setPadding(0, dp(4), 0, dp(6));
        content.addView(bh);
        if (protectReport != null) {
            LinearLayout pc = card(0xFF2E7D32);
            TextView pt = text("Protect me finished", 17, true);
            pt.setTextColor(Color.WHITE);
            pc.addView(pt);
            TextView pr = text(protectReport, 14, false);
            pr.setTextColor(Color.WHITE);
            pc.addView(pr);
            content.addView(pc);
        }

        // 3. danger first
        if (r.verdict == Model.Verdict.THREAT) {
            LinearLayout s = card(0xFF4E342E);
            TextView st = text("Before you remove it", 17, true);
            st.setTextColor(Color.WHITE);
            s.addView(st);
            TextView sb = text(SAFETY, 14, false);
            sb.setTextColor(Color.WHITE);
            s.addView(sb);
            LinearLayout sr = row();
            sr.addView(button("Open stopstalkerware.org", x -> open(Scanner.web("https://stopstalkerware.org/"))));
            sr.addView(button("Open thehotline.org", x -> open(Scanner.web("https://www.thehotline.org/"))));
            s.addView(scrollRow(sr));
            LinearLayout ev = row();
            ev.addView(button("Save report (evidence)", x -> save()));
            ev.addView(button("Share report", x -> share(r)));
            s.addView(scrollRow(ev));
            content.addView(s);
        }
        org.json.JSONObject pcr = PcResult.load(this);
        String pcs = pcr == null ? "" : pcr.optString("status");
        String pcAt = pcr == null ? "" : pcr.optString("at");
        android.content.SharedPreferences sp = getSharedPreferences("pegasaurus", MODE_PRIVATE);
        // the PC scan's result must never hide behind a fold. Only results that arrived from adb are trusted here: an
        // old Downloads file ("legacy") could have been written by any app, so it stays in Settings with its warning.
        boolean pcAlert = pcr != null && !pcr.optBoolean("legacy") && ("bad".equals(pcs) || "warn".equals(pcs))
                && !pcAt.equals(sp.getString("pc_seen_at", null));
        if (pcAlert) {
            String pv0 = pcr.optString("verdict");
            LinearLayout pa = card("bad".equals(pcs) ? 0xFFC62828 : 0xFFEF6C00);
            TextView pt = text("bad".equals(pcs) ? "Your PC scan found something serious"
                    : pv0.startsWith("Pegasaurus couldn't fully check") ? "Your PC scan couldn't fully check"
                    : "Your PC scan has things to check", 17, true);
            pt.setTextColor(Color.WHITE);
            pa.addView(pt);
            TextView pv = text(pcAt + " · " + pv0, 14, false);
            pv.setTextColor(Color.WHITE);
            pa.addView(pv);
            org.json.JSONArray fs = pcr.optJSONArray("findings");
            if (fs != null) for (int i = 0; i < Math.min(fs.length(), 10); i++) {
                org.json.JSONObject f = fs.optJSONObject(i);
                if (f == null) continue;
                TextView ft = text(("bad".equals(f.optString("status")) ? "‼ " : "! ") + f.optString("title") + ": "
                        + f.optString("plain"), 13, false);
                ft.setTextColor(Color.WHITE);
                pa.addView(ft);
            }
            pa.addView(text("Some of these may already be fixed: the PC fixes settings after it sends this.", 12, false));
            ((TextView) pa.getChildAt(pa.getChildCount() - 1)).setTextColor(Color.WHITE);
            LinearLayout pb = row();
            pb.addView(button("See everything", x -> { opened.add("settings"); render(last); }));
            pb.addView(button("Got it", x -> { sp.edit().putString("pc_seen_at", pcAt).apply(); render(last); }));
            pa.addView(scrollRow(pb));
            content.addView(pa);
        }

        // 4. only what needs the person
        int needs = pcAlert ? 1 : 0;
        for (Finding f : r.findings) if (f.sev == Sev.HIGH || f.sev == Sev.MEDIUM) needs++;
        if (needs == 0) {
            LinearLayout ok = card(-1);
            ok.addView(text("✓ Nothing needs you right now", 17, true));
            ok.addView(text("Tap PROTECT ME any time, or let always-on protection keep watch.", 13, false));
            content.addView(ok);
        }
        section(r, Sev.HIGH, "DO THIS NOW");
        section(r, Sev.MEDIUM, "PLEASE CHECK");

        // 5. tools as big tiles
        content.addView(label("TOOLS"));
        tiles(new String[]{"📡", "Find hidden trackers", "🔗", "Is this link safe?", "💜", "Safety plan",
                        "📶", "SIM & number lock"},
                new Runnable[]{() -> startActivity(new Intent(this, TrackerActivity.class)),
                        () -> startActivity(new Intent(this, LinkCheckActivity.class)),
                        () -> startActivity(new Intent(this, SafetyActivity.class)),
                        () -> startActivity(new Intent(this, SimActivity.class))});

        // 6. everything else, folded
        fold("tools", "More tools", "Email check, zero-click shields, elite mode, checklist", () -> {
            Map<String, String> safe = Fixer.safeFixesIn(r);
            if (Prefs.pcMode(this)) safe.remove(Fixer.ADB_WIFI_OFF);   // the PC scan needs wireless debugging
            boolean fixAll = Fixer.canFix(this) && !safe.isEmpty();
            tiles(new String[]{"✉", "Check my email", "⚡", "Zero-click shields", "🛡", "Elite protection",
                            "✅", "Checklist", "🔄", "Scan again", "🛠", fixAll ? "Fix all (" + safe.size() + ")" : Fixer.canFix(this) ? "Save report" : "Turn on Fix it for me"},
                    new Runnable[]{() -> startActivity(new Intent(this, MailActivity.class)),
                            () -> startActivity(new Intent(this, ZeroClickActivity.class)),
                            () -> startActivity(new Intent(this, EliteActivity.class)),
                            () -> startActivity(new Intent(this, ChecklistActivity.class)),
                            this::scan,
                            () -> { if (fixAll) fixAll(safe); else if (Fixer.canFix(this)) save();
                                    else { opened.add("settings"); render(last); } }});
        });
        fold("settings", "Settings", (Fixer.canFix(this) ? "Fix it for me: on" : "Fix it for me: off")
                + " · Auto remove: " + (Prefs.autoRemove(this) ? "on" : "off")
                + " · " + (Prefs.pcMode(this) ? "Phone + PC" : "Phone only"), () -> {
            content.addView(modeCard());
            fixItForMeCard();
            fileScanCard();
            backgroundCard();
        });
        int minor = 0;
        for (Finding f : r.findings) if (f.sev == Sev.LOW || f.sev == Sev.INFO) minor++;
        if (minor > 0) fold("minor", "Other things the scan noticed (" + minor + ")", "Nothing urgent. For your review.", () -> {
            section(r, Sev.LOW, "FOR YOUR REVIEW");
            section(r, Sev.INFO, "FOR YOUR INFORMATION");
        });
        fold("report", "Report, history and undo", "Share or save the report, undo a change, see past scans", () -> {
            LinearLayout tools = row();
            tools.addView(button("Share report", x -> share(r)));
            tools.addView(button("Save report", x -> save()));
            tools.addView(button("Update threat list", x -> updateThreats()));
            content.addView(scrollRow(tools));
            TextView tl = text(r.threatListInfo, 13, false);
            tl.setPadding(dp(4), 0, dp(4), dp(8));
            content.addView(tl);
            undoCard();
            historyCard();
            listCard("WHAT THIS SCAN CHECKED", r.checked);
            listCard("WHAT NO PHONE SCAN CAN SEE", r.limits);
        });
    }

    /** Big two-per-row tiles: icons[i*2] is the emoji, icons[i*2+1] the words. */
    private void tiles(String[] icons, Runnable[] go) {
        LinearLayout r = null;
        for (int i = 0; i < go.length; i++) {
            if (i % 2 == 0) { r = row(); content.addView(r); }
            Button b = button(icons[i * 2] + "\n" + icons[i * 2 + 1], null);
            final Runnable g = go[i];
            b.setOnClickListener(x -> g.run());
            b.setTextSize(15);
            b.setMinHeight(dp(84));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
            lp.setMargins(dp(2), dp(2), dp(2), dp(2));
            r.addView(b, lp);
        }
        if (go.length % 2 == 1) {   // keep the last tile half width
            View pad = new View(this);
            r.addView(pad, new LinearLayout.LayoutParams(0, 1, 1));
        }
    }

    /** A folded section: one tappable line; its content is built only into its own box. */
    private void fold(String key, String title, String sub, Runnable fill) {
        boolean open = opened.contains(key);
        LinearLayout h = card(-1);
        TextView t = text((open ? "▾  " : "▸  ") + title, 16, true);
        h.addView(t);
        TextView st = text(sub, 12, false);
        st.setTextColor(dark ? 0xFFAAAAAA : 0xFF757575);
        h.addView(st);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setVisibility(open ? View.VISIBLE : View.GONE);
        LinearLayout saved = content;
        content = box;
        try { fill.run(); } finally { content = saved; }
        h.setOnClickListener(x -> {
            boolean show = box.getVisibility() != View.VISIBLE;
            box.setVisibility(show ? View.VISIBLE : View.GONE);
            t.setText((show ? "▾  " : "▸  ") + title);
            if (show) opened.add(key); else opened.remove(key);
        });
        content.addView(h);
        content.addView(box);
    }

    private void section(ScanResult r, Sev sev, String title) {
        boolean any = false;
        for (Finding f : r.findings) {
            if (f.sev != sev) continue;
            if (!any) { content.addView(label(title)); any = true; }
            content.addView(findingCard(f));
        }
    }

    private View findingCard(Finding f) {
        LinearLayout c = card(-1);
        GradientDrawable bg = (GradientDrawable) c.getBackground();
        bg.setStroke(dp(2), f.sev.color);
        TextView chip = text((f.knownThreat ? (f.monitoring ? "MONITORING APP · " : "KNOWN THREAT · ") : "") + f.sev.label.toUpperCase()
                + (f.isNew ? " · NEW" : ""), 11, true);
        chip.setTextColor(f.sev.color);
        c.addView(chip);
        c.addView(text(f.title, 17, true));
        c.addView(text(f.detail, 14, false));
        if (!f.reasons.isEmpty()) {
            boolean collapse = f.sev == Sev.INFO && f.reasons.size() > 3;
            LinearLayout list = new LinearLayout(this);
            list.setOrientation(LinearLayout.VERTICAL);
            for (String s : f.reasons) {
                TextView t = text("•  " + s, 13, false);
                t.setPadding(dp(6), dp(2), 0, 0);
                list.addView(t);
            }
            if (collapse) {
                list.setVisibility(View.GONE);
                TextView more = text("Show " + f.reasons.size() + " items ▾", 13, true);
                more.setTextColor(accent());
                more.setPadding(0, dp(6), 0, 0);
                more.setOnClickListener(x -> {
                    boolean show = list.getVisibility() != View.VISIBLE;
                    list.setVisibility(show ? View.VISIBLE : View.GONE);
                    more.setText(show ? "Hide ▴" : "Show " + f.reasons.size() + " items ▾");
                });
                c.addView(more);
            }
            c.addView(list);
        }
        if (!f.acts.isEmpty()) {
            LinearLayout row = row();
            for (Act a : f.acts) row.addView(button(a.label, x -> act(f, a)));
            c.addView(scrollRow(row));
        }
        return c;
    }

    private void fixItForMeCard() {
        if (Fixer.canFix(this)) {
            TextView t = text("✓ Fix it for me is on: Pegasaurus can change security settings for you. Every change can be undone below.", 13, false);
            t.setPadding(dp(4), dp(8), dp(4), dp(4));
            content.addView(t);
            return;
        }
        LinearLayout c = card(-1);
        ((GradientDrawable) c.getBackground()).setStroke(dp(2), accent());
        c.addView(text("Turn on “Fix it for me”", 17, true));
        c.addView(text("Android only lets an app change security settings after a one-time OK from a computer. "
                + "With your phone plugged in by USB (USB debugging on), run this once on the computer, or run the "
                + "Pegasaurus PC companion with --setup:", 14, false));
        TextView cmd = text(Fixer.GRANT_CMD, 13, false);
        cmd.setTypeface(Typeface.MONOSPACE);
        cmd.setTextIsSelectable(true);
        cmd.setPadding(dp(8), dp(8), dp(8), dp(8));
        cmd.setBackgroundColor(dark ? 0xFF222222 : 0xFFEEEEEE);
        c.addView(cmd);
        LinearLayout r = row();
        r.addView(button("Copy command", x -> {
            ((ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE))
                    .setPrimaryClip(ClipData.newPlainText("command", Fixer.GRANT_CMD));
            toast("Copied");
        }));
        r.addView(button("I've done it", x -> scan()));
        c.addView(r);
        content.addView(c);
    }

    private void fileScanCard() {
        LinearLayout c = card(-1);
        c.addView(text("Scan every file and photo", 17, true));
        c.addView(text(lastFiles == null
                ? "Checks every file in your storage: apps or programs disguised as photos and documents, spyware "
                + "installer files (even renamed), and photos with a program hidden inside. Everything stays on this phone."
                : "Last file scan: " + Report.when(lastFiles.at) + " · " + lastFiles.files + " files, "
                + lastFiles.photos + " photos. Anything it found is shown with the other results on this screen.", 14, false));
        LinearLayout r = row();
        if (FileScanner.hasAccess(this)) {
            r.addView(button(lastFiles == null ? "Scan all files" : "Scan files again", x -> scanFiles()));
        } else {
            r.addView(button("Allow access to all files", x -> {
                Intent i = FileScanner.accessIntent(this);
                if (i != null) { rescanOnResume = false; filesOnResume = true; open(i); }
                else requestPermissions(new String[]{"android.permission.READ_EXTERNAL_STORAGE"}, REQ_FILES);
            }));
        }
        c.addView(r);
        content.addView(c);
    }

    private void scanFiles() {
        if (scanning || last == null) return;
        scanning = true;
        content.removeAllViews();
        addQuickExit();   // always reachable, even mid-scan
        LinearLayout box = card(0);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        box.addView(new ProgressBar(this));
        TextView t = text("Scanning files…", 16, true);
        t.setGravity(Gravity.CENTER);
        box.addView(t);
        content.addView(box);
        new Thread(() -> {
            FileScanner.Result fr;
            try {
                fr = new FileScanner(this, msg -> post(() -> t.setText(msg))).run();
            } catch (Throwable e) {
                post(() -> { scanning = false; toast("File scan failed: " + e); render(last); });
                return;
            }
            post(() -> {
                scanning = false;
                lastFiles = fr;
                Prefs.setLastFileHigh(this, highFiles(fr));
                ScanResult r = last;
                r.findings.removeIf(f -> f.fromFiles);
                for (Finding f : fr.findings) { f.fromFiles = true; r.findings.add(f); }
                r.checked.add("Every file and photo in storage (" + fr.files + " files, " + fr.photos + " photos)");
                Scanner.score(r);
                render(r);
                simShown();
            });
        }).start();
    }

    private void deleteFile(Finding f, String path) {
        new AlertDialog.Builder(this).setTitle("Delete this file?")
                .setMessage(path + "\n\nSave or share the report first if you may need it as evidence.")
                .setPositiveButton("Delete", (d, w) -> {
                    boolean ok = new java.io.File(path).delete();
                    toast(ok ? "Deleted." : "Couldn't delete it. Try from the My Files app.");
                    if (ok && lastFiles != null) {   // so the next scan doesn't bring its card back
                        lastFiles.findings.remove(f);
                        Prefs.setLastFileHigh(this, highFiles(lastFiles));
                    }
                    if (ok && last != null) { last.findings.remove(f); Scanner.score(last); render(last); }
                }).setNegativeButton("Cancel", null).show();
    }

    private boolean askedNotif, protectPending, removing;

    /** Samsung puts apps it thinks are unused to sleep, and Android removes permissions from apps you rarely open;
     *  either one silently stops round-the-clock protection. Ask once to be exempt. */
    private void keepAlive() {
        if (isFinishing() || isDestroyed()) return;
        android.content.SharedPreferences kp = getSharedPreferences("keep_alive", MODE_PRIVATE);
        if (System.currentTimeMillis() - kp.getLong("later", 0) < 7L * 86_400_000L) return;   // asked recently: don't nag
        try {
            android.os.PowerManager pm = getSystemService(android.os.PowerManager.class);
            boolean sleeps = pm != null && !pm.isIgnoringBatteryOptimizations(getPackageName());
            boolean revokes = android.os.Build.VERSION.SDK_INT >= 30 && !getPackageManager().isAutoRevokeWhitelisted();
            if (!sleeps && !revokes) return;
            new android.app.AlertDialog.Builder(this)
                    .setTitle("Keep protection running")
                    .setMessage("So your phone doesn't stop the daily scan and alerts, on the next screen:\n"
                            + (sleeps ? "• Tap Battery → choose \"Unrestricted\".\n" : "")
                            + (revokes ? "• Turn OFF \"Pause app activity if unused\" (may say \"Remove permissions if app is unused\")." : ""))
                    .setPositiveButton("Open settings", (d, w) -> {
                        kp.edit().putLong("later", System.currentTimeMillis()).apply();
                        open(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,   // one page has both switches
                                android.net.Uri.parse("package:" + getPackageName())));
                    })
                    .setNegativeButton("Later", (d, w) -> kp.edit().putLong("later", System.currentTimeMillis()).apply()).show();
        } catch (Exception ignored) { }
    }

    private void backgroundCard() {
        LinearLayout c = card(-1);
        Switch sw = new Switch(this);
        sw.setText("Daily background scan + alerts");
        sw.setTextSize(16);
        sw.setChecked(Prefs.background(this));
        sw.setOnCheckedChangeListener((b, on) -> {
            Prefs.setBackground(this, on);
            ScanJob.schedule(this, on);
            WatchJob.schedule(this, on); TripwireJob.schedule(this, on);
            if (on && ScanJob.needsNotificationPermission(this))
                requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIF);
            toast(on ? "Pegasaurus will scan once a day and alert you to new apps or threats." : "Background scans off.");
            if (on && !ScanJob.needsNotificationPermission(this)) keepAlive();   // never two prompts at once
        });
        c.addView(sw);
        c.addView(text("Checks once a day, refreshes the threat list weekly, and notifies you if spyware, a new high-risk "
                + "warning or a new app shows up.", 13, false));
        content.addView(c);
    }

    private void undoCard() {
        JSONArray log = Prefs.undoLog(this);
        if (log.length() == 0) return;
        content.addView(label("CHANGES PEGASAURUS MADE"));
        LinearLayout c = card(-1);
        for (int i = 0; i < log.length() && i < 15; i++) {
            JSONObject e = log.optJSONObject(i);
            if (e == null) continue;
            final int idx = i;
            LinearLayout r = row();
            TextView t = text(e.optString("label") + "\n" + Report.when(e.optLong("at")), 13, false);
            t.setLayoutParams(new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            r.addView(t);
            r.addView(button("Undo", x -> {
                String err = Fixer.undo(this, e);
                if (err == null) {
                    android.content.SharedPreferences up = getSharedPreferences("fix_undone", MODE_PRIVATE);
                    java.util.Set<String> u = new java.util.HashSet<>(up.getStringSet("labels", new java.util.HashSet<>()));
                    u.add(e.optString("label").replace(" (partly)", ""));
                    up.edit().putStringSet("labels", u).apply();
                    Prefs.removeUndo(this, idx); toast("Undone. PROTECT ME won't change it again."); scan();
                } else toast(err);
            }));
            c.addView(r);
        }
        content.addView(c);
    }

    private void historyCard() {
        JSONArray h = Prefs.history(this);
        if (h.length() < 2) return;
        content.addView(label("SCAN HISTORY"));
        LinearLayout c = card(-1);
        for (int i = 0; i < h.length() && i < 10; i++) {
            JSONObject o = h.optJSONObject(i);
            if (o == null) continue;
            Model.Verdict vd;
            try { vd = Model.Verdict.valueOf(o.optString("verdict")); } catch (Exception e) { vd = Model.Verdict.REVIEW; }
            TextView t = text(Report.when(o.optLong("at")) + "   " + o.optInt("score") + "/100   " + vd.headline, 13, i == 0);
            t.setTextColor(vd.color);
            c.addView(t);
        }
        content.addView(c);
    }

    private void listCard(String title, java.util.List<String> items) {
        content.addView(label(title));
        LinearLayout c = card(-1);
        TextView toggle = text("Show " + items.size() + " items ▾", 14, true);
        toggle.setTextColor(accent());
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setVisibility(View.GONE);
        for (String s : items) list.addView(text("•  " + s, 13, false));
        toggle.setOnClickListener(x -> {
            boolean show = list.getVisibility() != View.VISIBLE;
            list.setVisibility(show ? View.VISIBLE : View.GONE);
            toggle.setText(show ? "Hide ▴" : "Show " + items.size() + " items ▾");
        });
        c.addView(toggle);
        c.addView(list);
        content.addView(c);
    }

    // ------------------------------------------------------------- actions

    private void act(Finding f, Act a) {
        switch (a.type) {
            case Act.UNINSTALL: uninstall(f); break;
            case Act.APP_INFO: open(Scanner.appInfo(a.arg)); break;
            case Act.OPEN: open(a.intent); break;
            case Act.TRUST:
                new AlertDialog.Builder(this).setTitle("Trust this app?")
                        .setMessage("Only do this if you know exactly what this app is and you (not someone else) set it up. "
                                + "It won't be flagged again unless it shows up on the threat list.")
                        .setPositiveButton("I trust this app", (d, w) -> {
                            Prefs.setTrusted(this, a.arg, true);
                            toast("Marked as trusted. Scanning again…");
                            scan();
                        }).setNegativeButton("Cancel", null).show();
                break;
            case Act.UNTRUST:
                Prefs.setTrusted(this, a.arg, false);
                toast("It'll be checked like any other app.");
                scan();
                break;
            case Act.FIX: fix(a.arg); break;
            case Act.DELETE_FILE: deleteFile(f, a.arg); break;
            default: break;
        }
    }

    private void uninstall(Finding f) {
        Runnable go = () -> {
            if (f.stillAdmin) {
                new AlertDialog.Builder(this).setTitle("Turn off device admin first")
                        .setMessage("This app is a device administrator, so Android won't let you uninstall it yet. First go to "
                                + "Settings → Security → Device admin apps and switch it off, then come back.")
                        .setPositiveButton("Open security settings", (d, w) -> {
                            rescanOnResume = true;
                            open(Scanner.settings(Settings.ACTION_SECURITY_SETTINGS));
                        }).setNegativeButton("Cancel", null).show();
                return;
            }
            rescanOnResume = true;
            open(new Intent(Intent.ACTION_DELETE, Uri.parse("package:" + f.pkg)));
        };
        if (f.knownThreat && !Prefs.autoRemove(this)) {
            new AlertDialog.Builder(this).setTitle("Before you remove it").setMessage(SAFETY)
                    .setPositiveButton("Remove it", (d, w) -> go.run()).setNegativeButton("Not now", null)
                    .setNeutralButton("Safety plan", (d, w) -> startActivity(new Intent(this, SafetyActivity.class))).show();
        } else {
            go.run();
        }
    }

    private void fix(String id) {
        if (!Fixer.canFix(this)) {
            new AlertDialog.Builder(this).setTitle("Fix it for me isn't set up")
                    .setMessage("Run this once on a computer with the phone plugged in by USB:\n\n" + Fixer.GRANT_CMD)
                    .setPositiveButton("Copy command", (d, w) -> ((ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE))
                            .setPrimaryClip(ClipData.newPlainText("command", Fixer.GRANT_CMD)))
                    .setNegativeButton("Close", null).show();
            return;
        }
        Runnable apply = () -> {
            String err = Fixer.apply(this, id);
            if (err == null) { toast("Done: " + Fixer.label(id)); scan(); } else toast(err);
        };
        if (id.startsWith(Fixer.ACC_REMOVE) || id.startsWith(Fixer.NL_REMOVE)) {
            new AlertDialog.Builder(this).setTitle(Fixer.label(id))
                    .setMessage("If this is a screen reader, switch control or other tool you rely on, don't remove it: you may lose "
                            + "the way you use your phone. Only continue if you didn't set this app up.")
                    .setPositiveButton("Remove access", (d, w) -> apply.run()).setNegativeButton("Cancel", null).show();
        } else if (Fixer.PRIVATE_DNS.equals(id)) {
            new AlertDialog.Builder(this).setTitle("Turn on encrypted DNS?")
                    .setMessage("Sets Private DNS to Cloudflare (one.one.one.one). Some work, school or hotel Wi-Fi blocks it; if web "
                            + "pages stop loading, go to Settings → Connections → More connection settings → Private DNS → Automatic.")
                    .setPositiveButton("Turn it on", (d, w) -> apply.run()).setNegativeButton("Cancel", null).show();
        } else if (Fixer.USB_OFF.equals(id) || Fixer.DEV_OFF.equals(id)) {
            new AlertDialog.Builder(this).setTitle(Fixer.label(id))
                    .setMessage("This ends any USB connection to a computer. Fix it for me keeps working afterwards; you only "
                            + "need USB debugging again for a PC scan.")
                    .setPositiveButton("Turn it off", (d, w) -> apply.run()).setNegativeButton("Cancel", null).show();
        } else {
            apply.run();
        }
    }

    private void fixAll(Map<String, String> fixes) {
        StringBuilder sb = new StringBuilder();
        for (String l : fixes.values()) sb.append("•  ").append(l).append('\n');
        new AlertDialog.Builder(this).setTitle("Fix all of these?")
                .setMessage(sb + "\nApps aren't touched; those you decide one by one. Every change can be undone.")
                .setPositiveButton("Fix all", (d, w) -> {
                    int ok = 0;
                    String err = null;
                    for (String id : fixes.keySet()) {
                        String e = Fixer.apply(this, id);
                        if (e == null) ok++; else err = e;
                    }
                    toast(ok + " fixed" + (err != null ? ". Some failed: " + err : ""));
                    scan();
                }).setNegativeButton("Cancel", null).show();
    }

    /**
     * The one button. In order: get All-files access if missing, update the threat lists, scan every app and
     * setting, scan every file and photo, apply every safe fix, turn on daily + real-time protection, rescan,
     * and show one summary. Apps are never removed without the person choosing to (stalkerware safety).
     */
    /** "Phone only" or "Phone + PC". In PC mode, shows the one command and the last PC results. */
    private LinearLayout modeCard() {
        boolean pc = Prefs.pcMode(this);
        LinearLayout c = card(-1);
        c.addView(text("How do you want to protect this phone?", 16, true));
        LinearLayout r = row();
        Button only = button((pc ? "" : "✓ ") + "Phone only", x -> { Prefs.setPcMode(this, false); render(last); });
        Button both = button((pc ? "✓ " : "") + "Phone + PC (strongest)", x -> { Prefs.setPcMode(this, true); render(last); });
        r.addView(only);
        r.addView(both);
        c.addView(r);
        if (!pc) {
            c.addView(text("Everything above runs on the phone by itself. Have a Windows, Mac or Linux computer? Choose "
                    + "\"Phone + PC\" for the deepest check.", 13, false));
        } else {
            c.addView(text("What the PC adds: the deep scan of Android's own system records (the method used to catch Pegasus), "
                    + "checks Android hides from apps (active screen recording, linked devices, accounts on the phone, "
                    + "Bluetooth pairings, eSIM details), automatic setting fixes, and silent spyware removal.", 13, false));
            boolean devOn = false, usbOn = false;
            try {
                devOn = Settings.Global.getInt(getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1;
                usbOn = Settings.Global.getInt(getContentResolver(), Settings.Global.ADB_ENABLED, 0) == 1;
            } catch (Exception ignored) { }
            TextView ready = text((devOn ? "✓" : "✗") + " Developer mode   " + (usbOn ? "✓" : "✗") + " USB debugging"
                    + (devOn && usbOn ? "   Ready! Plug in and run the command below." :
                    "\nFirst time? It's simple. Two switches, about 2 minutes. Tap the button to be walked through it."), 14, true);
            c.addView(ready);
            Button guide = button("Show me how (2 minutes)", x -> startActivity(new Intent(this, PcSetupActivity.class)));
            c.addView(guide);
            c.addView(text("On a Windows computer: download Pegasaurus from github.com/okienote-creator/pegasaurus "
                    + "(green Code button > Download ZIP), open the pc folder, double-click Pegasaurus.bat and press "
                    + "PROTECT MY PHONE. It does everything for you. Or type this command:", 13, false));
            String cmd = "py pegasaurus.py --everything" + (Prefs.autoRemove(this) ? " --auto-remove" : "");
            TextView code = text(cmd, 14, true);
            code.setTypeface(android.graphics.Typeface.MONOSPACE);
            code.setTextIsSelectable(true);
            c.addView(code);
            c.addView(button("Copy command", x -> {
                ((android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE))
                        .setPrimaryClip(android.content.ClipData.newPlainText("cmd", cmd));
                toast("Copied");
            }));
        }
        org.json.JSONObject pcr = PcResult.load(this);
        if (pcr == null) {
            c.addView(text("No PC scan yet. Results show up here automatically after you run it.", 13, false));
        } else {
            String st = pcr.optString("status");
            // Results arrive by a broadcast only adb can send, stored privately. An old Downloads file ("legacy") could
            // have been written by any app: a clean one of those is shown in grey with a warning.
            LinearLayout res = card("bad".equals(st) ? 0xFFC62828 : "warn".equals(st) ? 0xFFEF6C00 : 0xFF546E7A);
            TextView rt = text("Last PC scan · " + pcr.optString("at"), 15, true);
            rt.setTextColor(Color.WHITE);
            res.addView(rt);
            TextView rv = text(pcr.optString("verdict"), 14, false);
            rv.setTextColor(Color.WHITE);
            res.addView(rv);
            if (pcr.optBoolean("legacy") && !"bad".equals(st) && !"warn".equals(st)) {
                TextView nv = text("This result came from a file in Downloads, which other apps can write. Trust it only if you ran "
                        + "the PC scan yourself just now.", 12, false);
                nv.setTextColor(Color.WHITE);
                res.addView(nv);
            }
            org.json.JSONArray fs = pcr.optJSONArray("findings");
            if (fs != null) for (int i = 0; i < Math.min(fs.length(), 25); i++) {
                org.json.JSONObject f = fs.optJSONObject(i);
                if (f == null) continue;
                TextView ft = text(("bad".equals(f.optString("status")) ? "‼ " : "! ") + f.optString("title") + ": "
                        + f.optString("plain"), 13, false);
                ft.setTextColor(Color.WHITE);
                res.addView(ft);
            }
            c.addView(res);
        }
        return c;
    }

    /** The choice that has to be made before pressing PROTECT ME, shown right above it. */
    private LinearLayout autoRemoveCard() {
        boolean on = Prefs.autoRemove(this);
        LinearLayout c = card(on ? 0xFFB71C1C : 0xFF37474F);
        LinearLayout top = row();
        TextView t = text("Remove threats automatically", 16, true);
        t.setTextColor(Color.WHITE);
        top.addView(t, new LinearLayout.LayoutParams(0, -2, 1));
        Switch sw = new Switch(this);
        sw.setChecked(on);
        top.addView(sw);
        c.addView(top);
        TextView d = text(on
                ? "ON: PROTECT ME removes known stalkerware apps without asking first (spyware FILES are kept as evidence). "
                  + "Whoever installed them may notice they stopped working. Android shows one \"Uninstall?\" box per app; "
                  + "just tap OK."
                : "OFF (safest): PROTECT ME finds threats and shows them, but you remove each one yourself. Keep this OFF "
                  + "if someone who could hurt you might have put spyware on this phone. Removing it can alert them.",
                13, false);
        d.setTextColor(Color.WHITE);
        c.addView(d);
        TextView step2 = text("Then press the big button below.", 13, true);
        step2.setTextColor(0xDDFFFFFF);
        step2.setPadding(0, dp(6), 0, 0);
        c.addView(step2);
        sw.setOnCheckedChangeListener((b, v) -> {
            if (v) {
                new AlertDialog.Builder(this).setTitle("Remove threats without asking?")
                        .setMessage("Turn this on only if you're not worried about the person who may have installed spyware "
                                + "finding out it was removed.\n\nIf you are worried, keep it off. "
                                + "Help: thehotline.org (US 1-800-799-7233) or stopstalkerware.org.")
                        .setPositiveButton("Yes, remove automatically", (dd, w) -> { Prefs.setAutoRemove(this, true); render(last); })
                        .setNegativeButton("Keep it off", (dd, w) -> b.setChecked(false))
                        .setOnCancelListener(x -> b.setChecked(false))
                        .show();
            } else {
                Prefs.setAutoRemove(this, false);
                render(last);
            }
        });
        return c;
    }

    /** Opens Android's uninstall box for each queued app, one after another. */
    /** Runs on the screen only while it still exists: after Quick exit nothing may pop back up. */
    private void post(Runnable r) {
        ui.post(() -> { if (!isFinishing() && !isDestroyed()) r.run(); });
    }

    @Override
    protected void onDestroy() {
        removeQueue.clear();   // never open an Uninstall box after the person left
        super.onDestroy();
    }

    private void nextRemoval() {
        if (isFinishing() || isDestroyed()) { removeQueue.clear(); return; }
        String pkg = removeQueue.poll();
        if (pkg == null) {
            rescanOnResume = false;
            if (removeTotal > 0) { removeTotal = 0; scan(); }
            return;
        }
        if (Scanner.isInstalled(this, pkg) && !Scanner.isDeviceAdmin(this, pkg)) {
            toast("Removing threat " + (removeTotal - removeQueue.size()) + " of " + removeTotal + ": tap OK");
            Intent i = new Intent(Intent.ACTION_UNINSTALL_PACKAGE, Uri.parse("package:" + pkg))
                    .putExtra(Intent.EXTRA_RETURN_RESULT, true);
            try { removing = true; startActivityForResult(i, REQ_REMOVE); return; } catch (Exception ignored) { removing = false; }
        } else if (Scanner.isDeviceAdmin(this, pkg)) {
            toast(pkg + " is a device admin: switch it off in the screen that opens, then remove it");
            rescanOnResume = true;
            open(Scanner.settings(Settings.ACTION_SECURITY_SETTINGS));
            return;
        }
        nextRemoval();
    }

    private void protectAll() {
        if (scanning) return;
        if (!FileScanner.hasAccess(this) && !askedFiles) {
            askedFiles = true;
            new AlertDialog.Builder(this).setTitle("One switch first")
                    .setMessage("To check every file and photo, Pegasaurus needs \"All files access\". On the next screen, "
                            + "turn the switch on, then press Back. Nothing leaves your phone.")
                    .setPositiveButton("Open the switch", (d, w) -> {
                        Intent i = FileScanner.accessIntent(this);
                        if (i != null) { protectOnResume = true; open(i); }
                        else { protectPending = true; requestPermissions(new String[]{"android.permission.READ_EXTERNAL_STORAGE"}, REQ_FILES); }
                    })
                    .setNegativeButton("Skip files", (d, w) -> protectAll())
                    .show();
            return;
        }
        if (!SimGuard.hasPhonePermission(this) && !askedPhone) {
            askedPhone = true;
            java.util.List<String> perms = new java.util.ArrayList<>();
            perms.add("android.permission.READ_PHONE_STATE");
            if (ScanJob.needsNotificationPermission(this)) perms.add("android.permission.POST_NOTIFICATIONS");
            requestPermissions(perms.toArray(new String[0]), REQ_PHONE);
            return;
        }
        if (ScanJob.needsNotificationPermission(this) && !askedPhone && !askedNotif) {   // never a second pop-up on top of the scan
            askedNotif = true;
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIF);
        }
        scanning = true;
        content.removeAllViews();
        addQuickExit();   // always reachable, even mid-scan
        LinearLayout box = card(0);
        box.setGravity(Gravity.CENTER_HORIZONTAL);
        box.addView(new ProgressBar(this));
        TextView step = text("Step 1 of 5: getting the latest spyware lists…", 16, true);
        step.setGravity(Gravity.CENTER);
        box.addView(step);
        TextView detail = text("", 13, false);
        detail.setGravity(Gravity.CENTER);
        box.addView(detail);
        content.addView(box);
        new Thread(() -> {
            StringBuilder rep = new StringBuilder();
            try {
                // 1. threat lists
                try {
                    String u = ThreatDb.update(this);
                    Prefs.setLastThreatUpdateTry(this, System.currentTimeMillis());
                    rep.append("✓ Spyware lists updated (").append(u).append(")\n");
                } catch (Exception e) {
                    rep.append("• Couldn't update the spyware lists (no internet?), used the ones already on this phone\n");
                }
                rep.append(LiveRules.update(this, true) == null ? "✓ Newest Pegasaurus threat rules loaded\n"
                        : "• Couldn't get the newest Pegasaurus threat rules (no internet?)\n");
                // 2. apps + settings
                post(() -> step.setText("Step 2 of 5: checking every app and setting…"));
                ScanResult r = new Scanner(this, m -> post(() -> detail.setText(m))).run();
                rep.append("✓ ").append(r.appCount).append(" apps and your security settings checked\n");
                // 3. safe fixes
                post(() -> step.setText("Step 3 of 5: fixing unsafe settings…"));
                if (Fixer.canFix(this)) {
                    Map<String, String> safe = Fixer.safeFixesIn(r);
                    if (Prefs.pcMode(this)) safe.remove(Fixer.ADB_WIFI_OFF);
                    java.util.Set<String> undone = getSharedPreferences("fix_undone", MODE_PRIVATE).getStringSet("labels", new java.util.HashSet<>());
                    safe.keySet().removeIf(id -> undone.contains(Fixer.label(id)));   // the person undid it: respect that
                    int ok = 0;
                    for (String id : safe.keySet()) if (Fixer.apply(this, id) == null) ok++;
                    rep.append(ok > 0 ? "✓ Fixed " + ok + " unsafe setting(s) (undo anytime below)\n"
                            : "✓ No unsafe settings needed fixing\n");
                    if (ok > 0) r = new Scanner(this, m -> post(() -> detail.setText(m))).run();
                } else {
                    rep.append("• Auto-fix is off: see \"Fix it for me\" below (one-time USB step)\n");
                }
                Prefs.saveScan(this, r);
                // 4. files
                FileScanner.Result fr = null;
                if (FileScanner.hasAccess(this)) {
                    post(() -> step.setText("Step 4 of 5: scanning every file and photo…"));
                    fr = new FileScanner(this, m -> post(() -> detail.setText(m))).run();
                    for (Finding f : fr.findings) { f.fromFiles = true; r.findings.add(f); }
                    r.checked.add("Every file and photo in storage (" + fr.files + " files, " + fr.photos + " photos)");
                    int bad = highFiles(fr);
                    Prefs.setLastFileHigh(this, bad);
                    rep.append("✓ ").append(fr.files).append(" files and ").append(fr.photos).append(" photos scanned")
                            .append(bad > 0 ? " — " + bad + " DANGER item(s), see below\n" : ", nothing dangerous\n");
                } else {
                    rep.append("• Files not scanned (All files access is off)\n");
                }
                // auto-remove (only if the person chose it)
                java.util.List<String> toRemove = new java.util.ArrayList<>();
                if (Prefs.autoRemove(this)) {
                    int del = 0;
                    for (java.util.Iterator<Finding> it = r.findings.iterator(); it.hasNext(); ) {
                        Finding f = it.next();
                        for (Model.Act a : f.acts) {
                            // spyware FILES are never auto-deleted: they're evidence. The person deletes them from the list when ready.
                            if (a.type == Model.Act.UNINSTALL && f.knownThreat && !f.monitoring && f.pkg != null && !toRemove.contains(f.pkg))
                                toRemove.add(f.pkg);
                        }
                    }
                    if (del > 0) rep.append("✓ Deleted ").append(del).append(" spyware file(s)\n");   // stays 0: files kept as evidence
                    if (!toRemove.isEmpty()) rep.append("✓ Removing ").append(toRemove.size())
                            .append(" known spyware or malware app(s): tap OK on each Android box\n");
                }
                Scanner.score(r);
                // 5. always-on protection
                post(() -> step.setText("Step 5 of 5: turning on round-the-clock protection…"));
                Prefs.setBackground(this, true);
                ScanJob.schedule(this, true);
                WatchJob.schedule(this, true); TripwireJob.schedule(this, true);
                rep.append("✓ Daily scan on").append(FileScanner.hasAccess(this) ? ", and new files are checked the moment they arrive" : "")
                        .append("\n");
                boolean twWas = TrackerWatch.on(this);
                if (twWas) rep.append("✓ Watching for trackers following you, even when the app is closed\n");
                else if (TrackerWatch.userOff(this)) rep.append("• Tracker watch is off (you turned it off)\n");
                else if (TrackerWatch.canRun(this) && TrackerWatch.set(this, true))
                    rep.append("✓ Watching for trackers following you, even when the app is closed\n");
                else {
                    if (TrackerWatch.on(this)) TrackerWatch.set(this, false);   // never leave it half-on
                    rep.append(TrackerWatch.canRun(this) ? "• Tracker watch couldn't start: Bluetooth is off. Turn it on, then tap 📡 Find trackers → \"Always watch\"\n"
                            : "• Tracker watch is off: tap 📡 Find trackers → \"Always watch\" to turn it on\n");
                }
                int apps = 0;
                for (Finding f : r.findings) if (f.sev == Sev.HIGH || f.sev == Sev.MEDIUM) apps++;
                rep.append(!toRemove.isEmpty() ? "\nRemoving the spyware now. Pegasaurus scans again when it's done."
                        : r.verdict == Model.Verdict.THREAT && !hasRemove(r)
                        ? "\n⚠ Spyware was found. Don't remove anything yet: read the safety note and save a report first "
                          + "(it's evidence)."
                        : r.verdict == Model.Verdict.THREAT
                        ? "\n⚠ Spyware was found. Read the safety note, then use the Remove buttons below. "
                          + (Prefs.autoRemove(this) ? "This one isn't removed automatically, so you choose when."
                          : "Pegasaurus doesn't remove apps on its own, so the person who installed it isn't tipped off before you're ready.")
                        : apps > 0 ? "\nWhat's left needs your attention: " + apps + " red or orange item(s) below. Read each one."
                        : "\nNo known spyware found and nothing urgent needs you right now. (No app can promise a phone is 100% clean.)");
                ScanResult fin = r;
                FileScanner.Result ffr = fr;
                post(() -> {
                    scanning = false;
                    last = fin;
                    if (ffr != null) lastFiles = ffr;
                    protectReport = rep.toString();
                    render(fin);
                    if (toRemove.isEmpty()) simShown();   // otherwise a new scan follows the removals
                    if (toRemove.isEmpty()) keepAlive();   // Samsung battery sleep would silently stop the protection just turned on
                    if (!toRemove.isEmpty()) {
                        removeQueue.clear();
                        removeQueue.addAll(toRemove);
                        removeTotal = toRemove.size();
                        nextRemoval();
                    }
                });
            } catch (Throwable e) {
                post(() -> { scanning = false; toast("Protect me stopped: " + e); scan(); });
            }
        }).start();
    }

    private void updateThreats() {
        toast("Downloading the latest spyware and stalkerware lists…");
        new Thread(() -> {
            String msg;
            try {
                msg = "Updated: " + ThreatDb.update(this);
            } catch (Exception e) {
                msg = "Couldn't update: " + e.getMessage();
            }
            String why = LiveRules.update(this, true);
            if (why != null) msg += ". Couldn't get the newest Pegasaurus threat rules: " + why;
            String m = msg;
            post(() -> {
                Toast.makeText(this, m, Toast.LENGTH_LONG).show();
                scan();
            });
        }).start();
    }

    private void share(ScanResult r) {
        Intent i = new Intent(Intent.ACTION_SEND).setType("text/plain")
                .putExtra(Intent.EXTRA_SUBJECT, "Pegasaurus scan report")
                .putExtra(Intent.EXTRA_TEXT, Report.toText(r));
        startActivity(Intent.createChooser(i, "Share report"));
    }

    private void save() {
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("text/html")
                .putExtra(Intent.EXTRA_TITLE, "pegasaurus-report-" + new java.text.SimpleDateFormat("yyyy-MM-dd",
                        java.util.Locale.US).format(new java.util.Date()) + ".html");
        try { startActivityForResult(i, REQ_SAVE); } catch (Exception e) { toast("No file picker on this phone."); }
    }

    @Override
    public void onRequestPermissionsResult(int req, String[] perms, int[] res) {
        if (req == REQ_PHONE) { protectAll(); return; }
        if (req == REQ_FILES && protectPending) { protectPending = false; protectAll(); return; }
        if (req == REQ_FILES && res.length > 0 && res[0] == android.content.pm.PackageManager.PERMISSION_GRANTED) scanFiles();
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_REMOVE) { removing = false; nextRemoval(); return; }
        if (req == REQ_SAVE && res == RESULT_OK && data != null && data.getData() != null && last != null) {
            try (OutputStream os = getContentResolver().openOutputStream(data.getData())) {
                os.write(Report.toHtml(last).getBytes(StandardCharsets.UTF_8));
                toast("Report saved. Keep a copy somewhere safe if you may need evidence.");
            } catch (Exception e) {
                toast("Couldn't save: " + e.getMessage());
            }
        }
    }

    private void open(Intent i) {
        try {
            startActivity(i);
        } catch (Exception e) {
            toast("Couldn't open that screen on this phone. Look for it in Settings.");
            try { startActivity(new Intent(Settings.ACTION_SETTINGS)); } catch (Exception ignored) { }
        }
    }

    // ------------------------------------------------------------- ui helpers

    int dp(int v) { return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics()); }

    int accent() { return dark ? 0xFF81C784 : 0xFF2E7D32; }

    TextView text(String s, int sp, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(dark ? 0xFFEEEEEE : 0xFF212121);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, dp(2), 0, dp(2));
        return t;
    }

    TextView label(String s) {
        TextView t = text(s, 12, true);
        t.setTextColor(dark ? 0xFFAAAAAA : 0xFF757575);
        t.setLetterSpacing(0.08f);
        t.setPadding(dp(4), dp(18), 0, dp(4));
        return t;
    }

    /** color 0 = neutral, -1 = surface, otherwise filled with that color. */
    /** What the always-on watch saw change (kept out of the notification so spyware reading alerts can't see it). */
    private void tripwireCard() {
        android.content.SharedPreferences tp = getSharedPreferences("tripwire_detail", MODE_PRIVATE);
        String t = tp.getString("text", null);
        if (t == null || t.isEmpty()) return;
        LinearLayout c = card(tp.getBoolean("urgent", false) ? 0xFFC62828 : 0xFFEF6C00);
        TextView h = text("A security setting changed · " + Report.when(tp.getLong("at", 0)), 15, true);
        h.setTextColor(Color.WHITE);
        c.addView(h);
        TextView b = text(t + "If this wasn't you, read the safety plan before removing anything.", 14, false);
        b.setTextColor(Color.WHITE);
        c.addView(b);
        LinearLayout row = row();
        row.addView(button("💜 Safety plan", x -> startActivity(new Intent(this, SafetyActivity.class))));
        row.addView(button("Got it", x -> { tp.edit().clear().apply(); if (last != null) render(last); }));
        c.addView(row);
        content.addView(c);
    }

    private static boolean hasRemove(ScanResult r) {   // only the spyware's own cards count, not other risky apps
        for (Finding f : r.findings) if (f.knownThreat && !f.monitoring && f.sev == Sev.HIGH)
            for (Act a : f.acts) if (a.type == Act.UNINSTALL) return true;
        return false;
    }

    LinearLayout card(int color) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(14), dp(12), dp(14), dp(12));
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(14));
        bg.setColor(color == 0 || color == -1 ? (dark ? 0xFF1E1E1E : 0xFFFFFFFF) : color);
        if (color == 0 || color == -1) bg.setStroke(dp(1), dark ? 0xFF333333 : 0xFFE0E0E0);
        l.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(6), 0, dp(6));
        l.setLayoutParams(lp);
        return l;
    }

    LinearLayout row() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    View scrollRow(LinearLayout r) {
        HorizontalScrollView h = new HorizontalScrollView(this);
        h.setHorizontalScrollBarEnabled(false);
        h.addView(r);
        return h;
    }

    Button button(String s, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(s);
        b.setAllCaps(false);
        b.setOnClickListener(l);
        return b;
    }

    void toast(String s) { Toast.makeText(this, s, Toast.LENGTH_LONG).show(); }
}
