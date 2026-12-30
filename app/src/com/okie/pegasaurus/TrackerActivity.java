package com.okie.pegasaurus;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanRecord;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelUuid;
import android.provider.Settings;
import android.util.SparseArray;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Finds Bluetooth item trackers near you (AirTag and other Apple Find My devices, Samsung SmartTag, Tile, Chipolo,
 * Google Find My Device tags, and any tracker using the industry unwanted-tracker standard), with live signal strength
 * so you can walk toward one to find where it's hidden.
 */
public class TrackerActivity extends StepActivity {
    static final class Seen { String kind; boolean separated, phoneOrEarbuds; int rssi, best = -200; long first, last; int hits;
        double smooth = Double.NaN, trendFrom = Double.NaN; long trendAt; String trend = ""; }
    private String target;   // the tracker being hunted ("find it" mode)
    private android.media.ToneGenerator tone;
    private long lastBeep;

    private final Map<String, Seen> seen = new LinkedHashMap<>();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private BluetoothLeScanner scanner;
    private LinearLayout list;
    private TextView status;
    private boolean scanning;
    private long started;

    private static final ParcelUuid SAMSUNG_TAG = uuid16(0xFD5A), SAMSUNG_FIND = uuid16(0xFD69), TILE_A = uuid16(0xFEED),
            TILE_B = uuid16(0xFEEC), TILE_C = uuid16(0xFD84), CHIPOLO = uuid16(0xFE33), CHIPOLO_B = uuid16(0xFE65), GOOGLE_FMDN = uuid16(0xFEAA), DULT = uuid16(0xFCB2);

    static ParcelUuid uuid16(int v) {
        return ParcelUuid.fromString(String.format("0000%04x-0000-1000-8000-00805f9b34fb", v));
    }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        content.addView(text("Find hidden trackers", 22, true));
        content.addView(text("Looks for AirTags, Samsung SmartTags, Tiles, Chipolos and Google Find My tags near you. "
                + "Someone can hide one in a bag, coat or car to follow you. A tag can be silenced and still follow you: "
                + "don't wait for a beep; use the scan.", 14, false));
        LinearLayout how = card(0);
        how.addView(text("How to use it", 15, true));
        how.addView(text("1. Press Start. It listens for 2 minutes.\n"
                + "2. Your own earbuds, watch or tags will show up too. That's normal.\n"
                + "3. Something you don't own that stays with you in different places (home, work, car) is suspicious. "
                + "So is anything marked \"away from its owner\".\n"
                + "4. To find it: walk slowly. The signal number goes UP (toward -40) as you get closer. Check bags, pockets, "
                + "coat linings, under car seats, wheel wells and the trunk.\n"
                + "5. Tap a tracker to hunt it: the phone beeps faster as you get closer, and tells you warmer or colder. "
                + "Turn slowly in a circle; your body blocks the signal.\n"
                + "6. Found one? Don't throw it away yet if you may need evidence. Take a photo, then call the police. "
                + "Pulling the battery stops it, but the person who planted it may notice it went quiet. If they are "
                + "dangerous, make a safety plan first (Safety screen) or take it to the police as it is.", 13, false));
        content.addView(how);
        status = text("Ready.", 15, true);
        content.addView(status);
        content.addView(button("Start scanning (2 minutes)", this::start));
        watchBtn = button(watchLabel(), this::toggleWatch);
        content.addView(watchBtn);
        content.addView(button("Turn on Android's automatic tracker alerts",
                () -> goFirst(new Intent("com.google.android.gms.settings.UNKNOWN_TRACKER_ALERTS"),
                        new Intent("android.settings.SAFETY_CENTER"),
                        new Intent(Settings.ACTION_SETTINGS))));
        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        content.addView(list);
    }

    private android.widget.Button watchBtn;

    private String watchLabel() {
        return TrackerWatch.on(this) ? "✓ Always watching for trackers following you (tap to turn off)"
                : "Always watch for trackers following me (even when the app is closed)";
    }

    /** Step 1: Bluetooth + location. Step 2 (Android asks separately): location "Allow all the time". */
    private void toggleWatch() {
        if (TrackerWatch.on(this)) { TrackerWatch.set(this, false); TrackerWatch.setUserOff(this, true); watchBtn.setText(watchLabel()); return; }
        if (!granted()) { requestPermissions(TrackerWatch.perms(), 2); return; }
        if (!TrackerWatch.canRun(this)) {
            new android.app.AlertDialog.Builder(this)
                    .setTitle("Location while the app is closed")
                    .setMessage("To warn you when a tracker follows you, Pegasaurus listens for trackers and notes your rough "
                            + "area (about 1 km) even when the app is closed. It never sends your location anywhere, keeps it "
                            + "only on this phone, and deletes it after one day. On the next screen choose \"Allow all the time\".")
                    .setPositiveButton("Continue", (d, w) -> requestPermissions(new String[]{"android.permission.ACCESS_BACKGROUND_LOCATION"}, 3))
                    .setNegativeButton("Not now", null).show();
            return;
        }
        boolean ok = TrackerWatch.set(this, true);
        if (ok) TrackerWatch.setUserOff(this, false);
        status.setText(ok ? "Watching. You'll get an alert if a tracker away from its owner stays with you in different places."
                : "Couldn't start. Turn Bluetooth on and try again.");
        if (!ok) TrackerWatch.set(this, false);
        watchBtn.setText(watchLabel());
        if (ok) {
            // the watch only helps if its alert can show up
            if (ScanJob.needsNotificationPermission(this))
                requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 4);
            else noteIfNotificationsBlocked();
        }
    }

    private void noteIfNotificationsBlocked() {
        android.app.NotificationManager nm = getSystemService(android.app.NotificationManager.class);
        if (ScanJob.needsNotificationPermission(this) || (nm != null && !nm.areNotificationsEnabled()))
            status.setText("Watching, but notifications from Pegasaurus are blocked, so you won't see a warning. Turn them on: "
                    + "Settings → Apps → Pegasaurus → Notifications.");
    }

    private String[] perms() {
        return Build.VERSION.SDK_INT >= 31
                ? new String[]{"android.permission.BLUETOOTH_SCAN", "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"}
                : new String[]{"android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"};
    }

    private boolean granted() {
        for (String p : perms()) if (checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) return false;
        return true;
    }

    private final Runnable tickRun = this::tick;
    private boolean keepSeen;   // restarting the scan to hunt a tracker found earlier

    private void start() {
        if (scanning) return;
        ui.removeCallbacks(tickRun);
        if (!granted()) { requestPermissions(perms(), 1); return; }
        BluetoothManager bm = (BluetoothManager) getSystemService(BLUETOOTH_SERVICE);
        BluetoothAdapter ad = bm == null ? null : bm.getAdapter();
        if (ad == null) { status.setText("This phone has no Bluetooth."); return; }
        if (!ad.isEnabled()) {
            status.setText("Turn Bluetooth on, then press Start again.");
            go(new Intent(Settings.ACTION_BLUETOOTH_SETTINGS));
            return;
        }
        scanner = ad.getBluetoothLeScanner();
        if (scanner == null) { status.setText("Bluetooth is starting, try again in a moment."); return; }
        if (!keepSeen) seen.clear();
        keepSeen = false;
        scanning = true;
        failed = false;
        started = System.currentTimeMillis();
        getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);   // a screen timeout would end it early
        try {
            scanner.startScan(null, new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), cb);
        } catch (SecurityException e) {
            scanning = false;
            getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            status.setText("Bluetooth permission is needed.");
            return;
        }
        tick();
    }

    @Override
    public void onRequestPermissionsResult(int r, String[] p, int[] g) {
        if (r == 4) { noteIfNotificationsBlocked(); return; }
        if (r == 2 || r == 3) {
            if (r == 3 && !TrackerWatch.canRun(this))
                status.setText("Not turned on. If Android didn't offer \"Allow all the time\": Settings → Apps → Pegasaurus → "
                        + "Permissions → Location → Allow all the time, then tap the button again.");
            else if (granted()) toggleWatch();
            else status.setText("Not turned on. Pegasaurus needs \"Nearby devices\" and PRECISE location to hear trackers.");
            return;
        }
        if (granted()) start();
        else status.setText("Pegasaurus needs \"Nearby devices\" and location permission to hear Bluetooth trackers. "
                + "It never stores or sends your location.");
    }

    private void tick() {
        if (!bluetoothOn()) { failed = true; stop(); return; }   // the scan is gone, and doesn't come back by itself
        if (!locationOn()) {   // Android delivers nothing now, so this time doesn't count
            started = System.currentTimeMillis();
            render();
            status.setText("Paused: turn Location on in quick settings. Android hides nearby trackers from apps while it's off."
                    + (seen.isEmpty() ? "" : "\n" + seen.size() + " tracker(s) heard so far."));
            ui.postDelayed(tickRun, 1000);
            return;
        }
        long el = (System.currentTimeMillis() - started) / 1000;
        render();
        beep();
        if (el >= 120 && target == null) { stop(); return; }
        status.setText("Listening… " + (120 - el) + "s left · " + seen.size() + " tracker(s) heard");
        ui.postDelayed(tickRun, 1000);
    }

    /** Geiger-counter style: the closer the hunted tracker, the faster it beeps (and buzzes). */
    private final Runnable beepRun = this::beep;

    private void beep() {
        ui.removeCallbacks(beepRun);   // only ever one beep loop
        if (!scanning) return;
        Seen s = target == null ? null : seen.get(target);
        if (s == null || System.currentTimeMillis() - s.last > 8000) return;
        double sig = Double.isNaN(s.smooth) ? s.rssi : s.smooth;
        long gap = (long) Math.max(120, Math.min(1500, 120 + (-40 - sig) / 55.0 * 1380));
        long now = System.currentTimeMillis();
        if (now - lastBeep < gap) { ui.postDelayed(beepRun, Math.max(60, gap - (now - lastBeep))); return; }
        lastBeep = now;
        try {
            if (tone == null) tone = new android.media.ToneGenerator(android.media.AudioManager.STREAM_MUSIC, 80);
            tone.startTone(android.media.ToneGenerator.TONE_PROP_BEEP, 60);
        } catch (RuntimeException ignored) { }
        try {
            android.os.Vibrator vib = getSystemService(android.os.Vibrator.class);
            if (vib != null) vib.vibrate(android.os.VibrationEffect.createOneShot(40, android.os.VibrationEffect.DEFAULT_AMPLITUDE));
        } catch (RuntimeException ignored) { }
        if (gap < 1000) ui.postDelayed(beepRun, gap);
    }

    private boolean failed;

    private boolean bluetoothOn() {
        try {
            BluetoothManager bm = (BluetoothManager) getSystemService(BLUETOOTH_SERVICE);
            return bm != null && bm.getAdapter() != null && bm.getAdapter().isEnabled();
        } catch (Exception e) { return true; }
    }

    private boolean locationOn() {
        android.location.LocationManager lm = (android.location.LocationManager) getSystemService(LOCATION_SERVICE);
        if (lm == null) return true;
        if (android.os.Build.VERSION.SDK_INT >= 28) return lm.isLocationEnabled();
        return lm.isProviderEnabled("gps") || lm.isProviderEnabled("network");
    }

    private void stop() {
        boolean full = System.currentTimeMillis() - started >= 120_000L;
        scanning = false;
        target = null;
        ui.removeCallbacks(beepRun);
        ui.removeCallbacks(tickRun);
        getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (tone != null) { tone.release(); tone = null; }
        try { scanner.stopScan(cb); } catch (Exception ignored) { }
        render();
        int sep = 0;
        for (Seen s : seen.values()) if (s.separated) sep++;
        status.setText(failed ? "The Bluetooth scan stopped or couldn't run, so this isn't an all clear. Turn Bluetooth off and on, then press Start again."
                : seen.isEmpty() && !locationOn() ? "Not checked: Location is off, so Android hides nearby trackers from apps. Turn Location on, then press Start again."
                : seen.isEmpty() && !full ? "Stopped early, so this isn't an all clear. Press Start and leave it on for the full 2 minutes."
                : seen.isEmpty() ? "Done. No trackers heard nearby. ✓"
                : !full ? "Stopped early, so this isn't a full check. " + seen.size() + " tracker(s) heard so far" + (sep > 0 ? ", " + sep + " away from its owner. Check those first." : ".")
                : "Done. " + seen.size() + " tracker(s) heard" + (sep > 0 ? ", " + sep + " away from its owner. Check those first." : "."));
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (scanning) stop();
    }

    private final ScanCallback cb = new ScanCallback() {
        @Override public void onScanFailed(int code) {
            if (code == SCAN_FAILED_ALREADY_STARTED) return;
            ui.post(() -> { if (scanning) { failed = true; stop(); } });
        }
        @Override public void onScanResult(int type, ScanResult r) { handle(r); }
        @Override public void onBatchScanResults(List<ScanResult> rs) { for (ScanResult r : rs) handle(r); }
    };

    private void handle(ScanResult r) {
        ScanRecord rec = r.getScanRecord();
        if (rec == null) return;
        String kind = null;
        boolean separated = false;
        byte[] apple = rec.getManufacturerSpecificData(0x004C);
        if (apple != null && apple.length >= 2 && apple[0] == 0x12) {
            int type = apple.length >= 3 ? ((apple[2] & 0xFF) >> 4) & 0x3 : -1;   // Find My status byte: device type
            kind = type == 1 ? "AirTag" : type == 2 ? "AirTag (2nd gen) or Find My tag (Chipolo, Pebblebee, Eufy…)"
                    : type == 3 ? "AirPods" : "Apple device (iPhone, iPad or Mac)";
            separated = (apple[1] & 0xFF) == 0x19;   // full public key = separated from its owner
        }
        Map<ParcelUuid, byte[]> sd = rec.getServiceData();
        List<ParcelUuid> su = rec.getServiceUuids();
        if (kind == null) {
            if (has(sd, su, SAMSUNG_TAG)) kind = "Samsung Galaxy SmartTag";
            else if (has(sd, su, TILE_A) || has(sd, su, TILE_B) || has(sd, su, TILE_C)) kind = "Tile tracker";
            else if (has(sd, su, CHIPOLO) || has(sd, su, CHIPOLO_B)) kind = "Chipolo tracker";
            else if (sd != null && sd.get(GOOGLE_FMDN) != null && sd.get(GOOGLE_FMDN).length > 0
                    && ((sd.get(GOOGLE_FMDN)[0] & 0xFF) == 0x40 || (sd.get(GOOGLE_FMDN)[0] & 0xFF) == 0x41)) {
                kind = "Google Find My Device tag";
                separated = (sd.get(GOOGLE_FMDN)[0] & 0xFF) == 0x41;
            } else if (has(sd, su, DULT)) kind = "Item tracker (unwanted-tracker standard)";
            else if (has(sd, su, SAMSUNG_FIND)) kind = "Samsung phone, watch or earbuds (offline finding)";   // everyday Galaxy gear
        }

        if (kind == null) return;
        String key = r.getDevice().getAddress();
        Seen s = seen.get(key);
        if (s == null) { s = new Seen(); s.first = System.currentTimeMillis(); seen.put(key, s); }
        s.kind = kind;
        s.separated |= separated;
        s.phoneOrEarbuds = kind.equals("AirPods") || kind.startsWith("Samsung phone") || kind.startsWith("Apple device");
        s.rssi = r.getRssi();
        // smoothing: raw Bluetooth signal jumps 6-10 dB between readings
        s.smooth = Double.isNaN(s.smooth) ? s.rssi : 0.3 * s.rssi + 0.7 * s.smooth;
        long t = System.currentTimeMillis();
        if (Double.isNaN(s.trendFrom)) { s.trendFrom = s.smooth; s.trendAt = t; }
        else if (t - s.trendAt >= 3000) {
            double d = s.smooth - s.trendFrom;
            s.trend = d > 3 ? "🔥 Warmer" : d < -3 ? "❄ Colder" : "Same";
            s.trendFrom = s.smooth; s.trendAt = t;
        }
        s.best = Math.max(s.best, s.rssi);
        s.last = System.currentTimeMillis();
        s.hits++;
    }

    private static boolean has(Map<ParcelUuid, byte[]> sd, List<ParcelUuid> su, ParcelUuid u) {
        return (sd != null && sd.containsKey(u)) || (su != null && su.contains(u));
    }

    private void render() {
        list.removeAllViews();
        List<Map.Entry<String, Seen>> es = new ArrayList<>(seen.entrySet());
        es.sort((a, b) -> {
            if (a.getValue().separated != b.getValue().separated) return a.getValue().separated ? -1 : 1;
            if (a.getValue().phoneOrEarbuds != b.getValue().phoneOrEarbuds) return a.getValue().phoneOrEarbuds ? 1 : -1;
            return b.getValue().rssi - a.getValue().rssi;
        });
        long now = System.currentTimeMillis();
        for (Map.Entry<String, Seen> e : es) {
            Seen s = e.getValue();
            boolean fresh = now - s.last < 8000;
            boolean hunting = e.getKey().equals(target);
            int sig = Double.isNaN(s.smooth) ? s.rssi : (int) Math.round(s.smooth);
            LinearLayout c = card(hunting ? 0xFFEF6C00 : s.separated ? 0xFFC62828 : s.phoneOrEarbuds ? 0xFF546E7A : 0xFF37474F);
            c.addView(white((hunting ? "🎯 HUNTING: " : s.separated ? "⚠ " : "") + s.kind, 15, true));
            c.addView(white((s.separated ? "AWAY FROM ITS OWNER: this kind of tag is how people get followed. Find it.\n" : "")
                    + (s.phoneOrEarbuds ? "Probably someone's phone or earbuds nearby. Only worry if it stays with you everywhere.\n" : "")
                    + "Signal now: " + (fresh ? sig + " dBm " + bars(sig) : "out of range")
                    + (fresh && !s.trend.isEmpty() ? "   ·   " + s.trend : "")
                    + "\n" + distance(fresh ? sig : s.best) + "   ·   strongest: " + s.best + " dBm   ·   heard " + s.hits + " times"
                    + (hunting ? "\nTap again to stop hunting." : "\nTap to hunt this one (beeps faster as you get closer)."), 13, false));
            c.setOnClickListener(v -> {
                target = hunting ? null : e.getKey();
                if (target != null) {
                    started = System.currentTimeMillis();
                    getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);   // screen timeout would end the hunt
                    if (!scanning) { String t = target; keepSeen = true; start(); target = t; }
                } else if (!scanning) getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                render();
            });
            list.addView(c);
        }
    }

    private static String bars(int rssi) {
        int n = rssi > -50 ? 5 : rssi > -60 ? 4 : rssi > -70 ? 3 : rssi > -80 ? 2 : 1;
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 5; i++) b.append(i < n ? '▮' : '▯');
        return b.toString();
    }

    private static String distance(int rssi) {
        return rssi > -50 ? "Very close (within arm's reach)" : rssi > -65 ? "Close (same room, a few steps)"
                : rssi > -80 ? "Nearby (about 5-15 m)" : "Far (15 m+)";
    }

    @SuppressWarnings("unused")
    private static SparseArray<byte[]> unused() { return null; }
}
