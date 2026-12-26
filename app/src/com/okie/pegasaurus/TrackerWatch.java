package com.okie.pegasaurus;

import android.app.PendingIntent;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.location.Location;
import android.location.LocationManager;
import android.os.Build;
import android.os.ParcelUuid;

import java.util.ArrayList;
import java.util.List;

/**
 * Always-on "is a tracker following me?" watch. The Bluetooth chip itself listens (low power, keeps working after the app
 * is closed) for trackers that say they are AWAY FROM THEIR OWNER. If the same one is heard 3+ times, over 30+ minutes,
 * in 2+ different places, the person is warned. Only a rough area code (about 1 km squares) is kept, never an address,
 * and everything older than a day is thrown away.
 */
public class TrackerWatch extends BroadcastReceiver {
    private static final String P = "tracker_watch";

    static String[] perms() {
        List<String> p = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 31) p.add("android.permission.BLUETOOTH_SCAN");
        p.add("android.permission.ACCESS_FINE_LOCATION");
        p.add("android.permission.ACCESS_COARSE_LOCATION");
        return p.toArray(new String[0]);
    }

    static boolean canRun(Context c) {
        for (String p : perms()) if (c.checkSelfPermission(p) != PackageManager.PERMISSION_GRANTED) return false;
        return Build.VERSION.SDK_INT < 29
                || c.checkSelfPermission("android.permission.ACCESS_BACKGROUND_LOCATION") == PackageManager.PERMISSION_GRANTED;
    }

    /** The person turned the watch off on purpose: PROTECT ME must respect that and not switch it back on. */
    static boolean userOff(Context c) { return c.getSharedPreferences(P, Context.MODE_PRIVATE).getBoolean("user_off", false); }

    static void setUserOff(Context c, boolean off) { c.getSharedPreferences(P, Context.MODE_PRIVATE).edit().putBoolean("user_off", off).apply(); }

    static boolean on(Context c) { return c.getSharedPreferences(P, Context.MODE_PRIVATE).getBoolean("on", false); }

    private static PendingIntent pi(Context c) {
        return PendingIntent.getBroadcast(c, 77, new Intent(c, TrackerWatch.class).setAction("com.okie.pegasaurus.TRACKER_SEEN"),
                PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0));
    }

    private static BluetoothLeScanner scanner(Context c) {
        BluetoothManager bm = c.getSystemService(BluetoothManager.class);
        BluetoothAdapter ad = bm == null ? null : bm.getAdapter();
        return ad == null || !ad.isEnabled() ? null : ad.getBluetoothLeScanner();
    }

    /** Turns the watch on (true) or off. Returns false if it couldn't start (permission or Bluetooth off). */
    static boolean set(Context c, boolean enable) {
        SharedPreferences sp = c.getSharedPreferences(P, Context.MODE_PRIVATE);
        SharedPreferences.Editor ed = sp.edit().putBoolean("on", enable).putLong("armed", System.currentTimeMillis());
        if (!enable) for (String k : sp.getAll().keySet()) if (k.startsWith("t:")) ed.remove(k);   // turning off forgets everything
        ed.apply();
        BluetoothLeScanner s = scanner(c);
        try { if (s != null) s.stopScan(pi(c)); } catch (Exception ignored) { }
        if (!enable) return true;
        if (s == null || !canRun(c)) return false;
        List<ScanFilter> f = new ArrayList<>();
        // Apple Find My, separated from its owner (status 0x12 0x19)
        f.add(new ScanFilter.Builder().setManufacturerData(0x004C, new byte[]{0x12, 0x19}, new byte[]{(byte) 0xFF, (byte) 0xFF}).build());
        // Google Find Hub tags in unwanted-tracking-protection mode (frame 0x41)
        f.add(new ScanFilter.Builder().setServiceData(TrackerActivity.uuid16(0xFEAA), new byte[]{0x41}, new byte[]{(byte) 0xFF}).build());
        try {
            s.startScan(f, new ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_POWER).build(), pi(c));
            return true;
        } catch (Exception e) { return false; }
    }

    /** Re-arms after a restart or update (a Bluetooth-chip scan doesn't survive a reboot). */
    static void rearm(Context c) { rearm(c, false); }

    /** force = true after a reboot or update: the old scan is gone for sure, so skip the 15-minute throttle. */
    static void rearm(Context c, boolean force) {
        if (!on(c)) { forgetOld(c); return; }
        long armed = c.getSharedPreferences(P, Context.MODE_PRIVATE).getLong("armed", 0);
        if (!force && System.currentTimeMillis() - armed < 15 * 60_000L) return;   // Android limits scan starts; don't restart on every screen
        set(c, true);
        forgetOld(c);
    }

    /** Deletes sightings not seen for a day (also run from the periodic job, so nothing lingers). */
    static void forgetOld(Context c) {
        SharedPreferences p = c.getSharedPreferences(P, Context.MODE_PRIVATE);
        SharedPreferences.Editor e = p.edit();
        long now = System.currentTimeMillis();
        for (String k : p.getAll().keySet()) {
            if (!k.startsWith("t:")) continue;
            String[] v = p.getString(k, "").split("\\|", -1);
            try { if (v.length < 2 || now - Long.parseLong(v[1]) > 24 * 3600_000L) e.remove(k); } catch (NumberFormatException x) { e.remove(k); }
        }
        e.apply();
    }

    @Override
    public void onReceive(Context c, Intent i) {
        if (!"com.okie.pegasaurus.TRACKER_SEEN".equals(i.getAction())) return;
        List<ScanResult> rs = i.getParcelableArrayListExtra(BluetoothLeScanner.EXTRA_LIST_SCAN_RESULT);
        if (rs == null || rs.isEmpty()) return;
        PendingResult pr = goAsync();   // finding a fresh position can take a few seconds
        new Thread(() -> {
            try { handle(c, rs); } catch (Throwable ignored) { }
            pr.finish();
        }).start();
    }

    private static synchronized void handle(Context c, List<ScanResult> rs) {
        forgetOld(c);   // clean up first, so it can't erase what this batch saves
        String place = null;
        boolean placeTried = false;   // only look up the place once a tag actually counts (not on every advertisement)
        SharedPreferences p = c.getSharedPreferences(P, Context.MODE_PRIVATE);
        SharedPreferences.Editor e = p.edit();
        long now = System.currentTimeMillis();
        for (ScanResult r : rs) {
            String addr = r.getDevice().getAddress();
            if (addr == null) continue;
            byte[] apple = r.getScanRecord() == null ? null : r.getScanRecord().getManufacturerSpecificData(0x004C);
            if (apple != null && apple.length >= 3) {
                int type = ((apple[2] & 0xFF) >> 4) & 0x3;
                if (type == 0 || type == 3) continue;   // iPhones/iPads and AirPods: not item trackers
            }
            // stored as: firstSeen|lastSeen|count|place1,place2,...|alerted
            String[] v = p.getString("t:" + addr, "").split("\\|", -1);
            long first = now, last = 0;
            int count = 0;
            String places = "";
            boolean alerted = false;
            if (v.length >= 5) {
                try {
                    first = Long.parseLong(v[0]); last = Long.parseLong(v[1]); count = Integer.parseInt(v[2]);
                    places = v[3]; alerted = "1".equals(v[4]);
                } catch (NumberFormatException x) { first = now; last = 0; count = 0; places = ""; alerted = false; }
            }
            if (now - first > 24 * 3600_000L) { first = now; count = 0; places = ""; alerted = false; }
            if (now - last < 60_000) continue;   // the chip reports bursts: count at most once a minute
            count++;
            if (!placeTried) { placeTried = true; place = place(c); }
            if (place != null && farFromAll(place, places))
                places = places.isEmpty() ? place : places + "," + place;
            int nPlaces = places.isEmpty() ? 0 : places.split(",").length;
            if (!alerted && count >= 3 && now - first >= 30 * 60_000L && nPlaces >= 2) {
                alerted = true;
                ScanJob.notify(c, ScanJob.uniqueId(9), "⚠ A tracker may be following you",
                        "A Bluetooth tracker that is away from its owner has been near you in " + nPlaces + " places over "
                                + ((now - first) / 60_000) + " minutes. Open Pegasaurus → Find hidden trackers and hunt it.", true);
            }
            e.putString("t:" + addr, first + "|" + now + "|" + count + "|" + places + "|" + (alerted ? "1" : "0"));
        }
        e.apply();
    }

    /** A new place must not touch an existing one, so drifting across a square's edge at home doesn't count as moving. */
    static boolean farFromAll(String place, String places) {
        if (places.isEmpty()) return true;
        String[] a = place.split(":");
        for (String q : places.split(",")) {
            String[] b = q.split(":");
            try {
                if (Math.abs(Long.parseLong(a[0]) - Long.parseLong(b[0])) + Math.abs(Long.parseLong(a[1]) - Long.parseLong(b[1])) < 2) return false;
            } catch (Exception ignored) { return false; }
        }
        return true;
    }

    /**
     * A rough ~1 km area code from the phone's position. Uses a recent last-known fix; if there is none, asks Android
     * once for a current low-power fix (Android 11+, waits at most 10 seconds). Only the rounded code is returned and
     * kept; the position itself is never stored.
     */
    private static String place(Context c) {
        try {
            LocationManager lm = c.getSystemService(LocationManager.class);
            if (lm == null) return null;
            Location best = null;
            for (String prov : lm.getProviders(true)) {
                Location l = lm.getLastKnownLocation(prov);
                if (l != null && (best == null || l.getTime() > best.getTime())) best = l;
            }
            if (best == null || System.currentTimeMillis() - best.getTime() > 20 * 60_000L) {
                SharedPreferences tp = c.getSharedPreferences(P, Context.MODE_PRIVATE);
                long now = System.currentTimeMillis();
                if (now - tp.getLong("fix_try", 0) > 5 * 60_000L) {   // asking for a fix costs battery: at most every 5 min
                    tp.edit().putLong("fix_try", now).apply();
                    best = currentFix(lm);
                }
            }
            if (best == null || System.currentTimeMillis() - best.getTime() > 20 * 60_000L) return null;
            if (best.hasAccuracy() && best.getAccuracy() > 150) return null;   // a wandering fix would fake a "new place"
            return Math.round(best.getLatitude() * 100) + ":" + Math.round(best.getLongitude() * 100);
        } catch (Exception e) { return null; }
    }

    private static Location currentFix(LocationManager lm) {
        if (Build.VERSION.SDK_INT < 30) return null;
        String prov = lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER) ? LocationManager.NETWORK_PROVIDER
                : lm.isProviderEnabled(LocationManager.FUSED_PROVIDER) ? LocationManager.FUSED_PROVIDER
                : lm.isProviderEnabled(LocationManager.GPS_PROVIDER) ? LocationManager.GPS_PROVIDER : null;
        if (prov == null) return null;
        final Location[] got = new Location[1];
        final java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
        android.os.CancellationSignal cancel = new android.os.CancellationSignal();
        java.util.concurrent.ExecutorService ex = java.util.concurrent.Executors.newSingleThreadExecutor();
        try {
            lm.getCurrentLocation(prov, cancel, ex, l -> { got[0] = l; done.countDown(); });
            if (!done.await(10, java.util.concurrent.TimeUnit.SECONDS)) cancel.cancel();
        } catch (Exception ignored) {
            cancel.cancel();
        } finally {
            ex.shutdown();
        }
        return got[0];
    }
}
