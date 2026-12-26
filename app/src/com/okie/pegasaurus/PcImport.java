package com.okie.pegasaurus;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Base64;

import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Receives the PC scan results from pegasaurus.py. The manifest protects this receiver with the DUMP permission,
 * which only the adb shell and the system hold, so other apps can't send fake results. The results are kept in the
 * app's private storage (PcResult reads them from there). Large results come in numbered parts and are put back
 * together here.
 */
public final class PcImport extends BroadcastReceiver {
    static final String ACTION = "com.okie.pegasaurus.PC_RESULT";
    private static final int MAX_PARTS = 40;
    private static final int MAX_PART_LEN = 200_000;

    @Override
    public void onReceive(Context c, Intent in) {
        if (in == null || !ACTION.equals(in.getAction())) return;
        // Advisory only: getSentFromUid() is INVALID_UID unless the sender shares its identity (adb doesn't), so DUMP is
        // the real protection. It still rejects any app that does identify itself and isn't adb or the system.
        if (android.os.Build.VERSION.SDK_INT >= 34) {
            int uid = getSentFromUid();
            if (uid != 2000 && uid != 1000 && uid != android.os.Process.INVALID_UID) { setResult(1, "rejected", null); return; }
        }
        String id = in.getStringExtra("id");
        String data = in.getStringExtra("data");
        int part = in.getIntExtra("part", 0), total = in.getIntExtra("total", 1);
        if (id == null || !id.matches("[0-9]{1,20}") || data == null || data.length() > MAX_PART_LEN
                || total < 1 || total > MAX_PARTS || part < 0 || part >= total) {
            setResult(1, "rejected", null);
            return;
        }
        try {
            File dir = new File(c.getFilesDir(), "pc-import");
            if (!dir.isDirectory() && !dir.mkdirs()) throw new Exception("no folder");
            if (part == 0) {   // a new scan starts: drop leftovers of any earlier, unfinished hand-over
                File[] old = dir.listFiles();
                if (old != null) for (File f : old) f.delete();
            }
            write(new File(dir, id + "." + part), data.getBytes(StandardCharsets.US_ASCII));
            StringBuilder all = new StringBuilder();
            for (int i = 0; i < total; i++) {
                File f = new File(dir, id + "." + i);
                if (!f.isFile()) { setResult(Activity.RESULT_OK, "part " + part + " of " + total, null); return; }
                all.append(new String(read(f), StandardCharsets.US_ASCII));
            }
            String json = new String(Base64.decode(all.toString(), Base64.DEFAULT), StandardCharsets.UTF_8);
            if (json.length() > 2_000_000) throw new Exception("too big");   // PcResult won't read more than this
            new JSONObject(json);   // must be valid before it replaces the last result
            File tmp = new File(c.getFilesDir(), PcResult.NAME + ".tmp");
            write(tmp, json.getBytes(StandardCharsets.UTF_8));
            if (!tmp.renameTo(PcResult.privateFile(c))) throw new Exception("couldn't save");
            File[] left = dir.listFiles();
            if (left != null) for (File f : left) f.delete();
            setResult(Activity.RESULT_OK, "saved", null);
        } catch (Exception e) {
            setResult(1, "error " + e.getClass().getSimpleName(), null);
        }
    }

    static void write(File f, byte[] b) throws Exception {
        try (FileOutputStream out = new FileOutputStream(f)) { out.write(b); }
    }

    static byte[] read(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] b = new byte[(int) f.length()];
            int n = 0;
            while (n < b.length) { int k = in.read(b, n, b.length - n); if (k < 0) break; n += k; }
            return n == b.length ? b : java.util.Arrays.copyOf(b, n);
        }
    }
}
