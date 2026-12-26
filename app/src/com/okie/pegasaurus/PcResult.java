package com.okie.pegasaurus;

import android.content.Context;
import android.os.Environment;

import org.json.JSONObject;

import java.io.File;
import java.nio.charset.StandardCharsets;

/**
 * Reads the PC scan results. pegasaurus.py hands them to PcImport with a broadcast only adb can send, and PcImport
 * keeps them in the app's private storage, where no other app can read or change them.
 * Older versions of the PC helper left a copy in Download/Pegasaurus/pc-scan.json: if that file is still there it's
 * read once (only when there's no private copy yet) and then deleted, because other apps can read it.
 */
final class PcResult {
    static final String NAME = "pc-scan.json";

    static File privateFile(Context c) {
        return new File(c.getFilesDir(), NAME);
    }

    /** The old shared copy (earlier PC helper versions). */
    static File legacyFile() {
        return new File(Environment.getExternalStorageDirectory(), "Download/Pegasaurus/" + NAME);
    }

    static JSONObject load(Context c) {
        File p = privateFile(c);
        JSONObject fromPrivate = p.isFile() ? parse(p) : null;
        File old = legacyFile();
        if (FileScanner.hasAccess(c) && old.isFile()) {
            if (fromPrivate == null) {
                JSONObject legacy = parse(old);
                if (legacy != null) {
                    try {
                        legacy.put("legacy", true);   // came from shared storage, which other apps can write
                        PcImport.write(p, legacy.toString().getBytes(StandardCharsets.UTF_8));
                        fromPrivate = legacy;
                    } catch (Exception ignored) { }
                }
            }
            old.delete();
        }
        return fromPrivate;
    }

    private static JSONObject parse(File f) {
        if (!f.isFile() || f.length() > 2_000_000) return null;
        try {
            return new JSONObject(new String(PcImport.read(f), StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }
}
