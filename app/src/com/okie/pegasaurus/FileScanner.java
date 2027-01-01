package com.okie.pegasaurus;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.Settings;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.RandomAccessFile;
import java.security.MessageDigest;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.Sev;

/**
 * Scans every file and photo in the phone's storage:
 *  - reads each file's first bytes to see what it really is (catches apps/programs disguised as photos or documents)
 *  - fingerprints every app installer, program and zip-type file against the known spyware list
 *  - checks every photo for a program hidden after the picture data
 * Nothing leaves the phone.
 */
final class FileScanner {
    interface Progress { void update(String msg); }

    static final class Result {
        final List<Finding> findings = new ArrayList<>();
        int files, photos, fingerprinted, unreadable;
        long bytes;
        long at;
    }

    static final Set<String> ZIP_OK = new HashSet<>(Arrays.asList("zip", "apk", "xapk", "apks", "apkm", "jar", "aar",
            "docx", "xlsx", "pptx", "odt", "ods", "odp", "epub", "kmz", "3mf", "ipa", "obb", "zipx", "cbz", "mtz",
            "itz", "sketch", "vsdx", "numbers", "pages", "key", "xps", "oxps", "mcpack", "mcworld", "pkpass", "hwpx",
            "crx", "xpi", "whl", "nupkg", "usdz", "ora", "kra", "lpkg", "dwfx", "aab"));
    static final Set<String> EXEC_OK = new HashSet<>(Arrays.asList("so", "dex", "odex", "vdex", "oat", "art", "bin",
            "elf", "out", "o", "ko", "jar", "apk"));
    static final Set<String> PHOTO = new HashSet<>(Arrays.asList("jpg", "jpeg", "png", "webp", "gif", "heic", "heif", "bmp", "dng"));
    /** Office/e-book files are zips too, but never hold an Android app: one inside is disguised. */
    static final Set<String> DOC_ZIP = new HashSet<>(Arrays.asList("docx", "xlsx", "pptx", "odt", "ods", "odp", "epub",
            "pages", "numbers", "key", "xps", "oxps", "hwpx"));
    static final Set<String> MEDIA_DOC = new HashSet<>(Arrays.asList("jpg", "jpeg", "png", "webp", "gif", "heic", "heif", "bmp",
            "mp4", "mkv", "mov", "3gp", "avi", "webm", "mp3", "m4a", "aac", "wav", "ogg", "opus", "amr", "flac", "pdf",
            "txt", "doc", "xls", "ppt", "rtf", "csv", "vcf", "html", "htm", "json", "xml", "ics", "srt", "dng"));

    private final Context c;
    private final ThreatDb db;
    private final Progress progress;
    private final Map<String, String> cache = new HashMap<>(), newCache = new HashMap<>();

    FileScanner(Context c, Progress p) {
        this.c = c.getApplicationContext();
        this.db = ThreatDb.get(c);
        this.progress = p;
    }

    static boolean hasAccess(Context c) {
        if (Build.VERSION.SDK_INT >= 30) return Environment.isExternalStorageManager();
        return c.checkSelfPermission("android.permission.READ_EXTERNAL_STORAGE") == android.content.pm.PackageManager.PERMISSION_GRANTED;
    }

    static Intent accessIntent(Context c) {
        if (Build.VERSION.SDK_INT >= 30)
            return new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:" + c.getPackageName()))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        return null;
    }

    Result run() {
        Result r = new Result();
        r.at = System.currentTimeMillis();
        loadCache();
        zeroClick.clear();
        antidote.clear();
        List<String> installers = new ArrayList<>(), disguised = new ArrayList<>(), programs = new ArrayList<>(),
                stego = new ArrayList<>();
        Set<File> roots = new HashSet<>();
        roots.add(Environment.getExternalStorageDirectory());
        File[] ext = c.getExternalFilesDirs(null);   // SD cards: /storage/XXXX-XXXX/Android/data/<pkg>/files
        if (ext != null) for (File f : ext) {
            if (f == null) continue;
            String p = f.getAbsolutePath();
            int i = p.indexOf("/Android/");
            if (i > 0) roots.add(new File(p.substring(0, i)));
        }
        ArrayDeque<File> stack = new ArrayDeque<>(roots);
        Set<String> seen = new HashSet<>();
        while (!stack.isEmpty()) {
            File dir = stack.pop();
            String dp = dir.getAbsolutePath();
            if (!seen.add(dp)) continue;
            File[] kids = dir.listFiles();
            if (kids == null) continue;
            for (File f : kids) {
                if (f.isDirectory()) {
                    String n = f.getName();
                    if (n.equals("data") && dp.endsWith("/Android")) continue;   // other apps' private data (blocked)
                    if (n.equals("obb") && dp.endsWith("/Android")) continue;
                    stack.push(f);
                    continue;
                }
                r.files++;
                r.bytes += f.length();
                if (r.files % 200 == 0) say("Scanning files… " + r.files + " checked (" + (r.bytes >> 20) + " MB)");
                try {
                    checkFile(f, r, installers, disguised, programs, stego);
                } catch (Throwable e) {   // includes OutOfMemoryError: one odd file must never stop the scan
                    r.unreadable++;
                }
            }
        }
        saveCache();

        if (!installers.isEmpty()) {
            Finding fd = new Finding(Sev.LOW, installers.size() + " app installer file(s) in your storage",
                    "These .apk files can install an app. If you don't know where one came from, delete it. Spyware is often "
                            + "installed from a file like this.");
            fd.reasons.addAll(installers);
            r.findings.add(fd);
        }
        if (!disguised.isEmpty()) {
            Finding fd = new Finding(Sev.HIGH, disguised.size() + " app(s) or program(s) disguised as other files",
                    "These files have a photo, video or document name, but inside they're an app or a program. That's a "
                            + "classic trick to sneak spyware past you. Don't open them; delete them unless you know exactly what they are.");
            fd.reasons.addAll(disguised);
            r.findings.add(fd);
        }
        if (!stego.isEmpty()) {
            Finding fd = new Finding(Sev.HIGH, stego.size() + " photo(s) with a program hidden inside",
                    "After the picture data, these photos carry an app or program. Normal photos never do. Someone may be "
                            + "using them to smuggle code onto the phone. Delete them unless you created them on purpose.");
            fd.reasons.addAll(stego);
            r.findings.add(fd);
        }
        if (!zeroClick.isEmpty()) {
            Finding fd = new Finding(Sev.HIGH, zeroClick.size() + " file(s) shaped like a zero-click spyware attack",
                    "These match how researchers found real zero-click spyware arriving: a raw camera image (DNG/TIFF) disguised "
                            + "with a WhatsApp-style .jpg name and/or carrying a hidden zip of programs (the LANDFALL spyware that "
                            + "targeted Samsung phones, Unit 42 2025). Don't open or share "
                            + "them. Save the report as evidence, update your phone, and contact a helpline like Access Now "
                            + "(help@accessnow.org) for a full forensic check before deleting.");
            // a strong warning, but a pattern match, not a fingerprint match: not marked as "known spyware"
            fd.reasons.addAll(zeroClick);
            fd.gov = true;   // forensic evidence: alerts stay neutral and never say "delete"
            r.findings.add(fd);
        }
        if (!antidote.isEmpty()) {
            Finding fd = new Finding(Sev.INFO, "A \"MemosForNotes\" file is on this phone",
                    "This is not a sign of spyware. Researchers (Lookout, 2017) found that the Android version of Pegasus "
                            + "(Chrysaor) deletes itself when it sees a file with this name, so some people create it on purpose "
                            + "as a shield. If you didn't make it, another app or person did; it does no harm. Leave it.");
            fd.reasons.addAll(antidote);
            r.findings.add(fd);
        }
        if (!programs.isEmpty()) {
            Finding fd = new Finding(Sev.MEDIUM, programs.size() + " program file(s) in your storage",
                    "Raw Android programs (DEX or Linux executables) don't belong in your normal folders. They may be "
                            + "left by a developer tool or game mod, or by a hacking tool.");
            fd.reasons.addAll(programs);
            r.findings.add(fd);
        }
        Finding sum = new Finding(Sev.INFO, "Files & photos scanned: " + r.files,
                String.format(Locale.US, "%d files (%.1f GB) checked, including %d photos. %d app/program/zip files "
                                + "fingerprinted against %d known spyware files.%s", r.files, r.bytes / 1e9, r.photos,
                        r.fingerprinted, db.sha.size(),
                        r.unreadable > 0 ? " " + r.unreadable + " files couldn't be read." : ""));
        r.findings.add(sum);
        return r;
    }

    /** Image files built like the LANDFALL zero-click exploit (Unit 42, 2025). */
    final List<String> zeroClick = new ArrayList<>();
    /** "MemosForNotes" files: Chrysaor's own uninstall trigger. */
    final List<String> antidote = new ArrayList<>();

    private void say(String s) { if (progress != null) progress.update(s); }

    private static String ext(String name) {
        int i = name.lastIndexOf('.');
        return i < 0 ? "" : name.substring(i + 1).toLowerCase(Locale.ROOT);
    }

    private static String shortPath(File f) {
        String p = f.getAbsolutePath();
        return p.replaceFirst("^/storage/emulated/0/", "").replaceFirst("^/sdcard/", "");
    }

    private void checkFile(File f, Result r, List<String> installers, List<String> disguised, List<String> programs,
                           List<String> stego) throws Exception {
        long len = f.length();
        // Chrysaor (Pegasus for Android) uninstalls ITSELF when it sees this file (Lookout 2017): it's a kill switch, not a trace.
        // Checked before the size test: people usually create it empty.
        if (f.getName().equals("MemosForNotes")) antidote.add(shortPath(f) + " (" + human(len) + ")");
        if (len < 4) return;
        String e = ext(f.getName());
        byte[] head = new byte[64];
        int n;
        try (InputStream in = new FileInputStream(f)) { n = in.read(head); }
        if (n < 4) return;
        boolean zip = head[0] == 'P' && head[1] == 'K' && head[2] == 3 && head[3] == 4;
        boolean dex = head[0] == 'd' && head[1] == 'e' && head[2] == 'x' && head[3] == '\n';
        boolean elf = head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F';
        boolean jpeg = (head[0] & 0xFF) == 0xFF && (head[1] & 0xFF) == 0xD8;
        boolean png = (head[0] & 0xFF) == 0x89 && head[1] == 'P' && head[2] == 'N' && head[3] == 'G';
        String where = shortPath(f) + " (" + human(len) + ")";
        boolean tiff = (head[0] == 'I' && head[1] == 'I' && head[2] == 0x2A && head[3] == 0)
                || (head[0] == 'M' && head[1] == 'M' && head[2] == 0 && head[3] == 0x2A);
        if (tiff && len < 256L * 1024 * 1024 && (PHOTO.contains(e) || e.equals("tif") || e.equals("tiff") || e.isEmpty())) {
            boolean jpgName = e.equals("jpg") || e.equals("jpeg");
            String key = "z|" + f.getAbsolutePath() + "|" + len + "|" + f.lastModified();
            String v = cache.get(key);
            if (v == null) v = tailHasZipWithLib(f, len) ? "hidden" : "clean";
            newCache.put(key, v);
            boolean zipTail = "hidden".equals(v);
            if (zipTail) zeroClick.add(where + ": raw image with a hidden zip of programs attached");
            else if (jpgName && f.getAbsolutePath().toLowerCase(Locale.US).contains("whatsapp"))
                zeroClick.add(where + ": raw DNG/TIFF camera file disguised as a WhatsApp .jpg");
            r.photos++;
            return;
        }

        if (zip || dex || elf || e.equals("apk") || e.equals("xapk") || e.equals("apks")) {
            boolean apk = false;
            if (zip) {
                // reading the zip directory costs up to 1 MB per file: remembered like the other checks (path|size|time)
                String key = "a|" + f.getAbsolutePath() + "|" + len + "|" + f.lastModified();
                String v = cache.get(key);
                if (v == null) v = looksLikeApk(f) ? "apk" : "zip";
                newCache.put(key, v);
                apk = "apk".equals(v);
            }
            String sha = fingerprint(f, len);
            if (sha != null) r.fingerprinted++;
            Integer fam = sha == null ? null : db.sha.get(sha);
            if (fam != null) {
                ThreatDb.Family fm = db.families.get(fam);
                boolean gov = fm.isSpyware();   // government-grade (mercenary) spyware: the file is evidence, never offered for deletion
                Finding fd = new Finding(Sev.HIGH, "Spyware file found: " + f.getName(),
                        "This file is a known copy of " + fm.name + " (" + fm.kind() + "), matched by its fingerprint. "
                                + "If it's an installer, someone may have used it to install spyware here. "
                                + (gov ? "Don't delete it yet (evidence). Contact Access Now's free helpline (accessnow.org/help) "
                                        + "or Amnesty Security Lab."
                                        : "Check the app list above, then delete the file. Save the report first if you may need evidence."));
                fd.knownThreat = true;
                fd.gov = gov;
                fd.reasons.add(where);
                fd.reasons.add("SHA-256 " + sha);
                if (!gov) fd.act(new Act(Act.DELETE_FILE, "Delete file", f.getAbsolutePath(), null));
                r.findings.add(fd);
                return;
            }
            // only a photo/video/music/document name hiding an app counts as disguised; .crdownload, .part, .tmp or no
            // extension is usually a half-finished download, so it goes in the plain installers list instead
            if ((zip && apk && (MEDIA_DOC.contains(e) || DOC_ZIP.contains(e))) || ((dex || elf) && MEDIA_DOC.contains(e))) {
                disguised.add(where + " is really " + (apk ? "an Android app" : dex ? "an Android program" : zip ? "a zip" : "a Linux program"));
            } else if (apk || e.equals("apk") || e.equals("xapk") || e.equals("apks")) {
                installers.add(where);
            } else if ((dex || elf) && !EXEC_OK.contains(e)) {
                programs.add(where);
            }
            return;
        }
        if (PHOTO.contains(e) || jpeg || png) {
            r.photos++;
            if ((jpeg || png) && len < 64L * 1024 * 1024) {
                String key = f.getAbsolutePath() + "|" + len + "|" + f.lastModified();
                String v = cache.get(key);
                if (v == null) v = hasHiddenProgram(f, len, jpeg) ? "hidden" : "clean";
                newCache.put(key, v);
                if ("hidden".equals(v)) stego.add(where);
            }
        }
    }

    private static boolean looksLikeApk(File f) {
        // AndroidManifest.xml and classes.dex names live in the zip directory at the end of the file.
        try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
            long len = raf.length();
            int tail = (int) Math.min(len, 1 << 20);
            byte[] b = new byte[tail];
            raf.seek(len - tail);
            raf.readFully(b);
            return indexOf(b, "AndroidManifest.xml".getBytes(), 0) >= 0;
        } catch (Exception e) {
            return false;
        }
    }

    /** LANDFALL appended a ZIP holding .so programs to the end of a DNG image. */
    private static boolean tailHasZipWithLib(File f, long len) {
        try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
            int tail = (int) Math.min(len, 4 << 20);
            byte[] b = new byte[tail];
            raf.seek(len - tail);
            raf.readFully(b);
            int eocd = lastIndexOf(b, new byte[]{'P', 'K', 5, 6});
            if (eocd < 0) return false;
            // only look at file names in the zip's own directory (between its first central-directory entry and its end)
            int cd = indexOf(b, new byte[]{'P', 'K', 1, 2}, 0);
            if (cd < 0 || cd > eocd) return false;
            byte[] names = java.util.Arrays.copyOfRange(b, cd, eocd);
            return indexOf(names, ".so".getBytes(), 0) >= 0 || indexOf(names, "classes.dex".getBytes(), 0) >= 0;
        } catch (Exception e) {
            return false;
        }
    }

    static final byte[][] PROGRAM_MARKS = {"AndroidManifest.xml".getBytes(), "classes.dex".getBytes(),
            {'d', 'e', 'x', '\n', '0', '3'}, {0x7F, 'E', 'L', 'F', 2, 1, 1}, {0x7F, 'E', 'L', 'F', 1, 1, 1}};
    /** How much data after the picture is searched: the start of what's attached, plus the file's last MB (zip directory). */
    static final long TAIL_HEAD = 4L << 20, TAIL_END = 1L << 20;

    /** Finds an app or program stored after the end of the picture data. Reads in 1 MB windows, never the whole photo at once. */
    private static boolean hasHiddenProgram(File f, long len, boolean jpeg) throws Exception {
        try (RandomAccessFile raf = new RandomAccessFile(f, "r")) {
            long end;
            if (jpeg) {
                end = jpegEnd(raf, len);
                // a picture we couldn't walk: search only the end of the file, where attached programs sit
                if (end < 0) return find(raf, len, Math.max(2, len - TAIL_END), PROGRAM_MARKS) >= 0;
            } else {
                end = pngEnd(raf, len);
                if (end < 0) return false;
            }
            if (len - end < 512) return false;
            long stop = Math.min(len, end + TAIL_HEAD);
            if (find(raf, stop, end, PROGRAM_MARKS) >= 0) return true;
            return stop < len && find(raf, len, Math.max(stop - 32, len - TAIL_END), PROGRAM_MARKS) >= 0;
        }
    }

    /**
     * Offset just after the JPEG's real end marker, or -1. Walks the segments (skipping each header block, such as the
     * embedded thumbnail, by its length) instead of taking the first FF D9, which is often the thumbnail's own end.
     */
    static long jpegEnd(RandomAccessFile raf, long len) throws Exception {
        long p = 2;
        byte[] buf = new byte[1 << 16];
        int guard = 0;
        while (p + 2 <= len && guard++ < 100000) {
            raf.seek(p);
            if (raf.read() != 0xFF) return -1;
            int m = raf.read();
            while (m == 0xFF) m = raf.read();   // fill bytes
            if (m < 0) return -1;
            p = raf.getFilePointer();
            if (m == 0xD9) return p;                                   // end of image
            if (m == 0x01 || (m >= 0xD0 && m <= 0xD8)) continue;       // markers without a length
            if (p + 2 > len) return -1;
            int segLen = raf.readUnsignedShort();
            if (segLen < 2) return -1;
            p += segLen;
            if (m != 0xDA) continue;                                   // header block: skip by its length
            // start of scan: picture data follows until the next real marker (FF not followed by 00, FF or a restart marker)
            long q = p, next = -1;
            while (q < len && next < 0) {
                raf.seek(q);
                int n = raf.read(buf, 0, (int) Math.min(buf.length, len - q));
                if (n < 2) return -1;
                for (int i = 0; i < n - 1; i++) {
                    if ((buf[i] & 0xFF) != 0xFF) continue;
                    int x = buf[i + 1] & 0xFF;
                    if (x == 0 || x == 0xFF || (x >= 0xD0 && x <= 0xD7)) continue;
                    next = q + i;
                    break;
                }
                if (next < 0) q += n - 1;
            }
            if (next < 0) return -1;
            p = next;
        }
        return -1;
    }

    /** Offset just after the PNG's IEND chunk, walking chunk by chunk, or -1. */
    static long pngEnd(RandomAccessFile raf, long len) throws Exception {
        long p = 8;
        while (p + 12 <= len) {
            raf.seek(p);
            long clen = raf.readInt() & 0xFFFFFFFFL;
            int type = raf.readInt();
            p += 12 + clen;
            if (type == 0x49454E44) return p <= len ? p : -1;   // "IEND"
        }
        return -1;
    }

    /** File offset of the first of the needles at or after from, or -1. */
    private static long find(RandomAccessFile raf, long len, long from, byte[][] needles) throws Exception {
        final int W = 1 << 20, OV = 32;
        byte[] b = new byte[W];
        for (long pos = from; pos < len; pos += W - OV) {
            raf.seek(pos);
            int n = (int) Math.min(W, len - pos);
            raf.readFully(b, 0, n);
            byte[] w = n == W ? b : java.util.Arrays.copyOf(b, n);
            long best = -1;
            for (byte[] nd : needles) { int i = indexOf(w, nd, 0); if (i >= 0 && (best < 0 || i < best)) best = i; }
            if (best >= 0) return pos + best;
            if (n < W) break;
        }
        return -1;
    }

    static int indexOf(byte[] h, byte[] n, int from) {
        outer:
        for (int i = Math.max(0, from); i <= h.length - n.length; i++) {
            for (int j = 0; j < n.length; j++) if (h[i + j] != n[j]) continue outer;
            return i;
        }
        return -1;
    }

    static int lastIndexOf(byte[] h, byte[] n) {
        outer:
        for (int i = h.length - n.length; i >= 0; i--) {
            for (int j = 0; j < n.length; j++) if (h[i + j] != n[j]) continue outer;
            return i;
        }
        return -1;
    }

    private String fingerprint(File f, long len) {
        if (len > 300L * 1024 * 1024) return null;
        String key = f.getAbsolutePath() + "|" + len + "|" + f.lastModified();
        String sha = cache.get(key);
        if (sha == null) {
            try (InputStream in = new FileInputStream(f)) {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] buf = new byte[1 << 16];
                int n;
                while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
                sha = Scanner.hex(md.digest());
            } catch (Exception e) {
                return null;
            }
        }
        newCache.put(key, sha);
        return sha;
    }

    static String human(long b) {
        if (b >= 1 << 30) return String.format(Locale.US, "%.1f GB", b / 1073741824.0);
        if (b >= 1 << 20) return String.format(Locale.US, "%.1f MB", b / 1048576.0);
        if (b >= 1 << 10) return (b >> 10) + " KB";
        return b + " B";
    }

    private File cacheFile() { return new File(c.getFilesDir(), "file-fingerprints.tsv"); }

    private void loadCache() {
        try (BufferedReader br = new BufferedReader(new FileReader(cacheFile()))) {
            String l;
            while ((l = br.readLine()) != null) {
                int i = l.lastIndexOf('\t');
                if (i > 0 && l.substring(i + 1).matches("[0-9a-f]{64}|apk|zip|hidden|clean")) cache.put(l.substring(0, i), l.substring(i + 1));
            }
        } catch (Exception ignored) { }
    }

    private void saveCache() {
        // written next to it and swapped in when complete, so a save cut short can't leave half an answer behind
        File tmp = new File(cacheFile().getPath() + "." + System.nanoTime() + ".tmp");
        boolean ok = false;
        try (PrintWriter pw = new PrintWriter(new FileWriter(tmp))) {
            for (Map.Entry<String, String> e : newCache.entrySet()) pw.println(e.getKey() + "\t" + e.getValue());
            ok = !pw.checkError();
        } catch (Exception ignored) { }
        if (!ok || !tmp.renameTo(cacheFile())) tmp.delete();
    }
}
