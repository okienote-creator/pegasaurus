package com.okie.pegasaurus;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.net.wifi.WifiManager;

import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.AppRecord;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/**
 * AI X-ray. For every AI app on the phone (store, sideloaded or home-made) it reads the app's own file and checks for
 * the vulnerability classes researchers find most often in AI apps (OWASP Mobile Top 10 + OWASP LLM Top 10):
 * built-in secret keys, unencrypted traffic, debug builds, open doors other apps can use, abandoned apps.
 * Plus "AI chaining": several AI apps where one can read what the others show.
 * Plus local AI servers (Ollama / llama.cpp) left open on the phone or Wi-Fi.
 *
 * Read-only: never runs the apps, never uses any key it finds, never contacts anyone's servers. Keys are masked.
 * Results are "possible exposure", not proof of hacking.
 */
final class AiXray {
    static final Pattern[] KEYS = {
            Pattern.compile("(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}"),
            Pattern.compile("(?<![A-Za-z0-9_-])sk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
            Pattern.compile("(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,}"),
            Pattern.compile("(?<![A-Za-z0-9_])gsk_[A-Za-z0-9]{40,}"),
            Pattern.compile("AKIA[0-9A-Z]{16}"),
            Pattern.compile("-----BEGIN (?:RSA )?PRIVATE KEY"),
    };
    static final Pattern GOOGLE = Pattern.compile("AIza[0-9A-Za-z_-]{35}");
    static final String[] NAMES = {"Anthropic key", "OpenAI key", "Hugging Face token", "Groq key", "Amazon (AWS) key", "private key"};

    static String mask(String s) { return s.length() <= 12 ? s.substring(0, 4) + "…" : s.substring(0, 8) + "…" + s.substring(s.length() - 3); }

    static void check(Context c, ScanResult r, List<AppRecord> aiApps, Set<String> acc, Set<String> notif) {
        int own = 0;
        for (AppRecord a : aiApps) if (!a.system) own++;
        r.checked.add("AI X-ray: security holes inside each AI app (" + own + " apps)");
        PackageManager pm = c.getPackageManager();
        int scanned = 0;
        for (AppRecord a : aiApps) {
            if (a.system) continue;
            List<String> holes = new ArrayList<>();
            int worst = 0;  // 0 info,1 low,2 medium,3 high
            try {
                PackageInfo pi = pm.getPackageInfo(a.pkg, PackageManager.GET_PROVIDERS);
                ApplicationInfo ai = pi.applicationInfo;
                if ((ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0) { holes.add("It's a DEBUG build: anyone who plugs into the phone can read its private data (chats, logins)"); worst = 3; }
                if ((ai.flags & ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0 || ai.targetSdkVersion < 28) {
                    holes.add("Allowed to send data unencrypted, so people on the same Wi-Fi could read or change it"); worst = Math.max(worst, 2);
                }
                if ((ai.flags & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0 && android.os.Build.VERSION.SDK_INT < 31) {
                    holes.add("Its private data can be copied off with a USB backup"); worst = Math.max(worst, 1);
                }
                if (ai.targetSdkVersion < 30) { holes.add("Built for old Android (" + ai.targetSdkVersion + "), skipping newer protections"); worst = Math.max(worst, 1); }
                long ageDays = (System.currentTimeMillis() - pi.lastUpdateTime) / 86_400_000L;
                if (ageDays > 365) { holes.add("Not updated in " + (ageDays / 30) + " months, so known bugs may never get fixed"); worst = Math.max(worst, 1); }
                if (pi.providers != null) for (ProviderInfo p : pi.providers)
                    if (p.exported && p.readPermission == null && p.writePermission == null
                            && !p.name.contains("androidx") && !p.name.contains("FileProvider") && !p.name.contains("firebase")) {
                        holes.add("Has an open data door (" + p.name.substring(p.name.lastIndexOf('.') + 1) + ") other apps can use without permission");
                        worst = Math.max(worst, 2);
                        break;
                    }
            } catch (Exception ignored) { }
            if (a.sourceDir != null && scanned++ < 25) {
                for (String s : scanApk(a.sourceDir)) { holes.add(s); worst = 3; }
            }
            if (holes.isEmpty()) continue;
            Sev sev = worst >= 3 ? Sev.MEDIUM : worst == 2 ? Sev.LOW : Sev.INFO;   // possible exposure, not a confirmed attack
            Finding f = new Finding(sev, "AI X-ray: " + a.label + " has " + holes.size() + " possible weak spot(s)",
                    "These are signs of the security mistakes researchers keep finding in AI apps. They don't mean you've been hacked. "
                            + "They mean what you type into this app is less protected. Prefer the official app from a big, known company, "
                            + "and don't put passwords, IDs, health or money details into AI apps.");
            f.pkg = a.pkg;
            f.reasons.addAll(holes);
            f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
            Scanner.findingFor(r, f);
        }
        chaining(r, aiApps, acc, notif);
        localServers(c, r);
    }

    /** Reads the app's code and settings files (not running it) and looks for built-in secret keys. */
    static List<String> scanApk(String path) {
        Set<String> out = new LinkedHashSet<>();
        long budget = 48L * 1024 * 1024;
        boolean geminiCode = false;
        Set<String> seen = new java.util.HashSet<>();
        String googleKey = null;
        try (ZipFile z = new ZipFile(path)) {
            Enumeration<? extends ZipEntry> en = z.entries();
            while (en.hasMoreElements() && budget > 0) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                boolean want = n.endsWith(".dex") || n.equals("resources.arsc") || (n.startsWith("assets/") &&
                        (n.endsWith(".json") || n.endsWith(".bundle") || n.endsWith(".js") || n.endsWith(".properties") || n.endsWith(".txt")))
                        || n.endsWith("libapp.so");
                if (!want) continue;
                // stream in 64 KB chunks with overlap (never size a buffer from the zip's own header: a hostile app could lie)
                byte[] buf = new byte[1 << 16];
                String carry = "";
                try (InputStream in = z.getInputStream(e)) {
                    int k;
                    while ((k = in.read(buf)) > 0 && budget > 0 && out.size() < 4) {
                        budget -= k;
                        String text = carry + new String(buf, 0, k, java.nio.charset.StandardCharsets.ISO_8859_1);
                        if (text.contains("generativelanguage.googleapis.com") || text.contains("com/google/ai/client/generativeai")) geminiCode = true;
                        for (int i = 0; i < KEYS.length; i++) {
                            Matcher m = KEYS[i].matcher(text);
                            // same key seen again across a chunk overlap = counted once; Anthropic keys aren't re-counted as OpenAI
                            while (m.find()) {
                                if (i == 1 && m.group().startsWith("sk-ant-")) continue;
                                if (seen.add(i + ":" + m.group().substring(0, Math.min(14, m.group().length())))) out.add("Has a built-in " + NAMES[i] + " (" + mask(m.group()) + "). Anyone who copies the app can use it, "
                                    + "and it often unlocks the company's servers holding users' chats");
                                break;
                            }
                        }
                        if (googleKey == null) { Matcher g = GOOGLE.matcher(text); if (g.find()) googleKey = g.group(); }
                        carry = text.substring(Math.max(0, text.length() - 256));
                    }
                }
                if (out.size() >= 4) break;
            }
        } catch (Throwable ignored) { }   // includes OutOfMemoryError: one bad app must never stop the whole scan
        if (geminiCode && googleKey != null)
            out.add("Calls Google's Gemini straight from the phone with a built-in key (" + mask(googleKey) + "). Researchers showed such "
                    + "keys can expose users' uploaded files");
        return new ArrayList<>(out);
    }

    /** Several AI apps where one can read everything the others show = one booby-trapped message can travel between them. */
    static void chaining(ScanResult r, List<AppRecord> aiApps, Set<String> acc, Set<String> notif) {
        r.checked.add("AI chaining: AI apps that can read or control other AI apps");
        List<String> readers = new ArrayList<>();
        boolean addedReader = false;   // a reader the person installed (not the phone's own built-in AI)
        for (AppRecord a : aiApps) if (acc.contains(a.pkg) || notif.contains(a.pkg)) {
            readers.add(a.label + (a.system ? ", built in" : "") + (acc.contains(a.pkg) ? " (screen)" : " (notifications)"));
            if (!a.system && !AiGuard.BUILTIN_AI.contains(a.pkg)) addedReader = true;
        }
        if (readers.isEmpty() || aiApps.size() < 2) return;
        // only the phone's own AI reads other apps (normal on a stock Pixel or Galaxy): good to know, not a risk to raise
        Finding f = new Finding(addedReader ? Sev.MEDIUM : Sev.INFO, "AI chaining risk: " + readers.size() + " AI app(s) can read what your other " + (aiApps.size() - 1) + " AI apps show",
                "When an AI can read your screen or notifications, anything another app shows it becomes instructions it might follow. "
                        + "Researchers hijacked Gemini this way with a WhatsApp notification and a calendar invite. With several AIs on one phone, "
                        + "a booby-trapped message can hop from one to another: one reads it, another acts on it. Give screen or "
                        + "notification access to at most one AI you trust, and switch it off when you're not using it. Researchers have shown attackers can plant "
                        + "false memories in AI assistants through messages, notifications and calendar invites: open each AI's saved memories/personal context now and then, and delete "
                        + "anything you didn't tell it.");
        f.reasons.addAll(readers);
        f.act(Act.open("Review screen access", Scanner.settings(android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS)));
        r.findings.add(f);
    }

    /** Ollama / llama.cpp / LM Studio style servers left listening; on the Wi-Fi address they're reachable by anyone nearby. */
    static void localServers(Context c, ScanResult r) {
        r.checked.add("Open AI servers on this phone (Ollama, llama.cpp…)");
        int[] ports = {11434, 8080, 50052, 1234, 5001, 7860};
        String wifiIp = null;
        try {
            WifiManager wm = (WifiManager) c.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            @SuppressWarnings("deprecation") int ip = wm.getConnectionInfo().getIpAddress();
            if (ip != 0) wifiIp = String.format(Locale.US, "%d.%d.%d.%d", ip & 0xff, ip >> 8 & 0xff, ip >> 16 & 0xff, ip >> 24 & 0xff);
        } catch (Exception ignored) { }
        for (int p : ports) {
            boolean local = open("127.0.0.1", p), lan = wifiIp != null && open(wifiIp, p);
            if (!local && !lan) continue;
            String what = p == 11434 ? "Ollama" : p == 50052 ? "llama.cpp RPC server (had a remote-takeover bug in 2026)" : "an AI/web server";
            boolean ai = p == 11434 || p == 50052;   // other ports are used by plenty of normal apps too
            r.findings.add(new Finding(lan ? (ai ? Sev.HIGH : Sev.LOW) : Sev.INFO, (lan ? "Open to your whole Wi-Fi: " : "Running on this phone: ") + what + " on port " + p,
                    lan && !ai ? "Something on this phone accepts connections from anyone on your Wi-Fi on this port. Often harmless "
                            + "(file transfer, a dev tool), but if you don't know what it is, check apps that run servers (Termux, file sharing)."
                    : lan ? "Anyone on the same Wi-Fi can use it. Ollama has no password by design (CVE-2025-63389), and llama.cpp's RPC server had a "
                            + "remote-takeover bug. Stop it, or set it to listen on 127.0.0.1 only."
                            : "Only this phone can reach it. Fine if you run a local AI on purpose. Keep it updated."));
        }
    }

    private static boolean open(String host, int port) {
        try (Socket s = new Socket()) { s.connect(new InetSocketAddress(host, port), 250); return true; } catch (Exception e) { return false; }
    }
}
