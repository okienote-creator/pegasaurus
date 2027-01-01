package com.okie.pegasaurus;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.Context;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.AppRecord;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/**
 * AI-era checks:
 *  1. Fake AI apps: named after ChatGPT, Gemini, Claude, DeepSeek, Copilot… but not the real one (a top way malware spreads now).
 *  2. AI apps that can see or control your whole screen (Accessibility, notification access), so an AI agent, or whoever
 *     tricks it with a booby-trapped message or web page ("prompt injection"), could read and do anything on the phone.
 */
final class AiGuard {
    /** brand word in the app's name → the real apps' package names (extendable from the live rules feed). */
    static final Map<String, String[]> OFFICIAL = new LinkedHashMap<>();
    static {
        OFFICIAL.put("chatgpt", new String[]{"com.openai.chatgpt"});
        OFFICIAL.put("openai", new String[]{"com.openai.chatgpt", "com.openai.sora"});
        OFFICIAL.put("gemini", new String[]{"com.google.android.apps.bard", "com.google.android.googlequicksearchbox", "com.google.android.apps.googleassistant",
                "com.gemini.android.app" /* Gemini crypto exchange: different company, not an AI fake */});
        OFFICIAL.put("claude", new String[]{"com.anthropic.claude"});
        OFFICIAL.put("deepseek", new String[]{"com.deepseek.chat"});
        OFFICIAL.put("copilot", new String[]{"com.microsoft.copilot", "com.microsoft.office.officehubrow", "com.microsoft.emmx",
                "com.microsoft.office.outlook", "com.microsoft.teams", "com.github.android"});
        OFFICIAL.put("perplexity", new String[]{"ai.perplexity.app.android", "ai.perplexity.comet"});
        OFFICIAL.put("grok", new String[]{"ai.x.grok"});
        OFFICIAL.put("sora", new String[]{"com.openai.sora"});
        OFFICIAL.put("meta ai", new String[]{"com.facebook.stella", "com.facebook.katana", "com.instagram.android", "com.whatsapp", "com.facebook.orca"});
        OFFICIAL.put("kimi", new String[]{"com.moonshot.kimichat"});
        OFFICIAL.put("qwen", new String[]{"ai.qwenlm.chat.android", "com.tongyi.intl"});
        OFFICIAL.put("replika", new String[]{"ai.replika.app"});
        OFFICIAL.put("socratic", new String[]{"com.google.socratic"});
        OFFICIAL.put("midjourney", new String[]{});
    }
    /** AI words in an app's name, matched as whole words only (so Airbnb, AirDroid and Dubai apps aren't "AI apps"). */
    static final Set<String> COMMON_WORD_BRANDS = new HashSet<>(java.util.Arrays.asList("claude", "sora", "gemini", "copilot", "kimi"));

    static final java.util.regex.Pattern AI_WORDS = java.util.regex.Pattern.compile(
            "\\b(ai|gpt|chatbot|assistant|agent|copilot|gemini|claude|deepseek|llm|autopilot|jarvis|auto click|autoclick|automate)\\b",
            java.util.regex.Pattern.CASE_INSENSITIVE);

    static void check(Context c, ScanResult r, List<AppRecord> apps) {
        r.checked.add("Fake AI apps (look-alike ChatGPT, Gemini, Claude, DeepSeek, Copilot…)");
        r.checked.add("AI apps that can see or control your screen");
        Map<String, String[]> official = new LinkedHashMap<>(OFFICIAL);
        JSONObject extra = LiveRules.get(c).optJSONObject("ai_official");
        if (extra != null) for (java.util.Iterator<String> it = extra.keys(); it.hasNext(); ) {
            String k = it.next();
            JSONArray a = extra.optJSONArray(k);
            if (a == null || k.trim().length() < 4) continue;   // a blank or tiny brand name would match every app
            String[] v = new String[a.length()];
            for (int i = 0; i < v.length; i++) v[i] = a.optString(i);
            official.putIfAbsent(k.toLowerCase(Locale.ROOT), v);   // feed can add brands, never replace built-in lists
        }
        Map<String, java.util.regex.Pattern> brandWord = new java.util.HashMap<>();   // brand names match as whole words only
        for (String b : official.keySet())
            brandWord.put(b, java.util.regex.Pattern.compile("(^|[^a-z0-9])" + java.util.regex.Pattern.quote(b) + "([^a-z0-9]|$)"));

        Set<String> acc = new HashSet<>();
        try {
            AccessibilityManager am = (AccessibilityManager) c.getSystemService(Context.ACCESSIBILITY_SERVICE);
            for (AccessibilityServiceInfo si : am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK))
                if (si.getResolveInfo() != null) acc.add(si.getResolveInfo().serviceInfo.packageName);
        } catch (Exception ignored) { }
        String nl = Settings.Secure.getString(c.getContentResolver(), "enabled_notification_listeners");
        Set<String> notif = new HashSet<>();
        if (nl != null) for (String s : nl.split(":")) if (s.contains("/")) notif.add(s.substring(0, s.indexOf('/')));

        java.util.List<AppRecord> aiApps = new java.util.ArrayList<>();
        Set<String> trusted = Prefs.trusted(c);   // "it won't be flagged again": still in the inventory and the chaining check
        for (AppRecord a : apps) {
            // built-in AI (Gemini, Galaxy AI) still counts for the inventory and the AI-chaining check: it reads other apps too
            if (a.system) { if (BUILTIN_AI.contains(a.pkg) && (acc.contains(a.pkg) || notif.contains(a.pkg) || a.updatedSystem)) aiApps.add(a); continue; }
            String name = (" " + a.label + " ").toLowerCase(Locale.ROOT);
            String pk = a.pkg.toLowerCase(Locale.ROOT);
            boolean fromStore = Scanner.trustedInstaller(c.getPackageManager(), a);

            // 1. Fake / look-alike AI apps
            if (!trusted.contains(a.pkg)) for (Map.Entry<String, String[]> e : official.entrySet()) {
                String brand = e.getKey();
                if (!brandWord.get(brand).matcher(name).find()) continue;
                // some brand names are everyday words or first names (Claude, Sora, Gemini, Copilot, Kimi): only an AI app counts
                if (COMMON_WORD_BRANDS.contains(brand)) {
                    // judge "is it an AI app?" with the brand word itself taken out ("Claude Monet Wallpapers" isn't)
                    String rest = brandWord.get(brand).matcher(name).replaceAll(" ");
                    String restPkg = a.pkg.toLowerCase(Locale.ROOT).replace(brand, "");
                    boolean exactName = !fromStore && name.trim().matches("(?i)" + java.util.regex.Pattern.quote(brand) + "(\\s*\\d+)?");
                    boolean makerPkg = restPkg.matches(".*(openai|anthropic|google|microsoft|moonshot|bard).*");
                    boolean sideloaded = !fromStore && !Scanner.copiedFromOldPhone(c.getPackageManager(), a);
                    if (!exactName && !makerPkg && !sideloaded
                            && !AI_WORDS.matcher(rest).find() && !AI_WORDS.matcher(restPkg.replace('.', ' ')).find()) continue;
                }
                boolean real = false;
                for (String o : e.getValue()) if (o.equals(a.pkg)) real = true;
                if (real) break;
                String nice = brand.substring(0, 1).toUpperCase(Locale.ROOT) + brand.substring(1);
                boolean copied = Scanner.copiedFromOldPhone(c.getPackageManager(), a);
                boolean storeLike = fromStore || copied;   // a Smart Switch copy of a store app is as good as the store
                Finding f = new Finding(storeLike ? Sev.LOW : Sev.HIGH,
                        (storeLike ? "Not the official " : "Fake ") + nice + " app: " + a.label,
                        storeLike
                                ? "This app uses the " + nice + " name but isn't made by the real company. Many are harmless "
                                  + "add-ons; some steal what you type into them. "
                                  + (copied ? "It was copied over from your old phone by Smart Switch, so it came from wherever the "
                                  + "old phone got it. If you don't remember getting it from the Play Store, remove it."
                                  : "Check the developer name in the store.")
                                : "This app copies the " + nice + " name and was NOT installed from an app store. Fake AI apps "
                                  + "are one of the most common ways spyware and banking malware get onto phones right now. "
                                  + "Remove it and get the real app from the Play Store."
                                  + (copied ? " (It was copied over from your old phone by Smart Switch, so it came from wherever "
                                  + "the old phone got it.)" : ""));
                f.pkg = a.pkg;
                if (!storeLike) f.knownThreat = false;
                // a brand that only the downloaded feed added never puts a Remove button on a store (or Smart Switch) app
                // a brand that only the online feed added never puts Remove on a Smart Switch copy (a hacked feed can't push removals)
                if (!fromStore && !(copied && !OFFICIAL.containsKey(brand))) f.act(new Act(Act.UNINSTALL, "Remove", a.pkg, null));
                f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
                Scanner.findingFor(r, f);
                break;
            }

            // 2. AI apps with whole-screen powers
            boolean ai = isAi(a);
            if (ai) aiApps.add(a);
            if (!ai || trusted.contains(a.pkg)) continue;
            boolean seesScreen = acc.contains(a.pkg), readsNotifs = notif.contains(a.pkg);
            if (!seesScreen && !readsNotifs) continue;
            Finding f = new Finding(seesScreen ? Sev.MEDIUM : Sev.LOW,
                    "AI app can " + (seesScreen ? "see and control your whole screen" : "read all your notifications") + ": " + a.label,
                    (seesScreen
                            ? "It can read every app (texts, bank, passwords as you type) and tap buttons for you. "
                            : "It reads every notification: texts, codes, emails. ")
                            + "AI assistants can also be tricked by a booby-trapped message, email or web page into doing things "
                            + "you didn't ask (\"prompt injection\"). Keep this only if you use it on purpose, and turn the access "
                            + "off when you don't need it.");
            f.pkg = a.pkg;
            f.act(Act.open(seesScreen ? "Turn off screen access" : "Turn off notification access",
                    Scanner.settings(seesScreen ? Settings.ACTION_ACCESSIBILITY_SETTINGS : "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS")));
            f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
            Scanner.findingFor(r, f);
        }
        inventory(c, r, aiApps, acc, notif);
        AiXray.check(c, r, aiApps, acc, notif);
        keyboardAndAssistant(c, r, apps);
        takeoverPattern(c, r, apps, acc);
        hiddenAiModels(c, r, apps);
        AiCatalog.check(c, r, apps);
    }

    /** Built-in list of documented malicious AI-themed apps (each traced to a public report). */
    /** Built-in AI that can read other apps (matched by exact package, never by name). */
    static final Set<String> BUILTIN_AI = new HashSet<>(java.util.Arrays.asList(
            "com.google.android.apps.bard", "com.google.android.apps.googleassistant", "com.google.android.googlequicksearchbox",
            "com.samsung.android.bixby.agent", "com.google.android.as", "com.samsung.android.app.galaxyai"));

    static final Map<String, String> KNOWN_BAD = new LinkedHashMap<>();
    static {
        KNOWN_BAD.put("com.vgsupervision_kit29", "Payload of a fake \"DeepSeek\" app that installs the OctoV2 banking trojan "
                + "(K7 Labs, 2025). It steals banking logins and can control the phone. Remove it, then change your bank password "
                + "from another device.");
        KNOWN_BAD.put("com.openai.dalle3umagic", "Fake ChatGPT/DALL-E clone reported as adware by Malwarebytes (Nov 2025). "
                + "Not made by OpenAI.");
    }

    static boolean isAi(AppRecord a) {
        String name = (" " + a.label + " ").toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9 ]", " ");
        String pk = a.pkg.toLowerCase(Locale.ROOT);
        if (AI_WORDS.matcher(name).find()) return true;
        for (String w : new String[]{"chatgpt", "openai", "gemini", "claude", "deepseek", "copilot", "perplexity", "grok",
                "chatbot", "aichat", "chatai", "gpt", "replika", "character", "anthropic", "mistral", "qwen", "kimi"})
            if (pk.contains(w)) return true;
        if (java.util.Arrays.asList(pk.split("\\.")).contains("llm")) return true;   // whole segment only (not "fullmoon" etc.)
        return pk.endsWith(".ai") || pk.contains(".ai.") || pk.startsWith("ai.");
    }

    /** "AI apps on your phone": every one, with what it can reach. */
    private static void inventory(Context c, ScanResult r, java.util.List<AppRecord> aiApps, Set<String> acc, Set<String> notif) {
        if (aiApps.isEmpty()) return;
        Finding f = new Finding(Sev.INFO, "AI apps on your phone (" + aiApps.size() + ")",
                "What each AI app can reach. Everything you type, say or show an AI app usually goes to the company's servers, "
                        + "can be kept, and may be read by staff or used for training. Don't give AI apps passwords, ID numbers, "
                        + "health or bank details. Turn off any access below that you don't need.");
        for (AppRecord a : aiApps) {
            java.util.List<String> can = new java.util.ArrayList<>();
            if (acc.contains(a.pkg)) can.add("SEES & CONTROLS SCREEN");
            if (notif.contains(a.pkg)) can.add("reads notifications");
            if (a.granted.contains("android.permission.RECORD_AUDIO")) can.add("microphone");
            if (a.granted.contains("android.permission.CAMERA")) can.add("camera");
            if (a.granted.contains("android.permission.ACCESS_FINE_LOCATION")) can.add("exact location");
            if (a.granted.contains("android.permission.READ_CONTACTS")) can.add("contacts");
            if (a.granted.contains("android.permission.READ_SMS")) can.add("texts");
            if (a.granted.contains("android.permission.READ_CALL_LOG")) can.add("call history");
            if (a.granted.contains("android.permission.READ_MEDIA_IMAGES") || a.granted.contains("android.permission.READ_EXTERNAL_STORAGE"))
                can.add("photos");
            if (a.requested.contains("android.permission.SYSTEM_ALERT_WINDOW")) can.add("draw over other apps");
            String src = a.system ? "built in" : Scanner.trustedInstaller(c.getPackageManager(), a) ? "store" : "NOT from an app store";
            f.reasons.add(a.label + " (" + src + "): " + (can.isEmpty() ? "no sensitive access" : String.join(", ", can)));
        }
        r.findings.add(f);
    }

    /** Third-party keyboards see every letter you type; the default assistant can see the screen when called. */
    private static void keyboardAndAssistant(Context c, ScanResult r, List<AppRecord> apps) {
        r.checked.add("Your keyboard and your default assistant");
        String ime = Settings.Secure.getString(c.getContentResolver(), "default_input_method");
        String asst = Settings.Secure.getString(c.getContentResolver(), "assistant");
        Set<String> trusted = Prefs.trusted(c);
        for (AppRecord a : apps) {
            if (trusted.contains(a.pkg)) continue;   // the person said they trust it
            if (ime != null && ime.startsWith(a.pkg + "/") && !a.system) {
                boolean store = Scanner.trustedInstaller(c.getPackageManager(), a) || Scanner.copiedFromOldPhone(c.getPackageManager(), a);
                Finding f = new Finding(store ? Sev.INFO : Sev.HIGH, "Your keyboard is " + a.label,
                        "A keyboard sees every letter you type, including passwords and private messages. "
                                + (store ? "This one came from an app store. Make sure you chose it on purpose, and turn off any "
                                + "\"cloud\" or AI-suggestion features you don't need."
                                : "This one did NOT come from an app store, which is a common way to steal passwords. Switch to "
                                + "your phone's built-in keyboard (Samsung Keyboard or Gboard) and remove it."));
                f.pkg = a.pkg;
                f.act(Act.open("Change keyboard", Scanner.settings(Settings.ACTION_INPUT_METHOD_SETTINGS)));
                if (!store) f.act(new Act(Act.TRUST, "I trust this app", a.pkg, null));
                Scanner.findingFor(r, f);
            }
            if (asst != null && asst.startsWith(a.pkg + "/") && !a.system) {
                Finding f = new Finding(Sev.INFO, "Your default assistant is " + a.label,
                        "When you call it (long-press the home or power button) it can see what's on your screen. Fine if you "
                                + "picked it. Turn off screen context/\"use screenshot\" in its settings if you don't need it.");
                f.pkg = a.pkg;
                f.act(Act.open("Change default assistant", Scanner.settings(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)));
                Scanner.findingFor(r, f);
            }
        }
    }

    /**
     * The phone-takeover pattern used by today's banking trojans (Herodotus, Klopatra, PromptSpy, the first Android
     * malware that uses AI to control the phone): screen control + draw over apps + internet, not from a store, and
     * not a declared accessibility tool.
     */
    private static void takeoverPattern(Context c, ScanResult r, List<AppRecord> apps, Set<String> acc) {
        r.checked.add("Phone-takeover pattern used by AI and banking malware");
        Set<String> trusted = Prefs.trusted(c);
        for (AppRecord a : apps) {
            // isAccessibilityTool() is the app's own claim (only policed on Play), so it never excuses a sideloaded app
            if (a.system || !acc.contains(a.pkg) || trusted.contains(a.pkg)) continue;
            boolean store = Scanner.trustedInstaller(c.getPackageManager(), a) || Scanner.copiedFromOldPhone(c.getPackageManager(), a);
            boolean overlay = a.requested.contains("android.permission.SYSTEM_ALERT_WINDOW");
            boolean net = a.requested.contains("android.permission.INTERNET");
            if (store || !overlay || !net) continue;
            Finding f = new Finding(Sev.HIGH, "Phone-takeover pattern: " + a.label,
                    "This app controls your screen, can draw invisible layers over other apps, uses the internet, and wasn't "
                            + "installed from an app store. That's exactly how today's banking trojans work (including PromptSpy, "
                            + "which uses AI to steer the phone). If you don't know exactly why you installed it, turn its "
                            + "Accessibility off now, then remove it, and change your bank and email passwords from another device.");
            f.pkg = a.pkg;
            f.act(Act.open("Turn off its screen control", Scanner.settings(Settings.ACTION_ACCESSIBILITY_SETTINGS)));
            f.act(new Act(Act.UNINSTALL, "Remove", a.pkg, null));
            f.act(new Act(Act.TRUST, "I trust this app", a.pkg, null));
            Scanner.findingFor(r, f);
        }
    }

    /**
     * SparkCat-style: an app NOT from a store that hides a text-reading AI model and can read your photos
     * (used to find crypto recovery phrases and passwords in screenshots).
     */
    private static void hiddenAiModels(Context c, ScanResult r, List<AppRecord> apps) {
        r.checked.add("Hidden AI models in apps from outside the app store");
        int looked = 0;
        Set<String> trusted = Prefs.trusted(c);
        for (AppRecord a : apps) {
            if (a.system || trusted.contains(a.pkg) || Scanner.trustedInstaller(c.getPackageManager(), a)
                    || Scanner.copiedFromOldPhone(c.getPackageManager(), a)) continue;
            boolean photos = a.granted.contains("android.permission.READ_MEDIA_IMAGES") || a.granted.contains("android.permission.READ_EXTERNAL_STORAGE")
                    || a.granted.contains("android.permission.MANAGE_EXTERNAL_STORAGE");
            if (!photos || a.sourceDir == null || looked++ > 40) continue;
            java.util.List<String> hits = new java.util.ArrayList<>();
            try (java.util.zip.ZipFile z = new java.util.zip.ZipFile(a.sourceDir)) {
                java.util.Enumeration<? extends java.util.zip.ZipEntry> en = z.entries();
                while (en.hasMoreElements() && hits.size() < 5) {
                    String n = en.nextElement().getName().toLowerCase(Locale.ROOT);
                    if (n.endsWith(".tflite") || n.endsWith(".onnx") || n.endsWith(".gguf") || n.contains("libmlkit")
                            || n.contains("mlkit/vision/text") || n.contains("text_recognition") || n.matches(".*(^|[/_.-])ocr([/_.-]|$).*"))
                        hits.add(n);
                }
            } catch (Exception ignored) { }
            if (hits.isEmpty()) continue;
            Finding f = new Finding(Sev.MEDIUM, "Hidden text-reading AI in " + a.label,
                    "This app wasn't installed from a store, can read your photos, and carries a built-in AI that reads text in "
                            + "pictures. Malware like SparkCat uses exactly this to find crypto recovery phrases and passwords in "
                            + "screenshots. Remove it unless you trust it, and never keep passwords or recovery phrases in screenshots.");
            f.pkg = a.pkg;
            f.reasons.addAll(hits);
            f.act(new Act(Act.UNINSTALL, "Remove", a.pkg, null));
            f.act(new Act(Act.TRUST, "I trust this app", a.pkg, null));
            Scanner.findingFor(r, f);
        }
    }
}
