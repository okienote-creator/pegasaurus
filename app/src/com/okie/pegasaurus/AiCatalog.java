package com.okie.pegasaurus;

import android.content.Context;
import android.provider.Settings;

import org.json.JSONObject;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.AppRecord;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/**
 * Documented security problems in popular apps (mostly AI), each traced to a public report. Shown only if the app is
 * installed. Extendable without an app update through the live rules feed ("app_issues").
 * Wording rule: these are documented flaws and privacy risks, never proof that someone is spying on you.
 */
final class AiCatalog {
    static final Map<String, String> LOOKALIKE = new LinkedHashMap<>();
    static final class Issue {
        final Sev sev; final String text, minVersion, source;
        Issue(Sev sev, String text, String minVersion, String source) { this.sev = sev; this.text = text; this.minVersion = minVersion; this.source = source; }
    }
    static final Map<String, Issue> ISSUES = new LinkedHashMap<>();
    private static void put(String pkg, Sev s, String text, String minVersion, String src) { ISSUES.put(pkg, new Issue(s, text, minVersion, src)); }
    static {
        String m365 = "\"FlagLeft\" bug (CVE-2026-41100/41101/41102/42832): a debug switch left on let ANY other app on the phone take "
                + "your Microsoft account login silently. Fixed in version 16.0.19822.20190. Update it in the Play Store now.";
        String msSrc = "msrc.microsoft.com (CVE-2026-41100)";
        put("com.microsoft.office.word", Sev.HIGH, m365, "16.0.19822.20190", msSrc);
        put("com.microsoft.office.excel", Sev.HIGH, m365, "16.0.19822.20190", msSrc);
        put("com.microsoft.office.powerpoint", Sev.HIGH, m365, "16.0.19822.20190", msSrc);
        put("com.microsoft.office.officehubrow", Sev.HIGH, m365, "16.0.19822.20190", msSrc);
        put("com.sohu.inputmethod.sogou", Sev.HIGH, "Sogou keyboard: its home-made encryption could be broken, so anyone on your network "
                + "could read what you type. Fixed in 11.26. Update, or switch to your phone's built-in keyboard.", "11.26", "Citizen Lab, Aug 2023");
        put("com.deepseek.chat", Sev.MEDIUM, "DeepSeek: security audit of the Android app found encryption keys built into the app, "
                + "outdated encryption and keys stored unprotected; a DeepSeek database with chat logs was left open online; data is stored "
                + "in China; banned or restricted by Italy, South Korea and others. Don't put anything private into it.", null,
                "SecurityScorecard 2025; Wiz 2025");
        put("ai.perplexity.app.android", Sev.LOW, "Perplexity: a security audit found 10 high/critical issues in the Android app "
                + "(built-in API keys, no certificate pinning). Keep it updated.", null, "Appknox 2025");
        put("ai.perplexity.comet", Sev.MEDIUM, "Comet AI browser: researchers showed hidden text on web pages and one crafted link "
                + "(\"CometJacking\") could make it steal data from your connected Gmail/Calendar. Disconnect email and calendar in its "
                + "Connectors settings and don't let it act on banking or email pages.", null, "Brave 2025; LayerX 2025");
        put("com.google.android.apps.bard", Sev.INFO, "Gemini: researchers showed booby-trapped calendar invites and WhatsApp/Slack "
                + "notifications could hijack it (patched by Google), and a 2026 trick let someone send texts from a LOCKED phone through "
                + "Gemini. Turn off \"Use Gemini without unlocking\", and in Gemini → profile → Apps turn off Phone, Messages and "
                + "WhatsApp unless you need them.", null, "SafeBreach 2025-2026; The Register Jul 2026");
        put("com.microsoft.copilot", Sev.INFO, "Copilot: one-click \"Reprompt\" links could leak your chats (patched). Be wary of "
                + "copilot links with pre-filled prompts; turn off Memory/Personalization if you don't need it.", null, "Varonis 2026");
        put("com.facebook.stella", Sev.INFO, "Meta AI: a bug let anyone read other users' prompts and answers (fixed Jan 2025), and "
                + "people's chats were published to a public feed by mistake. Check Settings → Memory and what you've shared.", null,
                "TechCrunch Jul 2025");
        put("ai.x.grok", Sev.INFO, "Grok: 370,000+ shared chats ended up searchable on Google. Never use \"share\" on a private chat.", null,
                "TechCrunch Aug 2025");
        put("ai.character.app", Sev.LOW, "Character.AI: a Dec 2024 bug logged users into strangers' accounts, exposing their chats.", null,
                "Futurism Dec 2024");
        put("com.openai.chatgpt", Sev.INFO, "ChatGPT: researchers showed a shared Google Drive file could trick connected ChatGPT into "
                + "leaking your API keys (\"AgentFlayer\", mitigated). Disconnect Connectors you don't use and turn off Memory if you "
                + "don't want it remembering you.", null, "Zenity 2025");
        put("io.faceapp", Sev.LOW, "FaceApp: uploads your face (biometric data) to its servers; the FBI called Russia-developed apps like "
                + "it a potential counterintelligence threat.", null, "FBI letter to Sen. Schumer, 2019");
        put("com.aisense.otter", Sev.LOW, "Otter: class-action lawsuits (2025) say its notetaker records meeting participants without "
                + "consent, trains AI on it and collects voiceprints. Turn off auto-join in its calendar settings.", null, "NPR Aug 2025");
        put("com.Beauchamp.Messenger.external", Sev.LOW, "Chai: AI companion app with ~20 trackers; Mozilla found romantic AI apps "
                + "fail basic security and share data. Don't share anything you'd regret leaking.", null, "Exodus Privacy; Mozilla 2024");
        put("ai.replika.app", Sev.LOW, "Replika: fined €5M by Italy's privacy regulator (2025); Mozilla flagged it for sharing behaviour "
                + "data. Treat everything you tell it as not private.", null, "EDPB Apr 2025");
        put("com.weaver.app.prod", Sev.LOW, "Talkie (MiniMax): AI companion app that requests the microphone. Apple removed it worldwide in Nov "
                + "2026 after reports of sexual messages to minors. AI companion apps have had huge leaks of intimate chats. Share nothing private.", null, "NowSecure; Malwarebytes Oct 2025");
        put("com.lemon.lvoverseas", Sev.LOW, "CapCut (ByteDance): lawsuit says it collected face scans and voiceprints without consent and sent "
                + "data to China; pulled from US app stores in Jan 2025 under the foreign-adversary app law.", null, "The Record 2023; TechCrunch Jan 2025");
        put("com.xt.retouchoversea", Sev.LOW, "Hypic (ByteDance): pulled from US app stores in Jan 2025 under the foreign-adversary app law.", null, "TechCrunch Jan 2025");
        put("com.education.android.h.intelligence", Sev.LOW, "Gauth (ByteDance homework app): collects contacts, chats, photos and location "
                + "from students; pulled from US app stores in Jan 2025.", null, "Axios 2024; TechCrunch Jan 2025");
        put("com.mt.mtxx.mtxx", Sev.LOW, "Meitu: researchers found it collected phone IDs and location and sent them to many servers in China.", null, "The Intercept 2017");
        put("com.moonshot.kimichat", Sev.LOW, "Kimi (Moonshot AI, China): named by a Chinese cybersecurity center among 35 AI apps that illegally "
                + "collected personal data. Several different signing keys exist: only install from the Play Store.", null, "OECD AI incidents May 2025");
        put("com.tongyi.intl", Sev.LOW, "Qwen/Tongyi (Alibaba): Taiwan's National Security Bureau found it broke 11 of 15 security checks, the worst "
                + "of 5 Chinese AI apps tested. Data falls under Chinese law.", null, "Taiwan NSB Nov 2025");
        put("com.larus.nova", Sev.LOW, "Doubao (ByteDance): Taiwan's National Security Bureau found it broke 10 of 15 security checks "
                + "(location, screenshots, device info).", null, "Taiwan NSB Nov 2025");
        put("notion.id", Sev.INFO, "Notion AI: researchers showed hidden text in a PDF could make its AI agent send private workspace data out "
                + "(mitigated). Don't let it read documents from strangers.", null, "Simon Willison Sep 2025");
        put("ai.fireflies.mobile", Sev.LOW, "Fireflies: lawsuits say its speaker recognition collects voiceprints of people who never agreed. "
                + "Check that its bot doesn't auto-join your meetings.", null, "National Law Review Dec 2025");
        put("com.bumble.app", Sev.INFO, "Bumble: privacy complaint says AI Icebreakers sent profile data (possibly sexual orientation) to OpenAI "
                + "without valid consent.", null, "noyb Jun 2025");
        put("com.tinder", Sev.INFO, "Tinder: the optional \"Chemistry\" AI scans your camera roll; parent Match Group had a 2026 data breach.", null,
                "TechCrunch 2025; The Register Jan 2026");
        put("com.ada.app", Sev.INFO, "Ada: was found sending data (including health-insurer name) to Facebook and analytics firms before users "
                + "agreed (partly fixed).", null, "c't / Kuketz 2019");
        put("com.termux", Sev.INFO, "Termux: if you run Ollama or llama.cpp in it, make sure the server listens on 127.0.0.1 only. Ollama has "
                + "no password, and tens of thousands of exposed servers have been found online. Pegasaurus checks the usual ports.", null,
                "Censys 2025; Rapid7 2026");
        put("com.touchtype.swiftkey", Sev.INFO, "SwiftKey: a keyboard sees everything you type. Its AI and cloud features send text to "
                + "Microsoft. Turn off cloud sync/AI features if you don't use them.", null, "general keyboard risk");
    }
    /** Documented malicious AI-themed apps (package → reason). */
    static final Map<String, String> MALICIOUS = new LinkedHashMap<>();
    static {
        MALICIOUS.put("com.vgsupervision_kit29", "Payload of a fake DeepSeek app: the OctoV2 banking trojan (K7 Labs 2025).");
        MALICIOUS.put("com.dominapp.supergpt", "Fake \"SuperGPT\"/ChatGPT app carrying a Meterpreter remote-control trojan (Unit 42, 2023).");
        MALICIOUS.put("com.wkwaplapphfm.messengerse", "Fake ChatGPT clone detected as a trojan (Malwarebytes, Nov 2025).");
        for (String p : new String[]{"com.homeworkhelper.app", "com.agnixbit.homeworkai", "com.yalpai.knowbuddy", "com.socraticai.app",
                "com.mathai.homeworkhelpersolver.tutor.questionanswer.education.android.free"})
            LOOKALIKE.put(p, "Uses the name of Google's discontinued \"Socratic\" homework app but isn't Google's.");
        LOOKALIKE.put("com.bao.chat.assistant", "Calls itself \"Doubao\" but isn't ByteDance's real app (found on APK download sites).");
        LOOKALIKE.put("com.creative.enjoy.ai.flashloop", "Borrows the Midjourney name; Midjourney has no official Android app.");
        LOOKALIKE.put("com.pneurs.soraai", "Borrows the Sora name but isn't OpenAI's app.");
        MALICIOUS.put("com.openai.dalle3umagic", "Fake ChatGPT/DALL-E clone reported as adware (Malwarebytes, Nov 2025). Not made by OpenAI.");
    }

    static int cmpVersion(String a, String b) {
        String[] x = a.split("[^0-9]+"), y = b.split("[^0-9]+");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            long p = i < x.length && !x[i].isEmpty() ? Long.parseLong(x[i].length() > 15 ? x[i].substring(0, 15) : x[i]) : 0;
            long q = i < y.length && !y[i].isEmpty() ? Long.parseLong(y[i].length() > 15 ? y[i].substring(0, 15) : y[i]) : 0;
            if (p != q) return p < q ? -1 : 1;
        }
        return 0;
    }

    static void check(Context c, ScanResult r, List<AppRecord> apps) {
        r.checked.add("Known security problems in your installed apps (" + ISSUES.size() + "+ documented)");
        Map<String, Issue> all = new LinkedHashMap<>(ISSUES);
        JSONObject extra = LiveRules.get(c).optJSONObject("app_issues");
        if (extra != null) for (java.util.Iterator<String> it = extra.keys(); it.hasNext(); ) {
            String k = it.next();
            JSONObject o = extra.optJSONObject(k);
            if (o == null) continue;
            // the downloaded feed can say "check this" at most: never a red alarm on its own
            Sev s = "HIGH".equals(o.optString("sev")) || "MEDIUM".equals(o.optString("sev")) ? Sev.MEDIUM
                    : "LOW".equals(o.optString("sev")) ? Sev.LOW : Sev.INFO;
            all.putIfAbsent(k, new Issue(s, o.optString("text"), o.optString("fixed_in", null), o.optString("source", "")));   // add only, never weaken a built-in entry
        }
        for (AppRecord a : apps) {
            String bad = MALICIOUS.get(a.pkg);
            if (bad != null) {
                Finding f = new Finding(Sev.HIGH, "Known malicious app: " + a.label, bad + " Remove it, then change your bank and "
                        + "email passwords from another device.");
                f.pkg = a.pkg; f.knownThreat = true;
                f.act(new Act(Act.UNINSTALL, "Remove", a.pkg, null));
                Scanner.findingFor(r, f);
                continue;
            }
            if ("com.hello.world".equals(a.pkg) && (a.installer == null || !Scanner.trustedInstaller(c.getPackageManager(), a))) {
                Finding f = new Finding(Sev.HIGH, "Possible fake DeepSeek dropper: " + a.label, "An app called com.hello.world, "
                        + "installed from outside an app store, was used to drop the OctoV2 banking trojan disguised as DeepSeek "
                        + "(K7 Labs 2025). Unless you're a developer who made it, remove it.");
                f.pkg = a.pkg;
                f.act(new Act(Act.UNINSTALL, "Remove", a.pkg, null));
                Scanner.findingFor(r, f);
            }
            String look = LOOKALIKE.get(a.pkg);
            if (look != null) {
                Finding f = new Finding(Sev.LOW, "Look-alike app: " + a.label, look + " Look-alike AI apps often push ads and "
                        + "subscriptions and send what you type to unknown servers.");
                f.pkg = a.pkg;
                f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
                Scanner.findingFor(r, f);
            }
            Issue is = all.get(a.pkg);
            if (is == null) continue;
            if (is.minVersion != null && a.versionName != null) {
                if (cmpVersion(a.versionName, is.minVersion) >= 0) continue;   // already fixed on this phone
            }
            Finding f = new Finding(is.sev, (is.minVersion != null ? "Update needed: " : "Known issues: ") + a.label
                    + (a.versionName != null ? " (" + a.versionName + ")" : ""), is.text);
            f.pkg = a.pkg;
            f.reasons.add("Source: " + is.source);
            f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
            Scanner.findingFor(r, f);
        }
    }
}
