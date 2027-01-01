package com.okie.pegasaurus;

import android.content.Context;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Known spyware, stalkerware and monitoring apps: package names, signing certificates,
 * APK fingerprints (SHA-256) and the servers they talk to.
 * A snapshot ships in assets/threats.json; update() rebuilds it from the live sources.
 */
final class ThreatDb {
    static final class Family {
        final String name, type, aliases;
        Family(String name, String type, String aliases) {
            this.name = name; this.type = type; this.aliases = aliases;
        }
        boolean isStalkerware() { return "stalkerware".equals(type); }
        boolean isSpyware() { return "spyware".equals(type); }
        /** Criminal remote-control / banking spy malware (not sold as an app, not government-grade). */
        boolean isMalware() { return "malware".equals(type); }
        String kind() {
            if (isSpyware()) return "government-grade spyware";
            if (isMalware()) return "spy malware that lets criminals watch and control the phone";
            if (isStalkerware()) return "stalkerware";
            return "a monitoring app";
        }
    }

    static final class Match {
        final Family family;
        final String how;
        Match(Family f, String how) { family = f; this.how = how; }
    }

    /**
     * Built-in fallback: mercenary (government-grade) spyware for Android, from published research
     * (Google/Lookout, Amnesty Security Lab, Citizen Lab, Kaspersky/Lookout, and the MVT indicator files).
     * Always loaded, even when threats.json is old or missing. {family name, vendor/source, package names}.
     */
    static final String[][] MERCENARY = {
            {"Pegasus for Android (Chrysaor)", "NSO Group; Google and Lookout 2017", "com.network.android"},
            {"Hermit", "RCS Lab; Lookout and Google 2022",
                    "com.androidservices.support,com.fintur.support,com.vodaservices,com.xdja.jxclient,com.xdja.safekeyservice"},
            {"NoviSpy", "Serbian police; Amnesty Security Lab 2024",
                    "com.accesibilityservice,com.gu.activity,com.li.activity,com.serv.services"},
            {"ResidentBat", "Belarus KGB; RESIDENT.NGO and Citizen Lab research",
                    "cm.google.android.apps.assistant,com.android.framework.safety,com.google.android.service,com.google.bat,"
                            + "com.hihonor.core.service,com.huaweisettingsapp.mkz,com.linkedln.service,com.oneplussync.bat"},
            {"Spyrtacus", "SIO; Lookout and TechCrunch 2025", "com.elysium.core,it.taog,org.util.carriersvc,sys.base.service"},
            {"Morpheus", "MVT indicators", "com.android.core,com.android.cored,com.android.corew"},
            {"Cellebrite-planted app", "planted while the phone was in police hands; Amnesty Security Lab 2024", "com.client.appA"},
    };
    /** Signing-certificate SHA-256 fingerprints from the NoviSpy and ResidentBat indicator files. */
    static final String[][] MERCENARY_CERTS = {
            {"NoviSpy", "3ac97735164824657b683e805133b1274b2dedabf9fdd6aa9aca31089d501e64,"
                    + "35926e966186c8f2deec66864389d73989c75c85cb6668da2f455db6fe67e91f,"
                    + "38693e1ea0fbf39d28f66b1714fdeed4e23b3973276481097d2d66e87f3647eb"},
            {"ResidentBat", "18afc5c6bfaee504a26291f6bf3e6f823dbedd54bba0c4acac2e7c2414b3e24d,"
                    + "3e9f1192e33cb851b48479629c93d29770a4f76af00f1e42a3c6e7f97db62c79,"
                    + "6782039a81a85264acdc6af0973b225ada6009f76faae7f948a1de040bb32f0c,"
                    + "6d6278ffc80ad9dd1b1c6b445847ce108f3ea5ce349f232689e9b8c1fd10801e,"
                    + "a6a067b0d899fb514b7b4597d4fe16fcd4d7e5c361f6c84b3d45ed7e394036c7,"
                    + "c1884e617348ebbdfe7cfe5fc99945b37296d6ebc6059bb74fbaeea277d32941,"
                    + "d12616542268d32329f1c4357b5d5a57e954e13d2338d27bb8439794291b8c6d,"
                    + "e5016f3cfb937d502dabedc32ca3bdef3bbcce032fb3b1bff3b9c6482895f4fd"},
    };

    /**
     * Built-in malware fingerprints and servers from research published after the MVT/Echap lists were last read.
     * Like MERCENARY, these are added on every load, so a downloaded update can never drop them.
     * {family, type, also-known-as / confidence note, app file SHA-256s, servers, and optionally exact package names}. Sources in each comment.
     */
    static final String[][] EXTRA = {
            // ESET, Dec 17 2026: github.com/eset/malware-ioc/tree/master/darkswordbroker_ghostbroker (fake trading app that roots the phone)
            {"GhostBroker", "malware", "fake AuroraEx trading app",
                    "a20808c5b9e399332eea33c8037182c2811b93a850791e970d8826658d21916a,"
                            + "b6da1611b0c069e449b3f497ea55b59e7a9f3271ff2b208485d8f1f86f46c9c4",
                    "auroraex.info,h5.auroraex.net,admin.168.bot,relay.168.bot,a.168.bot"},
            // ESET, Dec 1 2026: github.com/eset/malware-ioc/tree/master/tzrat (fake Chrome, pairs wireless debugging with itself)
            {"TZRat", "malware", "TianZe RAT, poses as Chrome",
                    "6e7c435eb3a492dc11fce7660b8c833a5cb27f3d7f394ee39e1c2bd5194011d9,"
                            + "405e5db480051b5ec14886d8089bf47577a4e0e2be21119eef2eefd8ab4b1f74",
                    "3z4.xyz,a2d.pw,4ad.pw,13d.pw,2x1.xyz,g5k.xyz,l9t.xyz,1f46k.sbs,3gi8r.sbs,v2.p9a.xyz,v3.p9a.xyz,v5.p9a.xyz"},
            // Cyble, Dec 22 2026: CorpMDM "Cargo Hijack" (fake company device-management app, turns on call forwarding)
            {"CorpMDM (Cargo Hijack)", "malware", "",
                    "f86aaa903207427491c4c728049befce7f2dca88824032d42fb983eb286a5ec8,"
                            + "61954bab16df91e7a1c940a2bdd5a5cf3c61b529a7c75a5ff21ac78f15c61a86",
                    "cargo-portal-europe.com"},
            // CyberXTron, Dec 12 2026: RatHat (packages are in AppGuard.BAD; this is its server)
            // plus Zimperium, Sep 2026: github.com/Zimperium/IOC/tree/master/2026-09-RatHat
            {"RatHat", "malware", "", "", "indianoil.cc,adidasabc.com,xiongmaocs.help,xiongmaocs.mom,xiongmaocs.pics,uuokxx.com,andxxxo.com,"
                    + "blackcat880.shop,cheng770.cyou,fjbjwgyuyftg.qpon,niaotong2.top,heilongyk.top,gpgmk.com,"
                    + "krgdef.cn,etlva.cn,terh5.cn"},
            // Group-IB, Dec 2026: CyberDakait, fake bank pages in India whose apps read texts and forward calls. The first five
            // are its servers; the rest are its download pages (kept out of the PC list: tapping a scam link isn't an infection)
            {"CyberDakait", "malware", "fake Indian bank apps that read texts and forward calls",
                    "0ad853b29a7b3677488018061b109bba59b1a518c8f33b48de31ec532be69856,"
                            + "1e60421e83a317cfbfce980fefa926a847964bcc7b047908db65161148d0f624,"
                            + "2fbde057c22b6cb517116d6c797c3474de2f4d3bda09037a9f043a6ad843982f,"
                            + "3b64eeacacb94d70d498988fe8c6dcc25b133bcaea37fb69dc6f0cc26bde9921,"
                            + "5a0cd09adb09a79071a85edc931e02c8d565d6cb7cb58e5b0bffd866e6a2ffb4,"
                            + "5f09a31e28b755aab00fbf3669a7369d1205ac5dea85f0b328cb7cd76472e456,"
                            + "7e631e9f7791f4648f776419c020ce6c33071c3e195669dd473f1423f098d39d,"
                            + "47ae095fd9e5143798a70805a23eb294fc072170dac19c1fa112beca186d844a,"
                            + "65e64e65678f849871257dca43fccf8941ee0ee35fe6b72e86a34fe84e752e68,"
                            + "80de49a3bd719d62f3b2f24d584a03e3fff3e6ac46ad8bea3c04c8a09071ed3a,"
                            + "431ae9a0569c52de8fb5abffcf12919b8d685a879f4e777602ae490dbc2a6baa,"
                            + "902803b40aa30d12e60a37680b113d5fc7c79695b7e1b72904fa7de06cf9b27b,"
                            + "b2bfa29467c1979c044259d4ffe31fc32aa6ef33939779bd3b1ce6bedb44dea9,"
                            + "b332fa9c08020fbbc5503091b4f4a61ee66a05a0a76abf9a53db9f3d80c4862a,"
                            + "c9ead89d1bcb09923e1057bb4617726867154d36932ed1c2f82c2466bf11934c,"
                            + "c36d2b4480034a409f33cdef8d7c3501e75f14d2c5bd9a914a65fd7f3c47d74a,"
                            + "c6708166e0a6bf3484200fd6dd1569d89e81c36ffd76ff2ab5820b06fd2d5b54,"
                            + "cb86017411708eb6e5384fc0288b0ec4692ea45ef38586b7c67f99148e1117c3,"
                            + "cf32addd82960501859f205b0fca8c0b51a40857f71e4a2aee8d70b2433319b7,"
                            + "cf66a1acebd878d85345377be53ac0b241f517253811ec969c8ff9c751151424,"
                            + "dfa02773f97f552deb7ff04f5c598a81be4d236fe33adca2a47551485a3aeb2a,"
                            + "9e7cdafcb473d28e134f87d758839265e97b03cf260a186d0e21e1de8aeb7fa8,"
                            + "1b9052d85e12573b4f64f6a47f64803007b19990def1bc62a865de00149a825e,"
                            + "5c0f8bca492c9ee79d6bbd7a532945514670321a605002987f69e3331110e447,"
                            + "53f9fcf3a6fdc59e9a28fd129a32064d78628289eac72d47f53d63cbc434de41,"
                            + "43b217184f7765c699fd887fe22c07c7656483dc088e0214587a4890b2b6aee6,"
                            + "34b75b78b6c575c8a9e71f712be9d90aa35a3a04b48839f86282678107f7876d,"
                            + "1bfaaa9aed67552a2c368df3f264ef6878a4e7b43468546db77f095517b15b56,"
                            + "04b35b0c199ef8a13d6ac18dfc6df2ea66a8ed5b6e464dc3a7db0839093882bd,"
                            + "d72335c0cbbcef002274c1a5087702ed4a91d91a79279104aaf111a33984ae5f,"
                            + "4a17171155997754ad735b460be67e344c5939d9cff498ce1d95bf554b93fc1b,"
                            + "3b6c2dcba751d1ea05b83fd609e13423dff575705920a1c835ff0d5f92403ffc,"
                            + "555e0506979e0b26e4318c0f7dfff0e3dc5c81bb7e3925f2cadd1bdeb843570f",
                    "install-update.xyz,app2-update2.site,update-app.online,aptabase.fud2026.xyz,fud2026.com,81service.icu,"
                            + "81service.in,applypointguides.in,cancelcardprotection.online,cancelcpservice.in,cancelmyservice.in,"
                            + "cancelservice.in,cardforex.icu,cardplan.online,cardprotections.in,cardsprotection.in,cardsprotection.online,"
                            + "careidf.online,carep.online,cpmanaged.in,cppmanage.in,deactivatecpplan.in,deactivatecpservice.in,"
                            + "hdmanage.online,icppuser.in,icppuser.online,icservice.online,icuser.online,idcare.in,idfcare.in,"
                            + "idmanagecp.online,idservice.in,imanagec.online,imobile.services,imobilelite.in,imobileservices.online,"
                            + "indeemanage.in,indemanage.in,indiuser.com,inducare.online,managebworld.com,managecare.in,managecare.online,"
                            + "managecp.co.in,managecp.com,manageici.com,manageinsurances.online,manageprotection.in,manageprotectionplan.in,"
                            + "manageprotections.com,myicuser.in,myinsuranceservice.in,mypnhelp.online,mypolicyservice.in,pmanage.online,"
                            + "pncare.online,policydeactivate.in,protectcc.online,protectionmanage.online,secureici.online,servicecpp.in,"
                            + "serviceic.in,serviceici.in,serviceidf.in,serviceidf.online,servicescard.online,serviceshelp.online,"
                            + "servicecpp.com,serviceic.com"},
            // Bitdefender 2026: comes inside the system software of some cheap phones, installs and removes other apps
            {"Midnight Mimosa", "malware", "built into some cheap phones at the factory", "", "",
                    "com.android.system.lite,com.android.sys.prot,com.android.sys.gmsprot,com.android.sys.bcprot"},
            // Google, 2026: the backdoor in some Android TV boxes
            {"XCPE", "malware", "built into some Android TV boxes at the factory", "", "", "x.cpe,com.abc.nexus,com.android.system.ntp"},
            // Lookout, Jul 2025: MuddyWater (Iranian state group), fake VPN apps spread on Telegram
            {"DCHSpy", "spyware", "fake Earth VPN, Comodo VPN and Hide VPN apps; MuddyWater", "",
                    "comodo-vpn.com,earthvpn.org,iphide.net,n14mit69company.top",
                    "com.earth.earth_vpn,com.comodoapp.comodovpn,com.hv.hide_vpn"},
            // Sophos (Mar 2026), each also named by Kaspersky or on the HaGeZi threat list. Many are made to look like Google's:
            // gvvt1.com is NOT Google's gvt1.com, ytimg2.com is NOT ytimg.com.
            {"Keenadu", "malware", "built into some cheap phones and tablets at the factory", "",
                    "keepgo123.com,gsonx.com,fbsimg.com,tmgstatic.com,gbugreport.com,aifacecloud.com,goaimb.com,"
                            + "proczone.com,gvvt1.com,playstations.click,uscelluliar.com,gstatic2.com,glogstatic.com,ytimg2.com,"
                            + "gmsstatic.com,sliidee.com,newsroomlabss.com,fbgraph.com,dllpgd.click"},
            // ESET, Feb 2026: github.com/eset/malware-ioc/tree/master/promptspy (first Android malware that asks Gemini what to tap)
            {"PromptSpy", "malware", "AI-driven (Gemini) spy malware",
                    "db7a1c352c7d1ac75e0ba31b71cf4b0e3304a22b8d0d636fa80b5d5095be1e00,"
                            + "11f5c91d24c9d1eee16dacacfb9160e299544c1a854af92f79daf88364cea0b6,"
                            + "4ee3b09dd9a787ebbb02a637f8af192a7e91d4b7af1515d8e5c21e1233f0f1c7,"
                            + "468eed1131e4b562ae32ff2734d9feb37c9b8e2097df05431867279614c8502a,"
                            + "d076268a34eb62ba17aaf3cfb244998bd3a1a9a4c1ca98d21944d94da30f42a8,"
                            + "6a3f0bf6739ee69012b4c2b61e43a2ce7c7d9ee145b4efe0395961e08e3beac7,"
                            + "067d5dbbd24f988f0c945a08556dec3a1c789398ae46842038ea96a9b2384427,"
                            + "b420b96e0d76702f51ba0e3364da881aaf766e00538059e58fec6b7676a68e6c,"
                            + "299ae5afdf4338e1e5d68656c67719346277deae20d9d013079244302040db7e",
                    "mgardownload.com,m-mgarg.com"},
            // Citizen Lab, Oct 2026 "AdFection": Candiru's control servers and the servers that pick who gets infected.
            // Only the link check and the VPN/DNS checks use these. The PC app leaves them out: the ads sent huge numbers of
            // ordinary phones to such servers, so a trace of one is not a sign of infection (Citizen Lab says so too).
            {"Candiru", "spyware", "", "", "fearevolve.com,insightenterprisells.com,jobmarcher.com,plasticbells.com,"
                    + "outdooutcome.com,suggestutterly.com,keyadapter.com,sharethere.net"},
            // Fake download sites and servers of spy apps dressed up as Signal, ToTok, VPNs or a video player. Phone link check only
            // (looking at such a page isn't an infection). ESET Oct 2025; Lookout Jul 2025; Recorded Future 2026.
            {"ProSpy/ToSpy", "malware", "", "", "app-totok.io,signal.ct.ws,sgnlapp.info,com-ae.net,totokapp.info,totok-pro.io"},
            {"CoreServices", "malware", "fake File Manager", "89204e6f16b97625c774b068e026283283028dcfea0fa31b5c37b52ab5b36a05", ""},
            {"DragonDoll", "malware", "", "", "datewithmealways.site,datewithmealways.online,digitaladstracking.com"},
            {"MarkiRAT", "malware", "", "", "pis2ray.online,yeplayer.store,yemplayer.site,sahar2ray.online,migavpn.store,orbitx.site"},
            // Lookout, Nov 17 2026: GravityRAT (spies on military staff through fake job and tool apps)
            {"GravityRAT", "malware", "", "", "an-east.androidannotations.com,api.androiddevpool.com,api.androidwebsys.com,"
                    + "connectivity.androidstaticserve.com,meta.androidasynclib.com,static.androidufslib.com"},
            // ThreatFabric, Nov 2026 (three dropper/main app files)
            {"Bazuka", "malware", "", "f046b50166c8229b49839eeebcc7fd14bf3f198e4ec1bfde8a5b271e1407dec5,"
                    + "4d572669d6000304a692874c1583021dfdb4f2f113ea487e470f7e4c486e503a,"
                    + "3cb8711a51331123247476eef768c435d6286a21cd8ac5479a6276349632c82b", "brokerok.org,gargona.cash"},
            // CloudSEK, Nov 2026 / Cleafy, 2026: tap-to-pay card stealers
            {"Godfather Tech", "malware", "", "", "beta666888.cc,ts5025.cc"},
            {"DevilNFC", "malware", "", "", "nfcrackatm.com,spicynagets.shop"},
            {"Mirax", "malware", "", "", "ilovepng.info"},
            {"SuperCard X", "malware", "", "", "api.kingcardnfc.com"},
    };

    final List<Family> families = new ArrayList<>();
    final Map<String, Integer> pkg = new HashMap<>(), cert = new HashMap<>(), sha = new HashMap<>(), dom = new HashMap<>(),
            cert256 = new HashMap<>(), prop = new HashMap<>(), path = new HashMap<>();
    /** Package names from the built-in mercenary list: a factory app signed with the phone's own key is never matched by name. */
    final Set<String> builtinPkg = new HashSet<>();
    final List<String> sources = new ArrayList<>();
    long updated;
    /** True only when a threats.json really parsed (the built-in list alone doesn't count as "loaded"). */
    boolean parsed;

    private static final String FILE = "threats.json";
    private static ThreatDb cached;

    static synchronized ThreatDb get(Context c) {
        if (cached == null) cached = load(c);
        return cached;
    }

    static synchronized void invalidate() { cached = null; }

    private static ThreatDb load(Context c) {
        ThreatDb db = new ThreatDb();
        File f = new File(c.getFilesDir(), FILE);
        try {
            String text = f.exists() ? readAll(new FileInputStream(f)) : readAll(c.getAssets().open(FILE));
            db.parse(new JSONObject(text));
        } catch (Exception e) {
            // a half-parsed list would shift family numbers: start again from an empty one
            db = new ThreatDb();
            try { db.parse(new JSONObject(readAll(c.getAssets().open(FILE)))); } catch (Exception e2) { db = new ThreatDb(); }
        }
        db.addBuiltins();
        db.addMalwareList(c);
        return db;
    }

    private void parse(JSONObject o) throws Exception {
        updated = o.optLong("updated");
        JSONArray s = o.optJSONArray("sources");
        for (int i = 0; s != null && i < s.length(); i++) sources.add(s.getString(i));
        JSONArray fam = o.getJSONArray("fam");
        for (int i = 0; i < fam.length(); i++) {
            JSONArray a = fam.getJSONArray(i);
            families.add(new Family(a.getString(0), typeOf(a.getString(0), a.getString(1)), a.optString(2, "")));
        }
        fill(o.optJSONObject("pkg"), pkg, false);
        fill(o.optJSONObject("cert"), cert, true);
        fill(o.optJSONObject("sha256"), sha, false);
        fill(o.optJSONObject("dom"), dom, false);
        fill(o.optJSONObject("cert256"), cert256, false);
        fill(o.optJSONObject("prop"), prop, (Boolean) null);
        fill(o.optJSONObject("path"), path, (Boolean) null);
        parsed = true;
    }

    /**
     * MVT's lists are government spyware, except BTMOB: a criminal trojan that empties bank accounts. It must be removed,
     * not kept as evidence of a state attack.
     */
    static String typeOf(String name, String type) {
        return "spyware".equals(type) && "BTMOB".equalsIgnoreCase(name) ? "malware" : type;
    }

    /**
     * Android malware apps (exact file fingerprints) and their servers, from Zimperium's public list. Ships with the app and
     * is added on every load, so an update of the other lists can't drop it. The same file is used by the PC app.
     * It never replaces what another list already says about a fingerprint or server.
     */
    private void addMalwareList(Context c) {
        try {
            int i = -1;
            for (String line : readAll(c.getAssets().open("known-malware.txt")).split("\n")) {
                String s = line.trim();
                if (s.isEmpty() || s.charAt(0) == ';') continue;
                if (s.charAt(0) == '#') {
                    String[] h = s.substring(1).split("\\|");   // family | source | type
                    String name = h[0].trim(), type = h.length > 2 ? h[2].trim() : "";
                    i = -1;
                    for (int k = 0; k < families.size(); k++)
                        // no type given: whatever this family is already known as
                        if ((type.isEmpty() ? !"watchware".equals(families.get(k).type) : families.get(k).type.equals(type))
                                && families.get(k).name.equalsIgnoreCase(name)) { i = k; break; }
                    if (i < 0) { families.add(new Family(name, type.isEmpty() ? "malware" : type, "")); i = families.size() - 1; }
                } else if (i >= 0) {
                    (s.indexOf('.') < 0 ? sha : dom).putIfAbsent(s, i);
                }
            }
        } catch (Exception e) { /* the other lists still work */ }
    }

    private int builtinFamily(String name, String aliases) {
        for (int i = 0; i < families.size(); i++) {
            Family f = families.get(i);
            if (f.name.equalsIgnoreCase(name) && f.isSpyware()) return i;
        }
        families.add(new Family(name, "spyware", aliases));
        return families.size() - 1;
    }

    /** Adds the built-in mercenary spyware list. These names win over the downloaded list (they're more specific). */
    void addBuiltins() {
        for (String[] m : MERCENARY) {
            int i = builtinFamily(m[0], "");
            for (String p : m[2].split(",")) {
                String k = p.trim().toLowerCase(Locale.ROOT);
                pkg.put(k, i);
                builtinPkg.add(k);
            }
        }
        for (String[] m : MERCENARY_CERTS) {
            int i = builtinFamily(m[0], "");
            for (String h : m[1].split(",")) cert256.put(h.trim().toLowerCase(Locale.ROOT), i);
        }
        for (String[] m : EXTRA) {
            int i = -1;
            for (int k = 0; k < families.size(); k++) if (families.get(k).name.equalsIgnoreCase(m[0])) { i = k; break; }
            if (i < 0) { families.add(new Family(m[0], m[1], m[2])); i = families.size() - 1; }
            for (String h : m[3].split(",")) if (!h.trim().isEmpty()) sha.put(h.trim().toLowerCase(Locale.ROOT), i);
            for (String d : m[4].split(",")) if (!d.trim().isEmpty()) dom.put(d.trim().toLowerCase(Locale.ROOT), i);
            // no exemption for the maker's own signing key here: some of these are built in by the maker
            if (m.length > 5) for (String p : m[5].split(",")) {
                String k = p.trim().toLowerCase(Locale.ROOT);
                pkg.put(k, i);
            }
        }
    }

    private static void fill(JSONObject o, Map<String, Integer> m, boolean upper) {
        fill(o, m, upper ? Boolean.TRUE : Boolean.FALSE);
    }

    /** upper: TRUE = upper-case keys, FALSE = lower-case, null = keep exactly (file paths and properties are case-sensitive). */
    private static void fill(JSONObject o, Map<String, Integer> m, Boolean upper) {
        if (o == null) return;
        Iterator<String> it = o.keys();
        while (it.hasNext()) {
            String k = it.next();
            m.put(upper == null ? k : upper ? k.toUpperCase(Locale.ROOT) : k.toLowerCase(Locale.ROOT), o.optInt(k));
        }
    }

    boolean isEmpty() { return families.isEmpty(); }

    Match matchApp(Model.AppRecord a) {
        String lp = a.pkg.toLowerCase(Locale.ROOT);
        Integer i = pkg.get(lp);
        // A real factory app signed with the phone maker's platform key can't be this spyware: skip the name match
        // (e.g. a phone that ships its own "com.android.core"). Certificates and file fingerprints are still checked.
        if (i != null && builtinPkg.contains(lp) && a.system && a.platformSigned) i = null;
        if (i != null) return new Match(families.get(i), "its package name (" + a.pkg + ")");
        for (String c : a.certSha1) {
            i = cert.get(c);
            if (i != null) return new Match(families.get(i), "its signing certificate");
        }
        for (String c : a.certSha256) {
            i = cert256.get(c);
            if (i != null) return new Match(families.get(i), "its signing certificate (SHA-256)");
        }
        if (a.sha256 != null) {
            i = sha.get(a.sha256);
            if (i != null) return new Match(families.get(i), "its app file fingerprint (SHA-256)");
        }
        return null;
    }

    /** Matches a host name and every parent domain against known spyware servers. */
    Family matchDomain(String host) {
        if (host == null) return null;
        String h = host.toLowerCase(Locale.ROOT).trim();
        while (h.contains(".")) {
            Integer i = dom.get(h);
            if (i != null) return families.get(i);
            h = h.substring(h.indexOf('.') + 1);
        }
        return null;
    }

    String describe() {
        int stalk = 0, watch = 0, spy = 0, mal = 0;
        for (Family f : families) {
            if (f.isSpyware()) spy++; else if (f.isStalkerware()) stalk++; else if (f.isMalware()) mal++; else watch++;
        }
        return String.format(Locale.US, "%d stalkerware + %d monitoring app + %d government spyware + %d spy malware families: "
                        + "%d package names, %d certificates, %d app fingerprints, %d spyware servers",
                stalk, watch, spy, mal, pkg.size(), cert.size() + cert256.size(), sha.size(), dom.size());
    }

    // ------------------------------------------------------------------ updating

    private static final String ECHAP = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/";
    private static final String MVT = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml";
    private static final Pattern STIX = Pattern.compile("\\[\\s*([a-z0-9:._-]+)\\s*=\\s*'([^']+)'\\s*\\]");

    /** Downloads every source and rebuilds threats.json. Returns a short status line. */
    static String update(Context c) throws Exception {
        synchronized (UPDATING) { return download(c); }   // a job and a button press may ask at the same moment
    }

    private static final Object UPDATING = new Object();

    private static String download(Context c) throws Exception {
        Builder b = new Builder();
        java.util.Set<String> missed = new java.util.HashSet<>();   // sources that failed this time
        b.echap(http(ECHAP + "ioc.yaml"), "stalkerware");
        b.echap(http(ECHAP + "watchware.yaml"), "watchware");
        b.sources.put("Echap stalkerware & monitoring apps");
        try {
            b.stix(http(ECHAP + "generated/stalkerware.stix2"), null, "stalkerware");
            b.sources.put("Echap app fingerprints");
        } catch (Exception e) { missed.add("stalkerware"); }
        String index = http(MVT);
        for (String block : index.split("\\n\\s*-\\s*\\n")) {
            String name = field(block, "name"), owner = field(block, "owner"), repo = field(block, "repo"),
                    branch = field(block, "branch"), path = field(block, "path");
            if (name == null || owner == null || repo == null || branch == null || path == null) continue;
            if (path.toLowerCase(Locale.ROOT).contains("stalkerware")) continue;
            String label = name.replaceAll("(?i)\\s*Indicators of Compromise\\s*$", "");
            try {
                b.stix(http("https://raw.githubusercontent.com/" + owner + "/" + repo + "/" + branch + "/" + path),
                        label, typeOf(label, "spyware"));
                b.sources.put(label);
            } catch (Exception e) { missed.add(label.toLowerCase(Locale.ROOT)); }
        }
        // a source that couldn't be reached keeps what this phone already knew from it: never lose spyware entries
        long when = System.currentTimeMillis();
        if (!missed.isEmpty()) {
            JSONObject old = savedList(c);
            b.keep(old, missed);
            when = old.optLong("updated");   // still due, so the daily job tries again tomorrow
        }
        if (b.fam.length() < 50 || b.pkg.length() < 300) {
            throw new Exception("the downloaded list looks broken (" + b.fam.length() + " families). Kept the old one.");
        }
        JSONObject out = new JSONObject();
        out.put("updated", when);
        out.put("sources", b.sources);
        out.put("fam", b.fam);
        out.put("pkg", b.pkg);
        out.put("cert", b.cert);
        out.put("sha256", b.sha);
        out.put("dom", b.dom);
        out.put("cert256", b.cert256);
        out.put("prop", b.prop);
        out.put("path", b.path);
        File tmp = new File(c.getFilesDir(), FILE + ".tmp");
        try (OutputStream os = new FileOutputStream(tmp)) {
            os.write(out.toString().getBytes(StandardCharsets.UTF_8));
        }
        if (!tmp.renameTo(new File(c.getFilesDir(), FILE))) throw new Exception("couldn't save the list");
        invalidate();
        return get(c).describe() + (missed.isEmpty() ? "" : "; " + missed.size()
                + " list(s) couldn't be reached, so the copy already on this phone was kept for those");
    }

    /** The list this phone uses now: the downloaded one, or the one that came with the app. */
    private static JSONObject savedList(Context c) throws Exception {
        File f = new File(c.getFilesDir(), FILE);
        if (f.exists()) try { return new JSONObject(readAll(new FileInputStream(f))); } catch (Exception ignored) { }
        return new JSONObject(readAll(c.getAssets().open(FILE)));
    }

    private static String field(String block, String key) {
        Matcher m = Pattern.compile("(?m)^\\s*" + key + ":\\s*(.+)$").matcher(block);
        return m.find() ? m.group(1).trim() : null;
    }

    private static final class Builder {
        final JSONArray fam = new JSONArray(), sources = new JSONArray();
        final JSONObject pkg = new JSONObject(), cert = new JSONObject(), sha = new JSONObject(), dom = new JSONObject(),
                cert256 = new JSONObject(), prop = new JSONObject(), path = new JSONObject();
        final Map<String, Integer> idx = new HashMap<>();

        int family(String name, String type, String aliases) {
            String k = name.toLowerCase(Locale.ROOT);
            Integer i = idx.get(k);
            if (i != null) return i;
            JSONArray a = new JSONArray();
            a.put(name).put(type).put(aliases == null ? "" : aliases);
            fam.put(a);
            idx.put(k, fam.length() - 1);
            return fam.length() - 1;
        }

        static void putNew(JSONObject o, String k, int v) {
            try { if (!o.has(k)) o.put(k, v); } catch (Exception ignored) { }
        }

        /** Copies the old list's entries for the missed sources ("stalkerware" = every stalkerware and monitoring family). */
        void keep(JSONObject old, java.util.Set<String> missed) throws Exception {
            JSONArray of = old.getJSONArray("fam");
            // only the missed fingerprint file says that FindMyKids, WiseMo... are monitoring apps: keep what it said before
            if (missed.contains("stalkerware")) for (int i = 0; i < of.length(); i++) {
                JSONArray a = of.getJSONArray(i);
                Integer n = "watchware".equals(a.getString(1)) ? idx.get(a.getString(0).toLowerCase(Locale.ROOT)) : null;
                if (n != null && "stalkerware".equals(fam.getJSONArray(n).optString(1))) fam.getJSONArray(n).put(1, "watchware");
            }
            Map<Integer, Integer> to = new HashMap<>();
            String[] keys = {"pkg", "cert", "sha256", "dom", "cert256", "prop", "path"};
            JSONObject[] mine = {pkg, cert, sha, dom, cert256, prop, path};
            for (int t = 0; t < keys.length; t++) {
                JSONObject o = old.optJSONObject(keys[t]);
                if (o == null) continue;
                for (Iterator<String> it = o.keys(); it.hasNext(); ) {
                    String k = it.next();
                    int i = o.optInt(k, -1);
                    if (i < 0 || i >= of.length() || mine[t].has(k)) continue;
                    JSONArray a = of.getJSONArray(i);
                    String type = a.getString(1);
                    boolean echap = "stalkerware".equals(type) || "watchware".equals(type);
                    if (!missed.contains(echap ? "stalkerware" : a.getString(0).toLowerCase(Locale.ROOT))) continue;
                    Integer n = to.get(i);
                    if (n == null) to.put(i, n = family(a.getString(0), typeOf(a.getString(0), type), a.optString(2, "")));
                    putNew(mine[t], k, n);
                }
            }
        }

        /** Parses the Echap YAML layout without a YAML library. */
        void echap(String text, String defaultType) {
            String name = null, type = defaultType, key = null, sub = null;
            List<String> names = new ArrayList<>(), pkgs = new ArrayList<>(), certs = new ArrayList<>(), doms = new ArrayList<>();
            for (String raw : (text + "\n- name: __end__").split("\n")) {
                int hash = raw.indexOf(" #");
                String line = hash >= 0 ? raw.substring(0, hash) : raw;
                String s = line.trim();
                if (s.isEmpty() || s.startsWith("#")) continue;
                int ind = line.length() - line.replaceAll("^\\s+", "").length();
                s = s.replaceFirst("^- name\\s+:", "- name:");   // Echap writes some headings as "- name : jjspy"
                if (ind == 0 && s.startsWith("- name:")) {
                    if (name != null) {
                        StringBuilder al = new StringBuilder();
                        for (String n : names) if (!n.equalsIgnoreCase(name)) al.append(al.length() > 0 ? ", " : "").append(n);
                        int i = family(name, type, al.toString());
                        for (String p : pkgs) putNew(pkg, p.toLowerCase(Locale.ROOT), i);
                        for (String ce : certs) putNew(cert, ce.toUpperCase(Locale.ROOT).replaceAll("[^0-9A-F]", ""), i);
                        for (String d : doms) putNew(dom, d.toLowerCase(Locale.ROOT), i);
                    }
                    name = unq(s.substring(7));
                    type = defaultType; key = null; sub = null;
                    names.clear(); pkgs.clear(); certs.clear(); doms.clear();
                } else if (name == null) {
                    continue;
                } else if (ind == 2 && s.endsWith(":")) {
                    key = s.substring(0, s.length() - 1); sub = null;
                } else if (ind == 2 && s.contains(":")) {
                    if (s.startsWith("type:")) type = unq(s.substring(5));
                    key = null;
                } else if (ind == 4 && s.endsWith(":")) {
                    sub = s.substring(0, s.length() - 1);
                } else if (s.startsWith("- ")) {
                    String v = unq(s.substring(2));
                    if ("names".equals(key)) names.add(v);
                    else if ("packages".equals(key)) pkgs.add(v);
                    else if ("certificates".equals(key)) certs.add(v);
                    else if ("c2".equals(key) && "domains".equals(sub)) doms.add(v);
                }
            }
        }

        void stix(String text, String label, String type) throws Exception {
            JSONArray objs = new JSONObject(text).getJSONArray("objects");
            Map<String, String> malware = new HashMap<>(), rel = new HashMap<>();
            // Echap marks family locators and parental controls "Watchware application" (Life360, Qustodio,
            // FindMyKids...): they are monitoring apps (shown, never auto-removed), not stalkerware.
            java.util.Set<String> watchNames = new java.util.HashSet<>();
            for (int i = 0; i < objs.length(); i++) {
                JSONObject o = objs.getJSONObject(i);
                if ("malware".equals(o.optString("type"))) {
                    malware.put(o.getString("id"), o.optString("name"));
                    if (o.optString("description").toLowerCase(Locale.ROOT).contains("watchware"))
                        watchNames.add(o.optString("name"));
                }
            }
            for (int i = 0; i < objs.length(); i++) {
                JSONObject o = objs.getJSONObject(i);
                if ("relationship".equals(o.optString("type")) && malware.containsKey(o.optString("target_ref")))
                    rel.put(o.optString("source_ref"), malware.get(o.optString("target_ref")));
            }
            int fixed = label != null ? family(label, type, "") : -1;
            for (int i = 0; i < objs.length(); i++) {
                JSONObject o = objs.getJSONObject(i);
                if (!"indicator".equals(o.optString("type"))) continue;
                Matcher m = STIX.matcher(o.optString("pattern"));
                while (m.find()) {
                    String k = m.group(1), v = m.group(2);
                    int fi = fixed;
                    if (fi < 0) {
                        String mn = rel.get(o.optString("id"));
                        if (mn == null || mn.isEmpty()) continue;
                        boolean watch = watchNames.contains(mn);
                        fi = family(mn, watch ? "watchware" : type, "");
                        if (watch && "stalkerware".equals(fam.getJSONArray(fi).optString(1)))
                            fam.getJSONArray(fi).put(1, "watchware");   // the list itself says it's a monitoring app
                    }
                    switch (k) {
                        case "app:id": putNew(pkg, v.toLowerCase(Locale.ROOT), fi); break;
                        case "domain-name:value": putNew(dom, v.toLowerCase(Locale.ROOT), fi); break;
                        case "file:hashes.sha256": putNew(sha, v.toLowerCase(Locale.ROOT), fi); break;
                        case "app:cert.sha1": putNew(cert, v.toUpperCase(Locale.ROOT).replaceAll("[^0-9A-F]", ""), fi); break;
                        case "app:cert.sha256": putNew(cert256, v.toLowerCase(Locale.ROOT).replaceAll("[^0-9a-f]", ""), fi); break;
                        case "android-property:name": putNew(prop, v, fi); break;
                        // only Android places: most file:path indicators are iPhone paths
                        case "file:path": if (v.startsWith("/data/") || v.startsWith("/sdcard/") || v.startsWith("/storage/")
                                || v.startsWith("/system/") || v.startsWith("/vendor/")) putNew(path, v, fi); break;
                        default: break;
                    }
                }
            }
        }

        static String unq(String s) {
            s = s.trim();
            if (s.length() >= 2 && (s.startsWith("'") || s.startsWith("\""))) s = s.substring(1, s.length() - 1);
            return s;
        }
    }

    static String http(String url) throws Exception {
        HttpURLConnection con = (HttpURLConnection) new URL(url).openConnection();
        con.setConnectTimeout(20000);
        con.setReadTimeout(60000);
        con.setRequestProperty("User-Agent", "Pegasaurus/2.0");
        int code = con.getResponseCode();
        if (code != 200) throw new Exception("download failed (HTTP " + code + ")");
        try (InputStream in = con.getInputStream()) {
            return readAll(in);
        } finally {
            con.disconnect();
        }
    }

    static String readAll(InputStream in) throws Exception {
        try (InputStream is = in) {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = is.read(buf)) > 0) { bo.write(buf, 0, n); if (bo.size() > 64_000_000) throw new java.io.IOException("too big"); }
            return new String(bo.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
