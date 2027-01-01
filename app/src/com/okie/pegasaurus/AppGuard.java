package com.okie.pegasaurus;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.InputStream;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.AppRecord;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/**
 * Games and everyday apps: documented Play Store malware (2023-2026), spy SDKs hidden inside games, and the
 * malware "recipes" that catch new versions even after they change their name.
 */
final class AppGuard {
    static final Map<String, String> BAD = new LinkedHashMap<>();
    /** Package names reported with lower confidence: shown as "check", never as known malware. */
    static final Map<String, String> MAYBE = new LinkedHashMap<>();
    static void bad(String family, String... pkgs) { for (String p : pkgs) BAD.put(p, family); }
    static {
        bad("Anatsa banking trojan dropper (fake document/PDF reader on Google Play, 2025-2026)",
                "com.stellarastra.maintainer.astracontrol_managerreadercleaner", "com.synexa.fileops.fileedge_organizerviewer", "com.trend.bid",
                "com.recursivestd.highlogic.stellargrid", "com.groundstation.informationcontrol.filestation_browsefiles_readdocs",
                "com.westhorizont.appsforge.filehorizon_explorereaddocuments");
        bad("Vapor ad-fraud/phishing app (hid its icon, Google Play 2025)", "com.drink.aqua.tracker", "com.bysedr.poshk.tutu");
        bad("SpyLoan/SpyLend loan app (steals contacts, photos and SMS for blackmail)", "com.someca.count", "com.kreditapplepronew.com",
                "com.poklaan.frein", "com.vay.cashloan.cash", "com.prestamoseguro.ss", "com.voscp.rapido", "com.rupiahkilat.best", "com.pret.loan.ligne");
        bad("Crocodilus banking trojan posing as Chrome", "quizzical.washbowl.calamity");
        bad("SuperCard X card-stealing NFC relay malware", "io.dxpay.remotenfc.supercard11", "io.dxpay.remotenfc.supercard");
        bad("Datzbro device-takeover trojan (fake seniors' group app)", "twzlibwr.rlrkvsdw.bcfwgozi", "orgLivelyYears.browses646");
        bad("Fake bank card-service trojan (2026)", "com.secure.android.manager", "com.userdb.customer", "org.novaad.stoneyz", "net.stonefc.softtpn");
        bad("Mandrake spyware (full remote control, was on Google Play)", "com.airft.ftrnsfr", "com.astro.dscvr", "com.shrp.sght", "com.cryptopulsing.browser");
        bad("Fleckpe subscription trojan (signs you up for paid services)", "com.impressionism.prozs.app", "com.picture.pictureframe",
                "com.urox.opixe.nightcamreapro");
        bad("Harly subscription trojan", "com.binbin.flashlight");
        bad("Game/app with the SpinOk spy SDK (read files and clipboard; Dr.Web 2023). Update it: newer versions are clean",
                "com.bingo.dd.slotrain.bankrain", "com.bingo.win.wt.fun.game", "com.blast.game.candy.candyblast", "com.carnival.slot.treasure.slotparty",
                "com.clover.bingo.cloverbingo", "com.coinpusher.jackpot.king", "com.dailystep.asd", "com.funny.game.grscanner", "com.play.starquiz.quiz",
                "com.pusher.jackpot.lucky", "com.ql.recovery.picpro", "com.novel.novelah", "com.cash.em.app", "com.ai.bfly", "com.yy.biugo.lite",
                "com.yy.biu", "com.insta.cash.app", "com.food.match3d.puzzle", "com.surveyking.earn.money.from.surveys");
        // CyberXTron, Dec 12 2026. (com.shell.a and com.service.util were left out: too generic, other apps could share them.)
        bad("RatHat remote-control trojan (fake Indian Oil / government and bank apps, 2026)",
                "com.pnzy.smqpt.dkjtxg", "com.yoiloc.tbojrf", "com.xyt.wbpazt.fzggu.vjyddp", "com.node.quick.pure");
        // Daily research Dec 28 2026: each name is in the researchers' own report or in two separate sources
        bad("Manic: banking trojan and spyware (ThreatFabric, 2026)",
                "tech.intel.dialer.updater", "org.honor.secure.helper", "tech.apple.dialer.scheduler",
                "org.lenovo.storage.processor", "dev.huawei.media.helper", "io.motorola.secure.executor");
        bad("ArcticRAT: remote-control spy trojan (Zimperium, Nov 2026)",
                "net.iceflow.arcticlink", "net.frostlink.iceforge");
        bad("Godfather Tech: remote-control and bank-fraud kit (CloudSEK, Nov 2026)",
                "com.tool.move.good", "com.acjvxogy.dfmtdk", "com.se.lfi.p01");
        bad("TrickMo: banking trojan (ThreatFabric, 2026)",
                "com.app16330.core20461", "com.app15318.core1173", "uncle.collop416.wifekin78",
                "nibong.lida531.butler836");
        bad("Oblivion RAT: spy kit sold to criminals (iVerify, 2026)",
                "com.oblivion.client");
        bad("MoYu / BADBOX 2.0: sideloaded TV apps that rent out your internet to strangers (Deepfield, 2026)",
                "com.android.tigertv", "com.android.tigersport", "com.android.mioplus",
                "com.android.miosport", "com.android.vo_vivo", "com.android.vo_fixture");
        // Daily research Dec 30 2026: each name is in two separate sources
        bad("Bazuka: banking trojan that shows a fake home screen while it works (ThreatFabric, Nov 2026)",
                "com.tiktok.premium", "com.tiktok.premium.pro");
        bad("Perseus: remote-control trojan hidden in free TV apps, reads your notes (ThreatFabric, 2026)",
                "com.xcvuc.ocnsxn", "com.tvtapps.live", "com.streamview.players");
        bad("Hirudo: swaps your real bank app for a fake copy (ThreatFabric, Oct 2026)",
                "com.onev.vip", "com.koishort.app", "com.zoyatv.app",
                "com.zk7qpx.mv9wlt", "com.r9nkvx.qw2mpl");
        bad("Mirax: remote-control trojan spread by ads for streaming apps (Cleafy, Group-IB, 2026)",
                "org.lgvvfj.pluscqpuj", "org.yjeiwd.plusdc71", "org.dawme.secure5ny",
                "org.azgaw.managergst1d", "org.xifbep.utilityt50", "net.wgrjvz.toolyt93a",
                "org.xrmhvlfx.litewnj3h");
        bad("Godfather Tech: remote-control and bank-fraud kit (CloudSEK, Nov 2026)",
                "com.ninja.magic.safe", "net.mobile.gateway.sn55", "com.icontrol.protector");
        // Dec 31 2026: same name in two write-ups of TAJ APPS' research (PCrisk, Gridinsoft)
        bad("NetAxiom: remote-control trojan from a fake OfferUp \"verify your identity\" page (TAJ APPS, Dec 2026)",
                "net.axiom.runtime");
        bad("DragonDoll: spyware posing as a Chrome update, reads WhatsApp, Signal and Telegram (Positive Technologies, 2026)",
                "com.me4dymbu.ysbf4ghb");
        bad("StreamRAT: remote-control trojan from fake TV-streaming ads (ThreatFabric, Sep 2026)",
                "io.base.one887", "io.meat.hint");
        bad("NFCShare: fake bank app that copies your card by tap-to-pay (D3Lab, 2026)",
                "com.modol.nap");
        bad("Midnight Mimosa: malware found in this app-lock app (Bitdefender, 2026)",
                "com.mobile.applock.en", "com.mobile.applock.wt", "com.mobile.applock.tg");
        bad("Phone-bill fraud app: secretly runs up charges on your phone bill (CERT Polska, Sep 2026)",
                "com.messages.sms.messenger.textmessage.owyo", "com.ms.phonecleaner.clean.junk.pkoza", "com.colorsms.poetry.messages");
        // Doctor Web: github.com/DoctorWebLtd/malware-iocs (Android.MagicAd.1). Ad malware, not spyware, so "check", not an alarm.
        for (String p : new String[]{
                "com.aerovia.mobile", "com.anime.wallpapers.aesthetic", "com.billhub.apps",
                "com.blockstorm.puzzle.adventure", "com.bloodp.recorder.pressure", "com.bp.bloodpressure.healthtraker",
                "com.bp.logandiary.life", "com.brainularapp.brainular", "com.chaithu.foodorder",
                "com.chatapp.twig", "com.corepulse.checkapps", "com.dogbee.linesaver",
                "com.finaldefense.Undeadman", "com.fruit.blender.maker", "com.funbees.pighub",
                "com.gamesland.platform", "com.heartrate.healthtrack.rate.analyzer", "com.jump.boy.funplay",
                "com.line.protection.puppyrescue", "com.mobiledeviceinfo.mobiledeviceinfoapp", "com.mushawara.iq",
                "com.onetower.defense.idle", "com.paperhub.festivals", "com.peacecore.apps",
                "com.pekRacingTraffice.Offroad", "com.pekRacingTraffice.OffroadJeep", "com.pekRacingTraffice.RacerATV",
                "com.playall.video4k", "com.power.cleanup.pro", "com.quickcommander.filehome.manager",
                "com.rhythmball.music.runner", "com.shortdrama.watchhigh", "com.simple.pdfviewer.reader.app",
                "com.snakearena.survival", "com.supermax.clenauppro", "com.track.app.base",
                "com.ultimate.highway.racer", "com.uptwo.cleanup.master", "com.utility.localweather",
                "com.water.sorting.funpuzzle", "com.weather.reportandforcast", "com.weathersense.livenow",
                "com.ytapp.pythonlife", "com.zombieattack.defense", "indianbhabhi.livechat.dating"})
            MAYBE.put(p, "Doctor Web found the MagicAd ad malware in this app: it pushes ads over other apps even when Android "
                    + "should stop it. A newer version may be clean, but uninstalling it is safest");
        MAYBE.put("com.core.services", "a new spy app that calls itself \"File Manager\" (found Dec 26 2026) uses this exact name: "
                + "it can watch the camera and screen and read texts. The name is plain enough that another app could share it. "
                + "If you didn't install it on purpose, uninstall it");
        // Lower confidence: named by a third party, not in ESET's own indicator file (github.com/eset/malware-ioc, darkswordbroker_ghostbroker)
        MAYBE.put("com.auroraex.app", "GhostBroker (ESET, Dec 2026: a fake AuroraEx trading app that roots the phone and streams "
                + "the screen). This package name was reported by a third party, not by ESET itself, so it may be the real "
                + "AuroraEx app. If you didn't install a trading app called AuroraEx on purpose, uninstall it");
    }
    /** Chrome's real package names. An app called "Chrome" with any other name, from outside a store, is a fake (TZRat, Crocodilus). */
    static final java.util.Set<String> REAL_CHROME = new java.util.HashSet<>(java.util.Arrays.asList(
            "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary"));
    /** Code fingerprints of spy SDKs, as they appear inside an app's files. */
    static final String[][] SDK = {
            {"com/spin/ok/", "SpinOk \"marketing\" SDK: older versions listed your files, uploaded them, and read or swapped your clipboard (Dr.Web 2023)"},
            {"sdk/fkgh/mvp", "Necro loader: downloads hidden code from inside images (Kaspersky 2024)"},
            {"com/spark/stat", "SparkCat-style SDK: reads text in your photos looking for crypto recovery phrases (Kaspersky 2025)"},
    };
    static final String[][] LIBS = {{"libcoral.so", "Necro loader library \"Coral\" (Kaspersky 2024)"}};
    /** Changes whenever the fingerprint lists change, so remembered "clean" results are re-checked against the new lists. */
    static final String LIST_STAMP = Integer.toHexString(java.util.Arrays.deepHashCode(SDK) * 31 + java.util.Arrays.deepHashCode(LIBS));

    static void check(Context c, ScanResult r, List<AppRecord> apps) {
        // remembers each app's result until the app updates, so repeat scans are instant
        SharedPreferences cache = c.getSharedPreferences("sdk_scan", Context.MODE_PRIVATE);
        SharedPreferences.Editor ed = cache.edit();
        r.checked.add("Games and apps: " + BAD.size() + " documented Play Store malware apps, spy SDKs hidden in games, "
                + "apps pretending to be Chrome");
        int scanned = 0, skipped = 0;
        for (AppRecord a : apps) {
            if (a.system) continue;   // phone-maker/Google system apps: not where these SDKs ship, and huge to read
            String fam = BAD.get(a.pkg);
            // SpinOk games were fixed in later versions: those are only reported if the code scan below still finds the SDK
            boolean spinok = fam != null && fam.startsWith("Game/app with the SpinOk");
            if (fam != null && !spinok) {
                Finding f = new Finding(Sev.HIGH, "Known malware: " + a.label,
                        fam + ". Researchers published this exact app. Uninstall it, then change "
                                + "passwords for banking and email from a different, clean device.");
                f.pkg = a.pkg;
                f.knownThreat = true;
                f.risk = 100;
                f.act(new Act(Act.UNINSTALL, "Uninstall", a.pkg, null));
                Scanner.findingFor(r, f);
                continue;
            }
            String lp = a.pkg.toLowerCase(java.util.Locale.ROOT);
            // TZRat (ESET, Dec 1 2026): its packages carry "tianzeadmin" (its control panel's name)
            if (lp.contains("tianzeadmin")) {
                Finding f = new Finding(Sev.HIGH, "Known malware: " + a.label,
                        "TZRat spy malware (ESET, December 2026): it streams your screen to criminals, logs what you type and "
                                + "can secretly give itself full control through wireless debugging. Uninstall it, turn off Wireless "
                                + "debugging and tap \"Revoke USB debugging authorizations\" in Developer options, then change "
                                + "banking and email passwords from a different, clean device.");
                f.pkg = a.pkg;
                f.knownThreat = true;
                f.risk = 100;
                f.reasons.add("Its package name (" + a.pkg + ") contains \"tianzeadmin\", the name of TZRat's control panel.");
                f.act(new Act(Act.UNINSTALL, "Uninstall", a.pkg, null));
                Scanner.findingFor(r, f);
                continue;
            }
            String maybe = MAYBE.get(a.pkg);
            if (maybe != null) {
                Finding f = new Finding(Sev.MEDIUM, "Check this app: " + a.label, maybe + ".");
                f.pkg = a.pkg;
                f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
                f.act(new Act(Act.UNINSTALL, "Uninstall", a.pkg, null));
                Scanner.findingFor(r, f);
            }
            // An app that calls itself Chrome but isn't Google's Chrome and didn't come from a store
            String lbl = a.label == null ? "" : a.label.trim();
            if ((lbl.equalsIgnoreCase("chrome") || lbl.equalsIgnoreCase("google chrome")) && !REAL_CHROME.contains(lp)
                    && !Scanner.trustedInstaller(c.getPackageManager(), a)) {
                Finding f = new Finding(Sev.HIGH, a.label + " pretends to be Chrome",
                        "This app is called \"" + lbl + "\" but it is not Google's Chrome (" + a.pkg + "), and it didn't come from "
                                + "an app store. Spy malware like TZRat (ESET, December 2026) and Crocodilus dresses up as Chrome so "
                                + "you'll give it permissions. Real Chrome comes from the Play Store. Uninstall this one.");
                f.pkg = a.pkg;
                f.risk = Math.max(f.risk, 80);
                f.act(new Act(Act.UNINSTALL, "Uninstall", a.pkg, null));
                f.act(new Act(Act.APP_INFO, "App info", a.pkg, null));
                Scanner.findingFor(r, f);
            }
            if (a.sourceDir == null) continue;
            String stamp = a.lastUpdate + "|" + a.sourceDir + "|" + LIST_STAMP;
            String hit;
            if (stamp.equals(cache.getString(a.pkg + "#s", null))) {
                hit = cache.getString(a.pkg + "#r", "");
                if (hit.isEmpty()) hit = null;
            } else {
                if (scanned >= 80) { skipped++; continue; }
                scanned++;
                hit = scan(a.sourceDir);
                // Play installs keep native libraries in separate "split" files: check those too
                try {
                    String[] splits = c.getPackageManager().getApplicationInfo(a.pkg, 0).splitSourceDirs;
                    if (splits != null) for (String sp : splits) { if (hit != null) break; hit = scan(sp); }
                } catch (Exception ignored) { }
                ed.putString(a.pkg + "#s", stamp).putString(a.pkg + "#r", hit == null ? "" : hit);   // "" = clean (null would delete the key)
            }
            if (hit != null) {
                Finding f = new Finding(Sev.MEDIUM, "Spy code inside: " + a.label,
                        "This app contains code researchers found spying in Google Play games and apps: " + hit
                                + ". The app maker may not even know it's there. Update it; if it's still flagged, uninstall it.");
                f.pkg = a.pkg;
                if (spinok) f.reasons.add("Researchers named this exact app: " + fam + ".");
                f.act(new Act(Act.UNINSTALL, "Uninstall", a.pkg, null));
                Scanner.findingFor(r, f);
            }
        }
        ed.apply();
        if (skipped > 0) r.limits.add(skipped + " app(s) weren't checked for hidden spy code yet (80 per scan, so the phone "
                + "stays fast). The next scan checks them: results are remembered, so each scan gets further.");
    }

    /** Reads (never runs) the app's code files looking for the SDK fingerprints. */
    static String scan(String path) {
        try (ZipFile z = new ZipFile(path)) {
            // pass 1: library names (cheap, independent of the read budget)
            for (Enumeration<? extends ZipEntry> e1 = z.entries(); e1.hasMoreElements(); ) {
                String n = e1.nextElement().getName();
                for (String[] l : LIBS) if (n.startsWith("lib/") && n.endsWith("/" + l[0])) return l[1];
            }
            Enumeration<? extends ZipEntry> en = z.entries();
            long budget = 40L << 20;
            byte[] buf = new byte[1 << 16];
            while (en.hasMoreElements() && budget > 0) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (!(n.startsWith("classes") && n.endsWith(".dex"))) continue;
                // stream with a small overlap so a fingerprint split across two reads is still found
                String carry = "";
                try (InputStream in = z.getInputStream(e)) {
                    int k;
                    while ((k = in.read(buf)) > 0 && budget > 0) {
                        budget -= k;
                        String s = carry + new String(buf, 0, k, java.nio.charset.StandardCharsets.ISO_8859_1);
                        for (String[] sdk : SDK) if (s.contains(sdk[0])) return sdk[1];
                        carry = s.substring(Math.max(0, s.length() - 32));
                    }
                }
            }
        } catch (Throwable ignored) { }   // one broken or hostile app file must never stop the scan
        return null;
    }
}
