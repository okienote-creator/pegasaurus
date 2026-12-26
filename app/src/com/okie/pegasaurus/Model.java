package com.okie.pegasaurus;

import android.content.Intent;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Plain data classes shared by the scanner, the UI and the background job. */
final class Model {
    private Model() {}

    enum Sev {
        HIGH("Act now", 3, 0xFFC62828),
        MEDIUM("Check", 2, 0xFFEF6C00),
        LOW("Review", 1, 0xFF1565C0),
        INFO("Info", 0, 0xFF607D8B),
        OK("OK", 0, 0xFF2E7D32);

        final String label;
        final int rank;
        final int color;

        Sev(String label, int rank, int color) {
            this.label = label;
            this.rank = rank;
            this.color = color;
        }
    }

    enum Verdict {
        THREAT("Spyware or malware found", 0xFFC62828),
        WARNING("Warning signs found", 0xFFEF6C00),
        REVIEW("Nothing alarming, a few things to look at", 0xFF1565C0),
        CLEAN("No warning signs found", 0xFF2E7D32);

        final String headline;
        final int color;

        Verdict(String headline, int color) {
            this.headline = headline;
            this.color = color;
        }
    }

    /** A button under a finding. */
    static final class Act {
        static final int UNINSTALL = 1, APP_INFO = 2, TRUST = 3, OPEN = 4, FIX = 5, UNTRUST = 6, DELETE_FILE = 7;
        final int type;
        final String label;
        final String arg;      // package name or fix id
        final Intent intent;   // for OPEN

        Act(int type, String label, String arg, Intent intent) {
            this.type = type;
            this.label = label;
            this.arg = arg;
            this.intent = intent;
        }

        static Act fix(String label, String fixId) { return new Act(FIX, label, fixId, null); }
        static Act open(String label, Intent i) { return new Act(OPEN, label, null, i); }
    }

    static final class Finding {
        Sev sev;
        String title;
        String detail;
        String pkg;                       // set for findings about one app
        final List<String> reasons = new ArrayList<>();
        final List<Act> acts = new ArrayList<>();
        boolean knownThreat;
        boolean gov;                      // government-grade (mercenary) spyware: evidence, never offered for removal
        boolean stillAdmin;
        boolean isNew;
        boolean fromFiles;
        boolean monitoring;               // parental/family/employee monitoring app: shown, but never auto-removed
        int risk;                         // per-app risk score 0-100

        Finding(Sev sev, String title, String detail) {
            this.sev = sev;
            this.title = title;
            this.detail = detail;
        }

        Finding act(Act a) { acts.add(a); return this; }
    }

    /** What the scanner learned about one installed app. */
    static final class AppRecord {
        String pkg, label, installer, initiator, sourceDir, sha256, versionName;
        long firstInstall, lastUpdate, apkSize;
        int uid;
        boolean system, updatedSystem, enabled, launcher, batteryExempt;
        boolean platformSigned;           // signed with the same key as Android itself (only checked for factory apps)
        final Set<String> requested = new HashSet<>();
        final Set<String> granted = new HashSet<>();
        final List<String> certSha1 = new ArrayList<>();
        final List<String> certSha256 = new ArrayList<>();   // lower-case hex, as in the MVT/STIX indicator files
    }

    static final class ScanResult {
        Verdict verdict;
        int score;
        String summary;
        long at;
        int appCount;
        final List<Finding> findings = new ArrayList<>();
        final List<String> checked = new ArrayList<>();
        final List<String> limits = new ArrayList<>();
        final Set<String> packages = new HashSet<>();
        final Map<String, Set<String>> grants = new HashMap<>();
        int highCount, mediumCount, lowCount, fixableCount;
        boolean threatListLoaded;
        String threatListInfo = "";
    }
}
