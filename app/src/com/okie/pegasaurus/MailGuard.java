package com.okie.pegasaurus;

import android.content.Context;
import android.content.Intent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.okie.pegasaurus.Model.Act;
import com.okie.pegasaurus.Model.AppRecord;
import com.okie.pegasaurus.Model.Finding;
import com.okie.pegasaurus.Model.ScanResult;
import com.okie.pegasaurus.Model.Sev;

/** Mail apps on the phone, and the ones known to keep your mail login or mail copies on their own servers. */
final class MailGuard {
    static final Map<String, String> CLOUD = new LinkedHashMap<>();
    static final Map<String, String> MAIL = new LinkedHashMap<>();
    static {
        CLOUD.put("com.easilydo.mail", "Edison Mail: was reported in 2020 to sell purchase data pulled from users' inboxes (opt-out exists); "
                + "a 2020 bug showed some iPhone users' mailboxes to strangers.");
        CLOUD.put("com.readdle.spark", "Spark: some features keep your mail on Readdle's servers, and older versions stored your mail "
                + "password there when sign-in without a password wasn't possible.");
        CLOUD.put("me.bluemail.mail", "BlueMail: its optional Mailbox service stores mail and attachments on its servers.");
        CLOUD.put("com.my.mail", "myMail (Mail.ru / VK): reported to send your mail username and password to its servers in Russia, "
                + "which then check your mail for you.");
        MAIL.put("com.google.android.gm", "Gmail");
        MAIL.put("com.microsoft.office.outlook", "Outlook");
        MAIL.put("com.yahoo.mobile.client.android.mail", "Yahoo Mail");
        MAIL.put("com.samsung.android.email.provider", "Samsung Email");
        MAIL.put("ch.protonmail.android", "Proton Mail");
        MAIL.put("org.kman.AquaMail", "Aqua Mail");
        MAIL.put("com.fsck.k9", "K-9 Mail");
        MAIL.put("net.thunderbird.android", "Thunderbird");
    }

    static void check(Context c, ScanResult r, List<AppRecord> apps) {
        r.checked.add("Mail apps, and mail apps that keep your login on their servers");
        List<String> found = new ArrayList<>();
        for (AppRecord a : apps) {
            String cloud = CLOUD.get(a.pkg);
            if (cloud != null) {
                Finding f = new Finding(Sev.LOW, "Mail app keeps access on its own servers: " + a.label,
                        cloud + " Uninstalling the app does NOT cut its access. If you stop using it, also remove it from your "
                                + "account's connected apps, or change your mail password.");
                f.pkg = a.pkg;
                f.act(Act.open("Check your mailbox", new Intent(c, MailActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)));
                Scanner.findingFor(r, f);
            }
            if (cloud != null || MAIL.containsKey(a.pkg)) found.add(a.label);
        }
        if (found.isEmpty()) return;
        Finding f = new Finding(Sev.INFO, "Check your email account for hidden forwarding (" + found.size() + " mail app(s))",
                "The quietest way to keep reading someone's email is a forwarding rule or connected app inside the account, which no "
                        + "phone scan can see and changing the password doesn't remove. Takes 5 minutes: tap below.");
        f.reasons.addAll(found);
        f.act(Act.open("Check my mailbox", new Intent(c, MailActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)));
        r.findings.add(f);
    }
}
