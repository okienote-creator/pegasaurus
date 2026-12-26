package com.okie.pegasaurus;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

/**
 * Mailbox lock-down. Hackers and stalkers quietly copy email with forwarding, hidden filters, delegates, app passwords
 * and connected apps. These settings live on the mail company's servers, so no app can read them without your
 * password. This walks you to each exact page. Nothing here changes anything by itself.
 */
public class MailActivity extends StepActivity {
    void web(String url) { go(new Intent(Intent.ACTION_VIEW, Uri.parse(url))); }

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        content.addView(text("Is someone reading your email?", 22, true));
        content.addView(text("The most common way someone keeps reading your email after a break-in isn't spyware. It's a setting "
                + "they switch on inside your account: forwarding, a hidden filter, a delegate or a connected app. Changing your password "
                + "does NOT turn most of these off. Check each one below. Pages open in your browser: sign in there. If you find "
                + "anything you didn't set up, take a screenshot first (evidence), then remove it.", 14, false));

        content.addView(text("Gmail", 18, true));
        step("m_g_fwd", "1. Forwarding and POP/IMAP",
                "Is your mail being forwarded to an address you don't know? Also turn off POP and IMAP if you only use the Gmail app "
                        + "(they let another mail program download everything). Tip: the page works best with \"Desktop site\" on in your browser menu. Have more than one Gmail? "
                        + "Tap your picture at the top of the page to switch, and check each account.",
                "Open Gmail forwarding", () -> web("https://mail.google.com/mail/u/0/#settings/fwdandpop"));
        step("m_g_filter", "2. Filters",
                "Look for any filter that forwards mail, deletes it, or skips the inbox. Attackers hide bank and password-reset "
                        + "emails this way so you never see them.",
                "Open Gmail filters", () -> web("https://mail.google.com/mail/u/0/#settings/filters"));
        step("m_g_deleg", "3. Delegates (\"Grant access to your account\")",
                "A delegate can read, send and delete your email. If one is listed that you didn't add, remove it and change your "
                        + "password right away (Google's own advice).",
                "Open Accounts settings", () -> web("https://mail.google.com/mail/u/0/#settings/accounts"));
        step("m_g_apps", "4. Connected apps",
                "Apps that \"have access to your Google Account\" can read your mail on their own servers, forever, until you remove them. "
                        + "Remove anything you don't recognise, especially anything with Gmail access.",
                "Open connected apps", () -> web("https://myaccount.google.com/connections"));
        step("m_g_apppw", "5. App passwords",
                "App passwords let a program sign in without your 2-step code. Delete any you don't use.",
                "Open app passwords", () -> web("https://myaccount.google.com/apppasswords"));
        step("m_g_dev", "6. Devices and recovery info",
                "Sign out of any device you don't recognise. Make sure the recovery phone and email are YOURS, because attackers swap "
                        + "them so they can get back in after you change your password.",
                "Open Security Checkup", () -> web("https://myaccount.google.com/security-checkup"));

        content.addView(text("Outlook / Hotmail", 18, true));
        step("m_o_fwd", "Forwarding, rules and sign-in history",
                "outlook.com → Settings → Mail → Forwarding: untick \"Enable forwarding\". Then Settings → Mail → Rules: delete "
                        + "rules you didn't make. Then check recent sign-ins (last 30 days). People report hacker rules coming back, "
                        + "so check again a week later.",
                "Open sign-in history", () -> web("https://account.live.com/activity"));
        content.addView(button("Open Outlook mail settings", () -> web("https://outlook.live.com/mail/0/options/mail/forwarding")));

        content.addView(text("Yahoo", 18, true));
        step("m_y", "Filters, forwarding and app passwords",
                "Yahoo Mail → Settings → More settings → Filters and Mailboxes (forwarding). Then Account security → Recent activity "
                        + "and App passwords. Yahoo app passwords KEEP WORKING after you change your password: delete them by hand.",
                "Open Yahoo account security", () -> web("https://login.yahoo.com/account/security"));

        content.addView(text("iCloud", 18, true));
        step("m_i", "Mail forwarding and rules",
                "icloud.com → Mail → Settings → Mail Forwarding: clear \"Forward my email to\". Watch for \"Delete messages after "
                        + "forwarding\", which hides the theft completely. Then check Rules.",
                "Open iCloud Mail", () -> web("https://www.icloud.com/mail"));

        content.addView(text("Proton", 18, true));
        step("m_p", "Forwarding and filters",
                "Settings → All settings → Proton Mail → Auto-reply and forward, then Filters (including Sieve filters).",
                "Open Proton settings", () -> web("https://account.proton.me/mail/auto-reply"));

        content.addView(text("Work, school or internet-company email", 18, true));
        step("m_other", "Same checks, on the website",
                "Samsung Email and other phone mail apps only show your mail; forwarding and rules live on the provider's website "
                        + "(Comcast/Xfinity, AT&T, Spectrum, your school…). Sign in there and look for: Forwarding, Filters/Rules, "
                        + "Connected apps, Recovery info. For work email, ask IT to check for forwarding rules and mailbox delegates.",
                null, null);

        content.addView(text("Why Pegasaurus can't just check this for you: these settings are on Google's, Microsoft's or Yahoo's "
                + "computers, not your phone. Reading them would mean giving this app your email password, which no safety app should "
                + "ever ask for.", 13, false));
    }
}
