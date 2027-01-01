package com.okie.pegasaurus;

import java.net.IDN;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks a link or a whole text message WITHOUT opening it (opening a spyware link is how phones get infected).
 * Pure Java so it can be tested on a computer.
 */
final class LinkCheck {
    static final class Result {
        int danger;                         // 0 safe-looking, 1 careful, 2 suspicious, 3 dangerous
        final List<String> reasons = new ArrayList<>();
        final List<String> links = new ArrayList<>();
        void flag(int lvl, String why) { danger = Math.max(danger, lvl); if (!reasons.contains(why)) reasons.add(why); }
    }

    // a quote ends a link, unless it's inside the address on purpose (paypal.com'@evil.help)
    private static final String CH = "[^\\s<>\"']|[\"'](?=[^\\s<>\"'/]*[@%]|\\.\\p{L})";
    static final Pattern URL = Pattern.compile("(?i)(?<![\\p{L}\\p{N}])((?:https?://|www\\.)(?:" + CH + ")+"
            // no list of endings is ever complete: any name.ending followed by /something is a link
            + "|[\\p{L}\\p{N}][\\p{L}\\p{N}.-]*\\.(?-i:[a-z]{2,24}|[A-Z]{2,24})(?::\\d{1,5})?/(?:" + CH + ")+"
            + "|[\\p{L}\\p{N}][\\p{L}\\p{N}.-]*\\.(?:com|net|org|info|xyz|top|io|co|me|ly|gl|link|click|live|site|online|app|ru|cn|tk|ml|ga|cf|gq|us|biz|shop|vip|icu|cc|ws|buzz|rest|support|sbs|cyou|loan|country|kim|monster|cfd|qpon|bond)(?:\\.[a-z]{2})?(?![\\p{L}\\p{N}-])(?:/(?:" + CH + ")*)?)");
    static final String[] SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly",
            "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "bl.ink", "lnkd.in", "qrco.de", "short.gy", "u.to"};
    static final String[] RISKY_TLDS = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "icu", "buzz", "rest", "sbs",
            "cyou", "zip", "mov", "live", "vip", "support", "work", "loan", "country", "kim", "monster"};
    /** brand → its real domains. A host that contains the brand but isn't one of these is a fake. */
    // real companies whose names happen to contain a brand word (citizensbank contains "citi")
    static final java.util.regex.Pattern REAL_LOOKALIKE = java.util.regex.Pattern.compile(
            "(^|\\.)(citizensbank\\.com|citizens\\.com|citizensone\\.com|cititrends\\.com|chaseamerica\\.com)$");

    static final String[][] BRANDS = {
            {"paypal", "paypal.com", "paypal.me"}, {"apple", "apple.com", "icloud.com", "apple.co", "apple.news"}, {"icloud", "icloud.com", "apple.com"},
            {"amazon", "amazon.com", "amazon.jobs", "amazon.co.uk", "amazon.ca", "amazon.de", "amzn.to", "amazon.in", "amazon.co.jp", "amazon.com.au",
             "amazon.fr", "amazon.it", "amazon.es", "amazon.com.mx", "amazon.com.br", "amazon.nl", "amazon.se", "amazon.pl",
             "amazon.com.be", "amazon.com.tr", "amazon.ae", "amazon.sa", "amazon.eg", "amazon.sg", "amazon.ie", "amazon.cn", "amazonaws.com", "media-amazon.com", "amazontrust.com"},
            {"google", "google.com", "goo.gl", "youtube.com", "g.co", "googleapis.com", "googleusercontent.com", "gstatic.com", "google.dev"}, {"microsoft", "microsoft.com", "live.com", "office.com", "microsoftonline.com", "microsoft365.com", "microsoftstore.com", "cloud.microsoft"},
            {"netflix", "netflix.com", "netflix.net"}, {"usps", "usps.com", "usps.gov"}, {"fedex", "fedex.com"}, {"ups", "ups.com"}, {"dhl", "dhl.com"},
            {"chase", "chase.com"}, {"wellsfargo", "wellsfargo.com", "wf.com"}, {"bankofamerica", "bankofamerica.com", "bofa.com"},
            {"citi", "citi.com", "citibank.com"}, {"venmo", "venmo.com"}, {"cashapp", "cash.app"}, {"zelle", "zellepay.com"},
            {"coinbase", "coinbase.com"}, {"facebook", "facebook.com", "fb.com", "fb.me", "facebookmail.com", "fbcdn.net", "facebook.net"}, {"instagram", "instagram.com", "cdninstagram.com"},
            {"whatsapp", "whatsapp.com", "wa.me", "whatsapp.net"}, {"samsung", "samsung.com", "samsung.com.cn"}, {"tmobile", "t-mobile.com"},
            {"t-mobile", "t-mobile.com"}, {"verizon", "verizon.com", "vzw.com"}, {"att", "att.com", "att.net"},
            {"irs", "irs.gov"}, {"walmart", "walmart.com", "walmart.ca", "walmart.com.mx"},
            {"costco", "costco.com", "costco.ca", "costco.co.uk", "costco.com.mx", "costco.co.jp", "costco.co.kr", "costco.com.au", "costco.com.tw"},
            {"ebay", "ebay.com", "ebay.com.tw", "ebay.co.uk", "ebay.de", "ebay.ca", "ebay.com.au", "ebay.fr", "ebay.it", "ebay.es", "ebay.at", "ebay.ch",
             "ebay.be", "ebay.ie", "ebay.nl", "ebay.pl", "ebay.com.hk", "ebay.com.sg", "ebay.com.my", "ebay.ph", "ebay.in"}};
    /**
     * Google runs its search site on almost every country ending (google.de, google.co.uk, google.com.au), so instead of a
     * huge list: google.<2-letter country>, or google.co.<country> / google.com.<country> where that second level is a real
     * public ending (so google.com.de, which anyone can get under com.de, doesn't count), or Google's own .google ending.
     * Anchored at the end, so google.evil.com and google.co.evil.com never match.
     */
    static final Pattern GOOGLE_COUNTRY = Pattern.compile("(^|\\.)google\\.(?:[a-z]{2}"
            + "|co\\.(?:uk|jp|in|kr|nz|za|id|il|th|ke|ug|ve|cr|ma|tz|zw|ao|bw|ls|mz|uz|zm|ck|vi)"
            + "|com\\.(?:au|br|mx|ar|tr|sg|hk|tw|my|ph|pk|sa|eg|ng|co|pe|ua|vn|bd|ec|gt|py|uy|bo|do|sv|ni|pa|pr|kw|qa|om|bh"
            + "|lb|ly|mt|cy|gh|et|na|jm|kh|np|sb|sl|af|ag|ai|bn|bz|cu|fj|gi|nf|pg|tj|vc|mm|tn))$"
            + "|\\.google$");
    /**
     * Delivery companies that really run a site on country endings (dhl.de, dhl.co.uk, ups.com.au): <brand>.<2-letter
     * country>, or <brand>.co.<country> / <brand>.com.<country> for real public endings. Only these global couriers: banks,
     * PayPal and Apple keep their explicit lists. Free country endings scammers grab (.tk .ml .ga .cf .gq) never count.
     * Anchored at the end, so dhl.evil.com and dhl.co.evil.com never match.
     */
    static final Pattern COURIER_COUNTRY = Pattern.compile("(^|\\.)(?:dhl|ups|fedex)\\.(?:(?!(?:tk|ml|ga|cf|gq)$)[a-z]{2}"
            + "|co\\.(?:uk|jp|in|kr|nz|za|id|il|th|ke)"
            + "|com\\.(?:au|br|mx|ar|tr|sg|hk|tw|my|ph|pk|sa|eg|ng|co|pe|ua|vn|cn))$");
    static final String[] SCAM_WORDS = {"verify your account", "account has been suspended", "account will be locked",
            "unusual activity", "suspicious activity", "confirm your identity", "package could not be delivered",
            "delivery attempt", "redelivery", "update your payment", "payment failed", "you have won", "claim your prize",
            "gift card", "toll", "unpaid", "final notice", "act now", "within 24 hours", "click the link", "reset your password",
            "refund", "crypto", "bitcoin", "wire transfer", "is this your", "is that you in this", "someone shared a photo",
            "your apple id", "your icloud"};
    // whole words only (so "toll" doesn't fire on "atoll" and "crypto" doesn't fire on "cryptography"); a plural "s" is allowed
    static final Pattern[] SCAM_WORD_RX = new Pattern[SCAM_WORDS.length];
    static {
        for (int i = 0; i < SCAM_WORDS.length; i++)
            SCAM_WORD_RX[i] = Pattern.compile("(?<![\\p{L}\\p{N}])" + Pattern.quote(SCAM_WORDS[i]) + "s?(?![\\p{L}\\p{N}])");
    }

    /** English letters mixed with Russian or Greek look-alikes inside one word ("paypal" with a Russian a): nobody writes a real name like that. */
    static final Pattern MIXED = Pattern.compile("[a-z][a-z0-9]*[\\p{IsCyrillic}\\p{IsGreek}]|[\\p{IsCyrillic}\\p{IsGreek}][\\p{IsCyrillic}\\p{IsGreek}0-9]*[a-z]");

    static Result check(String text, Function<String, Known> knownBadDomain) {
        Result r = new Result();
        if (text == null) return r;
        String lower = text.toLowerCase(Locale.ROOT);
        int words = 0;
        for (int i = 0; i < SCAM_WORDS.length; i++)
            if (SCAM_WORD_RX[i].matcher(lower).find()) { words++; r.flag(1, "Uses scam wording: \"" + SCAM_WORDS[i] + "\""); }

        Matcher m = URL.matcher(text);
        while (m.find()) {
            String raw = m.group(1).replaceAll("[).,;!?]+$", "");
            r.links.add(raw);
            checkUrl(raw, r, knownBadDomain);
        }
        // Texts often leave out https://, and no list of endings is ever complete (.in, .services, .help): look every
        // name with a dot in it up on the known-bad list. Only a hit, or a name with
        // look-alike letters mixed in, counts as a link here.
        for (String w : text.split("[^\\p{L}\\p{N}.-]+")) {
            String h = w.replaceAll("^[.-]+|[.-]+$", "").toLowerCase(Locale.ROOT);
            if (h.length() < 4 || h.length() > 253 || h.indexOf('.') < 0) continue;
            boolean done = false, inside = false;
            for (String l : r.links) {
                String x = l.toLowerCase(Locale.ROOT).replaceFirst("^https?://", "");
                // checked already only if it is that link's own site, not the start of a longer name (evil.com / evil.com.au)
                if (x.startsWith(h) && (x.length() == h.length() || "/:?#".indexOf(x.charAt(h.length())) >= 0)) { done = true; break; }
                if (x.contains(h)) inside = true;
            }
            // 4.7k-ohm is a measurement, not a site
            boolean fake = !inside && !Character.isDigit(h.charAt(h.lastIndexOf('.') + 1)) && MIXED.matcher(h).find();
            if (done || (!fake && knownBadDomain.apply(h) == null)) continue;
            r.links.add(h);
            checkUrl(h, r, knownBadDomain);
        }
        // pressure wording alone is common in real messages; together with a link it's the classic scam-text shape
        if (words >= 2 && !r.links.isEmpty()) r.flag(2, "Several pressure/scam phrases together with a link (typical of scam texts)");
        if (r.links.isEmpty() && words == 0) r.reasons.add("No links found in this text.");
        return r;
    }

    private static void checkUrl(String raw, Result r, Function<String, Known> bad) {
        // read the address the way a browser does: "\" counts as "/", and the real site is what comes after the last "@"
        String u = raw.replace('\\', '/').replaceFirst("(?i)^https?:/+", "");
        int end = 0;
        while (end < u.length() && "/?#".indexOf(u.charAt(end)) < 0) end++;
        String host = u.substring(0, end), userInfo = null, path = u.substring(end).replaceFirst("#.*", "");
        int at = host.lastIndexOf('@');
        if (at >= 0) { userInfo = host.substring(0, at); host = host.substring(at + 1); }
        if (!host.startsWith("[")) host = host.replaceFirst(":.*", "");
        if (host.indexOf('%') >= 0) {   // browsers decode %2e to a dot; no real link is written like that
            try { host = java.net.URLDecoder.decode(host.replace("+", "%2B"), "UTF-8"); } catch (Exception e) { /* keep as is */ }
            r.flag(2, "Hides its real address (" + host + ") behind % codes. Real links don't do that");
        }
        if (host.isEmpty()) return;
        // a closing quote, WhatsApp star, dash... typed right after the address isn't part of it. Only when no more dots
        // follow: in "paypal.com’.evil.com" everything belongs to the address.
        if (!host.startsWith("[")) host = host.replaceAll("[\u201c\u201d\u2018\u2019\u2026\u2014\u2013\u00bb\u203a*'\\]}|][^.\u3002\uff0e\uff61]*$", "")
                .replaceAll("_+$", "");
        host = host.replaceAll("[.\u3002\uff0e\uff61]$", "");
        // capital I used as a small l (appIe.com): only in mixed-case hosts; in an all-capitals host an I is just an I
        String looks = host.matches(".*\\p{Ll}.*") ? host.replace("I", "l") : host;
        host = host.toLowerCase(Locale.ROOT);
        looks = looks.toLowerCase(Locale.ROOT);
        String shown = host;
        boolean foreign = false;
        if (!host.matches("\\p{ASCII}*")) {
            foreign = true;
            r.flag(2, shown + " uses look-alike foreign letters, a classic fake-site trick");
            try { host = IDN.toASCII(host, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT); } catch (Exception e) { /* keep as is */ }
            looks = host;
        }

        Known k = bad.apply(host);
        if (k != null) r.flag(k.danger, shown + k.why);
        if (!foreign && (host.startsWith("xn--") || host.contains(".xn--"))) {
            String uni;
            try { uni = IDN.toUnicode(host); } catch (Exception e) { uni = host; }
            r.flag(2, shown + " uses look-alike foreign letters (shows as \"" + uni + "\"), a classic fake-site trick");
        }
        if (host.matches("\\d{1,3}(\\.\\d{1,3}){3}") || host.startsWith("["))
            r.flag(2, "Goes to a bare number address (" + shown + ") instead of a name. Real companies don't do that");
        if (userInfo != null) r.flag(2, "Hides the real address behind an \"@\" (the real site is " + shown + ")");
        for (String s : SHORTENERS)
            if (host.equals(s) || host.endsWith("." + s)) r.flag(1, shown + " is a link shortener that hides where it really goes");
        String tld = host.substring(host.lastIndexOf('.') + 1);
        for (String t : RISKY_TLDS) if (tld.equals(t)) r.flag(1, "Ends in ." + t + ", which scammers use a lot");
        if (host.split("\\.").length >= 5) r.flag(1, shown + " has an unusually long chain of sub-names");
        if (shown.chars().filter(ch -> ch == '-').count() >= 3) r.flag(1, shown + " has many dashes, common in fake sites");

        String flat = looks.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s").replace("rn", "m");
        for (String[] b : BRANDS) {
            String brand = b[0];
            // whole-word match on the domain's labels (citizensbank.com doesn't "contain" citi; paypal-login.xyz does mention paypal)
            java.util.regex.Pattern w = java.util.regex.Pattern.compile("(^|[.-])" + java.util.regex.Pattern.quote(brand) + "([.-]|$)");
            // or glued to typical scam words: mycitibank, paypalsecure, secureamazon (but not pineapple, cities, purchase)
            java.util.regex.Pattern glued = java.util.regex.Pattern.compile("(^|[.-]|my|secure|login|verify|get|the|online|support)"
                    + java.util.regex.Pattern.quote(brand)
                    + "(bank|login|secure|verify|support|alerts?|account|pay|help|service|online|update|id|[.-]|$)");
            boolean mentions = w.matcher(host).find() || w.matcher(flat).find()
                    || ((glued.matcher(host).find() || glued.matcher(flat).find()) && !REAL_LOOKALIKE.matcher(host).find());
            if (!mentions) continue;
            boolean real = false;
            for (int i = 1; i < b.length; i++) if (host.equals(b[i]) || host.endsWith("." + b[i])) real = true;
            if (brand.equals("google") && GOOGLE_COUNTRY.matcher(host).find()) real = true;
            if ((brand.equals("dhl") || brand.equals("ups") || brand.equals("fedex")) && COURIER_COUNTRY.matcher(host).find()) real = true;
            if (!real && (brand.length() >= 4 || host.startsWith(brand + "-") || host.startsWith(brand + ".")))
                r.flag(2, shown + " pretends to be " + brand + " but isn't " + brand + "'s real website");
        }
        if (path.toLowerCase(Locale.ROOT).matches(".*\\.(apk|exe|scr|bat|msi|dmg)(\\?.*)?$"))
            r.flag(3, "Downloads an app/program file directly. Never install apps from text links");
        if (raw.toLowerCase(Locale.ROOT).startsWith("http://") && path.toLowerCase(Locale.ROOT).matches(".*(login|signin|verify|account|password).*"))
            r.flag(2, "Asks for a login over an unencrypted (http) connection");
    }

    /** What a listed site is. The lists also hold the ordinary websites of the companies that sell these apps. */
    static final class Known {
        final int danger; final String why;
        Known(int danger, String why) { this.danger = danger; this.why = why; }
        static Known of(ThreatDb.Family f) {
            if ("watchware".equals(f.type)) return new Known(1, " belongs to " + f.name + ", an app families use to see where "
                    + "someone is or what they do on their phone. It's a real company, but only use it if you agreed to be watched");
            if (f.isStalkerware()) return new Known(2, " belongs to " + f.name + ", an app made for watching someone's phone. "
                    + "Don't install anything from it");
            return spyware(f.name);
        }
        static Known spyware(String name) { return new Known(3, " is a KNOWN SPYWARE SERVER (" + name + "). Don't open it."); }
    }

    static String verdict(Result r) {
        switch (r.danger) {
            case 3: return "DANGEROUS: don't open this.";
            case 2: return "Suspicious: don't open this unless you're sure about it.";
            case 1: return "Be careful: some warning signs.";
            default: return r.links.isEmpty() ? "Nothing dangerous found." : "No warning signs found.";
        }
    }
}
