package com.okie.pegasaurus;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * "Has this password leaked?" Uses the free Pwned Passwords range service: only the first 5 characters of the
 * password's SHA-1 fingerprint leave the phone, never the password itself (k-anonymity).
 */
final class PasswordCheck {
    /** @return how many times it appears in known breaches (0 = not found); throws if offline. */
    static int timesLeaked(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        String h = Scanner.hex(md.digest(password.getBytes(StandardCharsets.UTF_8))).toUpperCase(Locale.ROOT);
        String prefix = h.substring(0, 5), rest = h.substring(5);
        HttpURLConnection c = (HttpURLConnection) new URL("https://api.pwnedpasswords.com/range/" + prefix).openConnection();
        c.setConnectTimeout(10000);
        c.setReadTimeout(15000);
        c.setRequestProperty("Add-Padding", "true");
        c.setRequestProperty("User-Agent", "Pegasaurus-Android");
        try (BufferedReader in = new BufferedReader(new InputStreamReader(c.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = in.readLine()) != null) {
                int colon = line.indexOf(':');
                if (colon > 0 && line.substring(0, colon).equalsIgnoreCase(rest)) {
                    try { return Integer.parseInt(line.substring(colon + 1).trim()); } catch (Exception e) { return 1; }
                }
            }
        } finally {
            c.disconnect();
        }
        return 0;
    }
}
