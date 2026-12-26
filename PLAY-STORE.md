# Getting Pegasaurus on the Google Play Store

1. **Developer account:** play.google.com/console, one-time $25, ID verification. New personal accounts must run a **closed test with at least 12 testers for 14 days** before going public. Your friends can be the testers.
2. **Keep `pegasaurus-release.jks` safe forever** (password: pegasaurus; change it before publishing). Lose it and you can never update the app. Play will also ask you to enroll in "Play App Signing" (say yes).
3. **Upload an .aab, not an .apk.** Play requires bundles; this build makes an APK. That's the one packaging change needed before upload.
4. **Sensitive permissions need a declaration form in the console:**
   - *All files access* (MANAGE_EXTERNAL_STORAGE): pick **"Anti-virus / device security"**. That's an approved use.
   - *Query all packages* (QUERY_ALL_PACKAGES): pick **"Device security / anti-malware"**. Approved use.
   - *Phone state*: explain "detects call forwarding and SIM-swap signs".
   - WRITE_SECURE_SETTINGS is only granted from a PC by the user, which is allowed.
5. **Privacy policy page (required):** say that scans run on the phone, nothing is uploaded, and the only internet use is downloading public spyware lists.
6. **Data safety form:** "No data collected, no data shared."
7. **Don't name it after Pegasus/NSO or use their logos**, and avoid "100% protection" claims. Google rejects absolute security claims.
8. **The PC helper** isn't on Play. Host `pegasaurus.py` on GitHub and link it in the app description.
