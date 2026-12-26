# Pegasaurus: read this first

## What this is and why
Pegasaurus is a **free** Android anti-spyware app (package com.okie.pegasaurus) plus an optional PC deep-scan
companion (`pc/pegasaurus.py`). The owner survived about three years of being hacked and stalked. The mission: give people who are NOT tech experts ("noobs") real peace of mind, so nobody has to live
the way the owner did. Free forever, better than paid apps, strong enough that governments that use Pegasus notice.
It is meant to be on the Play Store and downloadable from GitHub.

## Core design (keep it)
- **One button: PROTECT ME** does it all: scans apps, files, photos, settings, SIM, AI apps, email risks, zero-click
  exposure, then fixes risky settings for the person (if "Fix it for me" is set up).
- **Toggles at the start, before the button:** Phone only / Phone + PC (strongest, uses USB or wireless debugging);
  Automatic remove (off by default, asks first, never deletes spyware files: they're evidence); always-on protection.
- **Survivor safety:** Quick exit on every screen, privacy screen, "Notes" disguise, safety plan, helplines.
- Plain words, no jargon. Never say "your phone is safe"; say "no known spyware found".
- Read-only checks; never break the phone; never test found keys or servers; secrets are masked.

## Where things are
- `app/`: Android app (plain Java, no Gradle). Build: `ANDROID_HOME=<sdk> ./build.sh` produces `Pegasaurus-2.0.apk`.
  The signing key `pegasaurus-release.jks` is NOT in git (the owner keeps it in their backup zip).
- `pc/`: PC companion. `release/`: newest APK. `UPGRADES.md`: every upgrade (1-99) and why.

## History
- Built in waves (UPGRADES.md has every upgrade and why): AI apps and AI chaining, zero-click/Pegasus, email forwarding,
  malware in apps/games, survivor safety, then six "elite" features: hidden tracker finder with signal meter, link/text
  checker, leaked password check, "who can see where you are", Elite mode, weekly reminder (TrackerActivity/TrackerWatch,
  LinkCheck, PasswordCheck, SimGuard LOCATION, EliteActivity, ScanJob).
- Tamper protection: Genuine.java checks the signing certificate at launch (fingerprint in README). Add the Google Play
  app-signing fingerprint to Genuine.OFFICIAL once the app is on Play.
- Not yet tested on a real phone. Samsung Exynos 2400 phones (One UI 8 / Android 16) are a main target.

## How to work on it (the owner's process: follow it without making them re-explain)
1. Keep a to-do list and do ONE step at a time.
2. Every step: send researchers for what's NEW (use as many agents as needed), BUILD it into the app, then send fresh
   testers to hunt bugs, including bugs the new code created (the first double-check found three that way).
3. Repeat until reviewers come back with nothing open ("no stone unturned").
4. Make it automatic: users shouldn't have to touch anything. Two ways to run it: on the phone alone, or phone + PC.
5. Whenever you learn something that would make Pegasaurus better, add it.
6. It goes on the Play Store and GitHub for FREE. The owner was hacked for three years; this is the app that would have
   saved them that hell.
Focus now: the phone side. The PC companion comes after.

## The to-do list (pass 3)
1. AI apps: every AI, and every AI installed together (done: built-in AI counted in chaining, tester-invitation fakes,
   AI memory poisoning)
2. Zero-click / Pegasus (done: list verified current to Dec 2026)
3. Email (done) · 4. Apps and games malware (done)
5. Mirroring and SIM cloning (done) · 6. PROTECT ME + survivor safety + tag finder hunt meter + tracker-following alert (done)
· Extra: Pegasus/mercenary traces, constant AI watch, tamper self-check (done) · 7. Re-check every fix, test, release (done:
15 rounds of fresh full-app hunters until both phone and PC came back clean; see UPGRADES.md wave 7)

Bug-hunt method that works: every round covers the WHOLE app (new code breaks old code), and compares checks and fixes with AOSP source
(raw.githubusercontent.com/aosp-mirror/...; android.googlesource.com is blocked here) to catch checks that silently can't work and
fixes that report "done" but change nothing on Android 12-16. A daily research task looks for new threats.
Release v2.0 is published (GitHub Releases). First real-phone PC scan done (wave 8). The Windows app is pc/Pegasaurus.bat ->
pc/Pegasaurus-App.pyw (runs pegasaurus.py --everything). Next: test the new phone main screen and the Windows app on the
real phone, then publish v2.1.
Never put the owner's personal details (device, school, schedule, other accounts) into this public repository.
