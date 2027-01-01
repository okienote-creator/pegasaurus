# Pegasaurus 2.0: the 50 upgrades, biggest impact first

Everything 1.0 did is kept: known-stalkerware matching by name and certificate, monitoring apps,
accessibility, notification readers, keyboards, device admins and owners, hidden icons, fake system
names, sideloaded and USB-installed apps, new-app tracking, root, test keys, patch age, encryption,
screen lock, USB debugging, developer options, proxy, VPN, extra certificates, restart reminder,
permission lists, "I trust this app", the safe uninstall flow, the safety note, sharing and the
6-part checklist.

## A. It fixes things itself ("Fix it for me")
1. **Fix-it-for-me engine.** One-time USB grant (`pegasaurus.py --setup` does it), then one-tap fixes on the phone.
2. **Turn off USB debugging** with one tap (it warns that this ends the USB connection).
3. **Detect and turn off wireless debugging** (remote control over Wi-Fi). New check.
4. **Take screen-reading (accessibility) access away** from a flagged app without uninstalling it.
5. **Take notification access away** from a flagged app.
6. **Remove a hidden proxy** that routes your web traffic through someone else's server.
7. **Detect and re-enable Play Protect app checking** when something switched it off. New check.
8. **Undo for every change**, with a log of what Pegasaurus changed and when.
9. **Fix all button**: applies every safe settings fix at once. It never touches apps; you decide those one by one.

## B. It catches more spyware
10. **App file fingerprints (SHA-256)** of every downloaded app checked against 3,400+ known spyware files. Catches renamed copies.
11. **Government spyware lists from MVT** (Pegasus, Predator, RCS Lab, Candiru, Cellebrite and 15 more), not just stalkerware.
12. **Spyware server check**: proxy and Private DNS compared against 5,900+ known spyware servers.
13. **Bundled offline threat list**: works on first launch without internet (1.0 showed "NOT LOADED").
14. **Risk score 0–100 per app** that combines every warning sign, instead of separate flags.
15. **Password autofill service** check: a sideloaded autofill app sees every password.
16. **Smart Lock / trust agent** check: catches an app that can keep the phone unlocked.
17. **Text-forwarding detection**: apps that can both read and send texts (steals login codes).
18. **Call-recording detection**: microphone + phone state + call history together.
19. **Default texting / phone / home-screen app** not from a store gets flagged.
20. **Digital assistant** check (sees the screen and listens when called).
21. **Installer chain**: names the app that installed each sideloaded app, and flags it if that installer was itself sideloaded.
22. **Suspicious names** ("spy", "monitor", "system update", "wifi service"…).
23. **Newly granted access**: flags apps that got texts, location, mic… since your last scan.
24. **Runs non-stop in the background** (battery-optimization exempt) counts toward risk.
25. **Starts at boot**, asks for **all files**, **change system settings**, **usage access**, **install apps** or **draw over apps**: all weighted into the risk score.
26. **Verified boot, bootloader lock and Samsung Knox tamper fuse** read where the phone allows.
27. **Work profile / Secure Folder / extra users** detection (places a scan can't see into).

## C. It protects you even when you forget
28. **Daily background scan** (toggle on the main screen).
29. **Alerts**: notification if spyware appears, a new high-risk warning shows up, or a new app is installed.
30. **Weekly automatic threat-list update** in the background.
31. **One-tap manual update** pulls the latest lists from Echap and MVT directly (22 sources).
32. **Security score 0–100** at the top, so you see at a glance if things got better or worse.
33. **Scan history** (last 30 scans) with score and verdict.

## D. Settings it now checks and can fix
34. **Messages and login codes on the lock screen**: check plus one-tap fix to hide them.
35. **Screen timeout over 5 minutes**: check plus one-tap fix to set 1 minute.
36. **Stay awake while charging**: check plus fix.
37. **Developer options**: one-tap off.
38. **Private DNS**: flags unknown or malicious DNS servers, and offers one-tap encrypted DNS (Cloudflare) as an optional extra.
39. **Always-on VPN app** is named, so you know who runs it.

## E. Evidence and clarity
40. **Save full report as an HTML file** (evidence you can keep or show a helper).
41. **Known-threat badge + safety screen** with hotline buttons shown on top when stalkerware is found.
42. **Untrust** apps you trusted earlier, from the main screen.
43. **Dark mode** follows the phone's setting.
44. **"What this scan checked" and "What no scan can see"** expanded to cover everything new.

## F. Checklist additions
45. **Samsung Auto Blocker + Maximum restrictions** (blocks sideloading, USB attacks, malicious images).
46. **Samsung account devices** check.
47. **Find Hub + SmartThings Find** location check.

## G. PC companion (`pegasaurus.py`)
48. **One-command setup**: installs the app and turns on Fix it for me (`--setup`).
49. **Deep USB scan**: 50 checks that phone apps can't do: app-ops (usage access, install unknown apps, overlay), running processes vs. Pegasus process names, hidden temp folder, hosts file, APK files in storage, network connections.
50. **USB-side fixes**: revokes install-unknown-apps, overlay and usage access per app (asks first), with an undo file.

Under the hood: 6 MB → 0.27 MB, no third-party libraries, works on Android 8 through 16.

## Bonus: Scan every file and photo (added on request)
51. **Full storage scan.** Checks every file in phone storage and SD cards (except other apps' private Android/data folders, which Android blocks for every app):
    - fingerprints (SHA-256) every app installer, program and zip-type file against 3,400+ known spyware files
    - catches apps and programs **disguised** as photos, videos or documents by reading what each file really is
    - checks every photo for a **program hidden after the picture data**
    - lists stray .apk installer files, with a Delete button for confirmed spyware files
    - remembers unchanged files, so repeat scans are fast. Nothing leaves the phone.
    Needs "All files access" (one tap, the app takes you to the switch).
52. **One button: "PROTECT ME — do everything".** In order: asks once for All-files access, downloads the newest spyware lists, checks every app and setting, fixes every safe setting automatically, scans every file and photo, turns on daily + real-time protection, rescans, and shows one plain summary.
53. **Real-time file guard.** The moment a new file, photo or download lands on the phone, Pegasaurus checks it and alerts you if it's spyware, a disguised app, or a photo hiding a program.
54. **Survives restarts.** Daily scans and the file guard turn themselves back on after the phone reboots or the app updates.
55. **"Remove threats automatically" switch** (Step 1, right above PROTECT ME). OFF by default with a clear warning. When ON, PROTECT ME deletes spyware files and removes known spyware apps one after another (Android shows one OK box per app), and the safety pop-ups are skipped.
56. **PC helper `--auto-remove`**: removes known spyware over USB with no prompts at all (undo command saved).
57. **PC helper `--deep`**: the forensic method used to catch Pegasus. Pulls Android's own full system report (crash logs, process, network and app history) and matches everything in it against all known spyware traces, including Pegasus/NSO. Saves the report as evidence.
58. **PC helper `--everything`**: one command: install/set up the phone app, scan, deep scan, fix every safe setting. Add `--auto-remove` to also remove spyware.
59. **"Phone only" / "Phone + PC (strongest)" switch.** PC mode shows the one command to copy, and the PC's results appear right in the app afterwards (the PC copies them onto the phone).
60. **Screen mirroring & remote control detection** (phone + PC): TeamViewer, AnyDesk, AirDroid, RustDesk, VNC and 14 more. The PC also catches anything recording/mirroring the screen *right now*.
61. **Texts and calls copied elsewhere**: Link to Windows, Samsung "Call & text on other devices", KDE Connect, Pushbullet; the PC lists every linked companion device.
62. **Call forwarding alarm**: how calls and voice verification codes get hijacked, with one-tap *#21# check and ##21# turn-off.
63. **SIM swap detection**: alerts when the SIM/eSIM changes between scans, and when the SIM is in but service suddenly drops (the main SIM-swap sign). Daily background scan included.
64. **SIM & number lock-down screen**: 6 guided steps (forwarding check, SIM PIN with lock-out warning, carrier number lock for T-Mobile/Verizon/AT&T/others, SIM-swap warning signs, linked-device cleanup). Never changes the SIM itself.
65. **PC: accounts, Bluetooth pairings, SIMs/eSIMs** signed in or paired on the phone, all things Android hides from apps.
66. **"Set up the PC scan" guide in the app**: says up front it's simple (2 minutes, one time), walks through Developer mode, USB debugging, Python on the PC, the first "Allow" pop-up, Wi-Fi option and switching it off after, with buttons to the right screens and live ✓ marks as each step gets done.
67. **PC helper `--wireless`**: no cable needed (Android 11+), pairs with the phone's 6-digit code. It also prints the setup steps itself if it can't find the phone.
68. **PC mode is smarter**: the app doesn't nag about the USB debugging you turned on for the scan, and nothing switches off wireless debugging mid-scan.
69. **Hidden tracker finder**: AirTags, SmartTags, Tiles, Chipolos and Google Find My tags, with live signal strength to walk to where it's hidden; flags tags "away from their owner".
70. **"Is this link safe?"**: paste or share any text/link. Checks it WITHOUT opening it: known spyware servers, fake brand sites (paypa1, usps-redelivery…), look-alike letters, hidden "@" tricks, bare IP addresses, direct app downloads, shorteners, scam wording.
71. **Leaked password check**: the password never leaves the phone (only 5 characters of a scrambled fingerprint).
72. **Family-tracker / location-sharing app detection**: Life360, FamiSafe, Qustodio, Bark, MMGuardian and more.
73. **Elite protection screen**: daily restart, updates, Auto Blocker / Advanced Protection, 2G off (fake cell towers), Lockdown, strong PIN, passkeys/security keys, Signal, radios off, monthly deep scan, and what to do if you're sure you were hacked (with free helplines).
74. **Weekly "all clear" notification** for peace of mind.

## Wave 4: AI, zero-click, email, games, survivor safety (all phone-side, all read-only)

75. **AI app inventory**: lists every AI app on the phone and what each one can reach (screen, notifications, microphone…).
76. **Fake AI app detector**: an app calling itself ChatGPT, Gemini, Claude, DeepSeek, Copilot, Perplexity, Grok, Sora, Meta AI, Kimi, Qwen… that isn't the real company's app. Highest alarm if it was sideloaded.
77. **AI catalog of documented problems** (version-aware where a fix exists): 40+ AI apps with sourced issues: DeepSeek leak, Microsoft Office FlagLeft bug, Sogou keyboard, Comet AI browser, Meta AI public-feed leak, Character.AI, Replika, Talkie (pulled by Apple Nov 2026), Otter/Fireflies voiceprint lawsuits, CapCut/Hypic/Gauth (pulled from US stores), Kimi/Qwen/Doubao (Taiwan NSB findings), Notion AI, Bumble/Tinder AI, Ada and more. Plus known malicious AI apps and look-alikes (fake "Socratic", fake Doubao, fake Midjourney/Sora).
78. **AI X-ray (possible undisclosed bugs)**: opens every AI app's own file (never runs it) and checks for the security mistakes researchers keep finding: built-in secret keys for OpenAI/Anthropic/Google/AWS/Hugging Face (shown masked, never used), unencrypted traffic, debug builds, open data doors, old Android targets, abandoned apps. Works on store, sideloaded AND home-made AI apps.
79. **AI chaining check ("thing inside another thing")**: flags when one AI can read what your other AIs show, so a booby-trapped message can hop between them (the way researchers hijacked Gemini through a calendar invite).
80. **AI takeover pattern** (accessibility + draw-over-apps + internet + sideloaded: how PromptSpy/Herodotus-style malware works) and **hidden AI photo-reader** (sideloaded apps with photo access carrying text-recognition models: the SparkCat pattern).
81. **Open AI server check**: Ollama / llama.cpp / LM Studio left open on the phone or your whole Wi-Fi.
82. **AI keyboard and assistant check**: who is your keyboard and default assistant.
83. **"Lock down your AI" step**: Gemini lock-screen and connected apps, Calendar invites, Galaxy AI on-device only, ChatGPT/Copilot memory and connectors, WhatsApp Advanced chat privacy.
84. **Zero-click (Pegasus-style) exposure**: compares your security patch with every Android hole officially confirmed as used in real attacks (2023-2026, Google/Samsung/Qualcomm/CISA), filtered to your phone's brand and chip, and tells you exactly which ones are still open.
85. **Booby-trapped image detector**: finds images built like the LANDFALL spyware attack on Samsung phones (raw DNG disguised as a WhatsApp .jpg, or with a hidden zip of programs attached), plus known Pegasus-for-Android leftovers.
86. **Browser engine check**: Chrome/WebView not updated (the door Predator spyware uses).
87. **Restart nudge** (most zero-click spyware dies on reboot) and **Advanced Protection** status (Android 16).
88. **Zero-click shields screen**: 11 steps: Samsung Auto Blocker max, WhatsApp Strict account settings, Messages auto-download off, Telegram/Signal, Chrome JavaScript optimizer, 2G off, Quick Share, Wi-Fi calling on old Exynos modems, Lockdown, and free forensic help (Access Now, Amnesty).
89. **"Check my email" screen**: walks you to the exact Gmail/Outlook/Yahoo/iCloud/Proton pages for forwarding, hidden filters, delegates, connected apps, app passwords and recovery info, where hackers keep reading mail after a password change.
90. **Mail apps that keep your login on their servers** (Edison, Spark, BlueMail Mailbox, myMail) flagged, with how to cut their access.
91. **Games and apps**: 50+ documented Play Store malware apps (Anatsa, Vapor, SpyLoan, Mandrake, Crocodilus, SuperCard X, Datzbro…) and spy SDKs hidden inside games (SpinOk, Necro, SparkCat) found by scanning app code.
92. **Instant tripwires**: alert the moment someone turns on accessibility, a notification reader, a new keyboard or assistant, a proxy, Private DNS, wireless debugging or switches off app scanning.
93. **Live rules feed** (ready to switch on): new threats can be added daily without an app update. Rules can only ADD warnings, never hide one.
94. **Quick exit** on every screen, **privacy screen** (blocks screenshots/screen recording of Pegasaurus), **disguise icon as "Notes"**, **Safety plan** (plan before removing, keep evidence, check shared accounts, physical trackers) and **helplines by country**.

### Double and triple check (done)
Three independent code reviews plus hands-on tests of every new detector. Fixed before release:
- A hacked or broken update feed can no longer hide, weaken or remove warnings, crash a scan, or mark a real app for auto-removal.
- The instant alerts can't be dodged by an app named like Pegasaurus (e.g. com.okie.pegasaurusx).
- One huge or booby-trapped file or app can no longer crash the whole scan (everything is read in small chunks).
- Auto-remove never deletes spyware FILES or the Pegasus package: they're kept as evidence for you to decide.
- False alarms removed: disabled Chrome, duplicate patch/restart warnings, exploits for the wrong chip, "SIM changed" from roaming, "no service" from a basement, ordinary apps flagged as AI servers.
- Disguise mode: alerts say only "Reminder". Share menu says "Check link safety".
- Quick exit removes the app from recent apps on every screen.
Tested on fake attack files: LANDFALL-style image caught, clean RAW photo ignored, decoy file ignored, SpinOk/Necro spy code caught, hidden programs in photos caught (even across chunk boundaries), planted AI keys caught once each and masked.

### Wave 5: full re-check (fresh reviewers) + Samsung Exynos 2400 fixes
New checks:
- 95. Tap-to-pay card stealers (NGate / SuperCard X style NFC relay apps from outside a store).
- 96. Apps that can secretly redirect the calls you dial, or screen your incoming calls.
- 97. Sideloaded VPN apps (they can see all your internet traffic).
- 98. Remote-control power check: sideloaded apps that can read your screen AND tap for you (BTMOB, ClayRat, Herodotus).
- 99. Instant alerts when your texting app, password autofill or always-on VPN is changed.
Fixes:
- No more false "You're protected" / weekly "all clear" while orange or red items, monitoring apps or spyware files exist. Wording is now "no known spyware found", never "protected".
- Auto-remove never removes family or parental apps; "I set this up myself" now quiets them (they stay listed as info).
- Confirmations before removing screen-reader access or turning on encrypted DNS. One-tap proxy fix only offered when it actually works.
- Alerts never show their contents on the lock screen. Quick exit stays on screen during scans.
- No false "keyboard added" alarm when you add a keyboard language.
- Link checker: no false scam warnings for real sites (Citizens Bank, Amazon/Microsoft/Google/Facebook/WhatsApp/Instagram servers, paypal.me); fakes like mycitibank-alerts.com are still caught.
- AI key scanner: no false key from long web names.
- Fake installer names can't make an app look like it came from a store; a planted PC result can't show green or crash the app.
- Samsung Exynos 2400: correct chip detection (Exynos 2400 uses AMD Xclipse graphics, not Mali). One UI 8 menu paths fixed (Auto restart, Advanced Protection alongside Auto Blocker, the 2G switch may be hidden by your carrier).
Tested: 28/28 link cases, planted AI keys, hidden-program photos; build clean.

### Wave 6: new threats from December 2026 research (phone + PC)
- 100. **GhostBroker** (ESET, Dec 17 2026; github.com/eset/malware-ioc/tree/master/darkswordbroker_ghostbroker): app fingerprints and its 5 servers (auroraex.info, h5.auroraex.net, admin/relay/a.168.bot) built in; com.auroraex.app shown only as "Check this app" because a third party, not ESET, reported that name. Zero-click list: CVE-2026-43499 ("GhostLock") and CVE-2026-43284 ("Dirty Frag"), fixed in patch 2026-11-05, kept in their own list with the wording "researchers (ESET) caught it being used in real attacks" (Google hasn't confirmed them the way it did the others).
- 101. **TZRat** (ESET, Dec 1 2026; github.com/eset/malware-ioc/tree/master/tzrat): 2 fingerprints, 12 servers; any package containing "tianzeadmin" is known malware; any app called "Chrome"/"Google Chrome" that isn't Google's Chrome (stable/beta/dev/canary) and didn't come from a store is flagged "pretends to be Chrome". Phone-only mode with Wireless debugging on now explains TZRat's self-pairing trick and says to turn it off and tap "Revoke USB debugging authorizations". PC: tz_keylog.db (and, lower confidence, ka_silence.wav) in /data/local/tmp.
- 102. **Candiru "BADFRIEND" WeChat zero-click** (Citizen Lab, Dec 17 2026): WeChat older than 8.0.80 gets "Update WeChat". Version numbers are compared number by number (8.0.9 is older than 8.0.80).
- 103. **CorpMDM "Cargo Hijack"** (Cyble, Dec 22 2026): 2 fingerprints and cargo-portal-europe.com. Call-forwarding card and SIM steps now say deleting the app does NOT turn forwarding off: dial ##002# or check with your carrier.
- 104. **RatHat** (CyberXTron, Dec 12 2026): 4 package names and indianoil.cc. com.shell.a and com.service.util were left out (too generic). PC: liblocal-service.so and frpc in /data/local/tmp.
- 105. **MOTT.ADB botnet** (CloudSEK): network debugging on port 5555 is reported on the phone (when Android lets the app read it) and on the PC; the botnet's ".b" and ".w" files only count when port 5555 is open too, because the names are generic.
- 106. **PromptSpy** (ESET, Feb 2026; github.com/eset/malware-ioc/tree/master/promptspy): 9 fingerprints, mgardownload.com and m-mgarg.com.
- 107. **Silenced trackers** (Oct 2026 add-on that disables the AirTag speaker): the tracker screen says "A tag can be silenced and still follow you: don't wait for a beep; use the scan."
All of these are built into the app and PC companion (ThreatDb.EXTRA, AppGuard, ZeroClick, pegasaurus.py BUILTIN_IOCS), so a list update or an offline run can't drop them. New malware family type "malware" shows as "Spy malware found", not "stalkerware" or "government-grade".

### Wave 7: re-check every fix (step 7, 15 rounds of fresh bug hunters over the WHOLE app and PC side)
Every round re-read all of the old code too, because new code can break old code. New method from round 6 on: compare each check
and each "Fix it for me" action with Android's own source (AOSP) to find checks that silently can't work on Android 12-16.
- 108. **Checks that could never fire, now fixed:** PC screen-capture check (wrong line), PC device-admin check (wrong format),
  phone and PC Play Protect check (key unused since Android 11; now `verifier_verify_adb_installs`), keyboard watch (Android 14+
  blocks the setting; now read through InputMethodManager), PC "unusual programs" (/data/local/tmp now seen via full command lines),
  PC screen-lock check on Android 12-15 (answer was on stderr). Unreadable Smart Lock and always-on VPN checks removed, not faked.
- 109. **Fixes that said "done" but changed nothing, now real:** phone "Remove notification access" (opens the real switch; the PC uses
  `cmd notification disallow_listener`), proxy removal on phone and PC (real change even when ":0" was already stored; host/port/PAC
  keys cleared, exact undo), PC permission fixes for uid-mode app-ops (`--uid`), PC uninstall of device-admin spyware (switched off instead).
- 110. **Evidence and safety:** zero-click-shaped files are evidence (no "delete"), `--uninstall` keeps the app's data (`-k`), installer
  files are kept, a multi-step fix that fails partway keeps its undo lines, a scan changes nothing on the phone.
- 111. **Alerts give nothing away:** AI, security-setting and new-file alerts name no app or file (details shown in the app only);
  a second setting change adds to the in-app card instead of erasing it.
- 112. **Monitoring apps** (Life360, FindMyKids, WiseMo...) decided by name on phone and PC: never "known spyware", never auto-removed.
- 113. **No false alarms on a stock Samsung Galaxy:** Galaxy Watch pairing gets the calm alert, everyday words ("Claude Monet", "Sora") aren't
  fake AI apps, no "new keyboard" alarm after updating, Secure Folder apps get their real names, system programs own their ports.
- 114. **Honest wording:** no "all clear"/"healthy"/"nothing behaves like spyware"; offline PC runs say "couldn't fully check" instead
  of "No known spyware was found"; a broken download never wipes a good saved spyware list.

### Wave 8: first real-phone test, and 10x easier to use
- 115. **First real-phone test (Samsung, Android 17):** the PC scan ran end to end. The deep search reported mSpy
  "traces" that were only Google's own settings list naming hundreds of apps. Long comma-separated app-name lists are
  now skipped, so that can't raise a false alarm again; real traces (an app starting, a package record) still count.
- 116. **Windows app, no typing:** double-click `pc/Pegasaurus.bat` (installs Python if needed), plug in the phone,
  press PROTECT MY PHONE. It watches for the phone ("Plug in your phone" / "Tap Allow" / "connected"), downloads the
  phone app if it's missing, then runs the full `--everything` scan with live steps and shows one result screen:
  what to look at, what it fixed, what to do on the phone, what waits for your OK. Wi-Fi option with a simple form.
  Honest: an offline run says "Couldn't fully check", never "No known spyware found".
- 117. **Phone main screen rebuilt for beginners:** verdict, Phone only / Phone + PC, auto-remove choice, then ONE
  big PROTECT ME button; then only what needs you. Tools are big tiles; settings, minor findings and the report are
  folded away. A PC-scan alert and the evidence buttons (save/share report) are never hidden in a fold.
- 118. **Text from the phone can't fake results:** account names and app labels are written by other apps, so any
  newline in them is flattened. A spyware-made account name can no longer pose as "done: removed spyware", a "FAILED"
  fix, or "uninstall Pegasaurus" on the PC result screen. The Windows app trusts setup messages only during setup and
  fix results only after the verdict. Four rounds of fresh bug hunters checked this wave.
- 119. **Helpers do the looking for you (PC):** after the scan, helpers open Play Protect, the SIM manager and each risky
  app's page on the phone, read them, and save a screenshot and the text. They also fingerprint-check installer files in
  storage and tell an active phone line from an old SIM record. Read-only.
- 120. **One card per problem, with buttons (PC):** "It's mine, keep it" (asks again only if the app gains a new power),
  "Take away its powers", "Switch it off", "Put it back the way it was", and one button for all risky apps. Every
  button saves evidence first, makes the change, reads it back to prove it worked, and writes a dated evidence log with
  file fingerprints. Known spyware and monitoring apps always show the safety warning first and are never in "all".
  Things Android won't let a computer change (PIN, accounts, Play Protect, call forwarding) open on the right page.
- 121. **Private results stay private:** scan reports, evidence and choices are in .gitignore.

### Daily research, 2026-12-26
- 122. **The daily phone update works now.** The app only accepts a rules file marked `"format": 1` and rules/rules.json never had
  it, so every phone refused the update since 2.0. Fixed in the file itself, so phones that already have the app get it. build.sh
  now stops if that mark is missing.
- 123. **WhatsApp bug used in real attacks** (CVE-2026-23871, in CISA's exploited list since Dec 9 2026): one crafted message can
  reveal your IP address, so your rough location. WhatsApp and WhatsApp Business older than 2.26.17.4 get "Update WhatsApp".
- 124. **Chrome / WebView checked by version**, not only by age: older than 157.0.8103 has CVE-2026-125350 (CISA, Nov 10 2026).
- 125. **Pixel modem bug** CVE-2026-58704 (CISA, Sep 16 2026; fixed in patch 2026-09-05) added to the zero-click list.
- 126. **PC scan checks the same apps** (WhatsApp, WeChat, Chrome, WebView), with a button that opens each one's update page.
- Checked, nothing to add: MVT and Echap spyware lists unchanged. Already covered: TZRat, GhostBroker, CorpMDM, RatHat, BADFRIEND,
  PromptSpy, BTMOB. Left out because no source named the fixing Android patch: Linux CVE-2026-46300, -53362, -52910. Not read
  (sites blocked from the build machine): Kaspersky's Keenadu app list, Samsung's December bulletin, Zscaler's report.
- 127. **A half-failed list download can't erase spyware entries** (up to 8,498 in a test with the real lists). Lists that couldn't
  be reached keep the copy already on the phone, the app says so, and it tries again the next day.
- 128. **PROTECT ME and "Update threat list" also get the newest Pegasaurus rules** and say so if they couldn't. Before, only the
  background job did, and it hid every failure.
- 129. **Downloads get their own daily job** (UpdateJob): Android cuts background internet for apps that aren't opened for days, except
  for jobs that ask for a network. The scan job still runs offline.
- 130. **BTMOB is "spy malware", not "government-grade spyware"**: it's a criminal banking trojan, so it can be removed. Text from the
  rules feed is also cleaned in the link checker.
- 131. **PC: a phone that drops out mid-scan gives no verdict** ("The phone stopped answering, scan again"). Before, silence read as
  clean and could end in "No known spyware was found". Known spyware found before the drop is still reported.
- 132. **PC: every spyware list must load** before it says the full lists were checked. One loaded list used to be enough.
- 133. **PC: the undo file is written before each change**, so closing the app or a power cut can't lose the way back.
- 134. **PC: right answers for two old checks:** the texting app is read from Android's "role" (the old setting is stale since
  Android 10), and apps that only listen inside the phone no longer count as "accepting connections from outside". Apps with
  "android" in their name are no longer skipped there. Wireless debugging that was just fixed shows as fixed.
- 135. **A frozen phone, a cut-off change, one failed list:** a check the phone never answers makes the PC scan say "couldn't fully
  check"; a change that was interrupted keeps its undo line and says it may have gone through; a family app (FindMyKids, WiseMo)
  can't turn into "stalkerware" when only the list that says so fails to download.

## Daily research, 2026-12-27
- 136. **Keenadu servers** (malware built into some cheap Android phones and tablets at the factory): 19 servers named by Sophos and
  also by Kaspersky or the HaGeZi threat list, in the phone app, the PC scan and the live feed. Several imitate Google: gvvt1.com is
  the malware's, gvt1.com (one v) is Google's.
- Checked, nothing to add: MVT and Echap lists and CISA's exploited list (nothing new for Android) unchanged. Samsung's December
  bulletin: no reports of its bugs being used in attacks. CorpMDM "Cargo Hijack" was already covered. No fingerprints or servers
  could be read for RemControl (Group-IB) or Gangsta RAT (Zscaler).
- 137. **Link check and web-traffic checks tell company websites from spyware servers.** After a list update, life360.com, bark.us and
  others were called a "KNOWN SPYWARE SERVER". Family apps and phone-watching products are now named as what they are.
- 138. **A SIM swap can't be swallowed any more.** One found by the background scan sends its own alert (before, Android 8-13 phones
  could miss it). The news is saved the moment it's found and stays until it was really on the screen, even if Android stops the app
  halfway or PROTECT ME scans twice. A SIM that's off for a while, or comes back, doesn't alarm again.
- 139. **Browser bug check only compares Google's own WebView and Chrome versions**; other makers number theirs differently.
- 140. **PC: honest deep scan and verdict.** System logs that never answer can't end in "No match"; a known spyware installer in
  storage now reaches the verdict and the reports, not only its card.
- 141. **PC: fixes survive a locked file or a short dropout.** Antivirus holding a saved spyware copy no longer hides that "Switch it
  off" worked, a locked undo, log or results file never hides what was done or stops the other fixes, a change cut off by a loose cable keeps its way back, and an old
  dropout no longer stops spyware from being switched off.
- 142. **Tapping an alert never opens an old result.** If a background scan ran since the result on the screen, the app scans again
  first. Before, an alert about new spyware or a SIM swap could open an old "No known spyware found" screen.
- 143. **PC: a damaged system report can't crash the deep scan**; the main system logs are read instead.

## Daily research, 2026-12-28
- 144. **78 more malware app names**, each from the researchers' own report or two separate sources: Manic, ArcticRAT, Godfather Tech,
  TrickMo, Oblivion RAT, the MoYu/BADBOX TV apps, DCHSpy (state spyware posing as VPN apps), Midnight Mimosa and XCPE (built into some
  cheap phones and TV boxes), and 45 apps where Doctor Web found the MagicAd ad malware. The ad apps, and the new "File Manager" spy
  app with a very plain package name (com.core.services), are shown as "check this app", not as known spyware. Built-in malware no
  longer gets an Uninstall button that can't work. Plus 15 RatHat servers published by Zimperium.
- Checked, nothing to add: MVT and Echap lists and CISA's exploited list unchanged for Android; no new mercenary spyware indicators,
  AI-app attack, tracker or SIM trick since the last run. Names that only one collection listed were left out.
- 145. **File results stay on the screen.** A new scan of apps and settings made a "spyware file found" card disappear. Recent file
  results are kept, older ones are checked again. An alert about a dangerous file now really opens a screen that shows it.
- 146. **New apps stay marked NEW until you've seen them.** The background scan used up that news before anyone opened the app.
- 147. **PC: visiting a spy app maker's website isn't an infection.** One look at mspy.com could end in "Known spyware was FOUND".
  It's now a thing to check.
  Echap's own list says which addresses are websites and which are the servers spy apps report to: servers still count as found. (Corrected in 157: some addresses are both.)
- 148. **PC: a partly unreadable system report can't end in "No match"**: the system logs are read too, and no kind of damaged zip can
  stop the scan.
- 149. **PC: the result buttons still work after the cable drops** (the phone's identity is read at the start, not at the end). "It's
  mine, keep it" survives a locked file. `--uninstall` checks that the saved copy still exists right before it uninstalls.
- 150. **Tracker search never says "no trackers" unless it really listened.** The screen turning off, Location being off or a failed
  Bluetooth scan could end in "No trackers heard nearby ✓". The screen now stays on, and an unfinished search says so.
- 151. **SIM and setting alerts open a fresh scan too**, like the other alerts (142).

## Daily research, 2026-12-29
- 152. **CyberDakait** (Group-IB, Dec 2026: fake bank apps in India that read texts and forward calls; about 18,000 phones): 33 app
  fingerprints, 5 servers, 64 fake bank pages. The addresses were cross-checked in two public collections. The PC scan gets only the
  servers: tapping a scam link isn't an infection.
- Checked, nothing to add: MVT, Echap, Zimperium and ESET lists and CISA's exploited list unchanged for Android; Doctor Web's 2026 and
  Q4 reviews (sample fingerprints only, no names or servers). No new mercenary spyware indicators, AI-app attack, tracker or SIM trick.
- 153. **Quick exit clears recent apps from every screen.** From a tool screen it closed only that screen, and the scan results stayed
  one tap away in recent apps.
- 154. **The first dangerous file after PROTECT ME sets off an alert.** It used to be taken for something that was always there.
- 155. **Undo gives access back to one app only.** Undoing "take away screen-reading access" for one app gave it back to every app it
  had been taken from, and switched off helpers turned on since.
- 156. **Tracker search only counts time it could really hear.** Location off pauses the two minutes; Bluetooth off ends the search.
- 157. **PC deep scan: fewer false alarms, fewer misses.** Shared services that ordinary apps use (Umeng, 360 Jiagu, AppRTC, an Azure
  front door) no longer mean "known spyware". Addresses that are both a seller's site and a spy app's server: server-style names
  (users.name.com) count as found; the plain website stays "check this", and the text says the spy app may use it too. A partly
  unreadable report always says so.
- 158. **Link check finds known bad addresses written without https://**, whatever their ending. "Visit cardprotections.in" used to
  come out as "no links found".
- 159. **File alerts: nothing forgotten, nothing repeated.** A check without file access no longer wipes the memory of dangerous files; a
  file already seen in the app isn't announced as new; after background protection was off, the first check speaks up.

## Daily research, 2026-12-30
- 160. **7,666 more known malware apps recognised by their exact file**, plus 149 of their servers (Zimperium's public list,
  github.com/Zimperium/IOC): ClayRat, GodFather, Hook, FatBoyPanel, Gigabud, RatHat, ToxicPanda, BTMOB and about 40 more families.
  Earlier runs only checked that list for changes and never took in what was already there. The phone and PC apps use the same file
  (pc/tools/known-malware.txt; build.sh copies it, pc/tools/make-malware-list.py rebuilds it). Left out: iPhone files, apps that only
  use virtualization, shared hosting, old server names, and 106,000 one-off SMS stealers from 2022-2024 (would make the app much bigger).
- 161. **26 more malware app names**, each in two separate sources: Bazuka, Perseus and Hirudo (ThreatFabric), Mirax (Cleafy, Group-IB),
  Godfather Tech (CloudSEK), three app-lockers with Midnight Mimosa (Bitdefender), phone-bill fraud apps (CERT Polska). Also in the daily
  phone update. Servers of Bazuka, Godfather Tech, DevilNFC, Mirax, SuperCard X and GravityRAT (Lookout, Nov 2026).
- 162. **Candiru's servers** (Citizen Lab "AdFection", Oct 2026: spyware sent through ads) in the phone's link, VPN and DNS checks. Not in
  the PC scan: these ads made huge numbers of ordinary phones contact such servers, so a trace is not a sign of infection.
- Checked, nothing to add: Kaspersky's fake VPN app (Dec 30) uses CVE-2026-43284, which the app already checks (needs the 2026-11-05
  patch); no app name or server was published. MVT, Echap, ESET and Doctor Web lists unchanged; CISA's new entries are company servers.
  Still no January 2027 Android or Samsung bulletin.
- 163. **PC: apps are checked by who signed them.** The scan had 483 spyware makers' certificates but never compared them with the apps on
  the phone, so a spy app under a new name could be missed. It reads only the signature part of each app file, not the whole app.
- 164. **PC: an app whose file couldn't be read is never counted as clean.** It's named, and the result says the check wasn't complete.
  Apps that exist only in a work profile or Secure Folder are now read too.
- 165. **Leaving during a scan no longer silences the alert.** A dangerous file counts as seen only once the result was on screen.
- 166. **Link check: links without https:// with any ending** (dhl-parcel.cyou/ab12), and names with look-alike Russian or Greek letters.
  A long text says that only its first 4,000 characters were checked.
- 167. **PC window:** one phone on both Wi-Fi and cable is one phone, not "more than one"; a phone app download that was cut off is thrown
  away and downloaded again; "Replace it and scan again" goes away once the old app was replaced; opening Pegasaurus.bat inside the ZIP
  says to extract it first; odd characters in a phone's model name can't stop the report on Windows.
- 168. **16 spy apps get their own name.** Echap writes some headings as "name :" with an extra space, so JJSpy, KidsShield, NexSpy,
  WebWatcher, Spylix and others were found but reported as "RealtimeSpy" or "AndroidPolice". Fixed in the reader and the built-in list.

## Daily research, 2026-12-31
- 169. **About 900 more spy apps recognised by their exact file**, from two more public lists that earlier runs only watched for changes:
  ESET (github.com/eset/malware-ioc: ProSpy/ToSpy posing as Signal and ToTok, VajraSpy, AridSpy, BadBazaar, GravityRAT, BirdCall,
  NGate...) and AndroDR (github.com/android-sigma-rules/rules, CC BY 4.0: SpyNote, Arsink, AntiDot, Triada, XCPE, FinSpy,
  NoviSpy, EagleMsgSpy...). Same shared file for phone and PC. Left out: payment scams that don't spy, ad and DDoS botnets, coin
  miners, unnamed samples, and samples named AetherC2 (also the name of a game emulator).
- 170. **New app names**: NetAxiom (TAJ APPS, Dec 29: a fake OfferUp "verify your identity" page), DragonDoll (Positive Technologies:
  a fake Chrome update), StreamRAT (ThreatFabric), NFCShare (D3Lab). Also in the daily phone update. The fake "File Manager"
  (CoreServices) is now also known by its exact file. Servers of DragonDoll, ProSpy, XCPE, Midnight Mimosa, BankBot-YNRK and Oblivion RAT.
  Fake download sites of ProSpy, DCHSpy, MarkiRAT and DragonDoll: phone link check only, as visiting a page isn't an infection.
- Checked, nothing to add: MVT, Echap, Zimperium, ESET and Doctor Web lists unchanged; CISA's new entry is a company server. No
  January 2027 bulletin yet (Google's usual day is the first Monday, Jan 4). No new mercenary spyware, AI-app, tracker or SIM trick.
  Left out: app names with a single source, Paragon's certificate names (not servers), DoNot's servers from 2021.
- 171. **No more "Chrome hasn't updated in 6574 days"** on an up-to-date phone: a browser still running from the phone's own system has
  a made-up file date. The version check still catches an old browser.
- 172. **Link check: punctuation right after a link** (curly quotes, WhatsApp *bold*, dashes) no longer makes a real site look fake.
  More real company sites known (google.dev, cloud.microsoft, amazon.jobs...).
- 173. **"I trust this app" now also works for AI apps.** Known spyware is still flagged.
- 174. **Nothing of Pegasaurus is copied to a new phone.** The old phone's SIM memory and "Notes" disguise setting made no sense there:
  the icon could say Pegasaurus while the app thought it was disguised.
- 175. **PC:** an app with "friday" in its name isn't taken for the hacking tool Frida; no black windows popping up while two
  connections are seen; eSIMs counted right on Android 12 and 14; a maker's own com.android.core isn't called spyware (same rule as the
  phone app); an app's older signing keys are checked too; "No VPN app is running" instead of "No VPN".
- 176. **Link check reads an address the way a browser does.** A fake link could hide its real site behind a backslash, an @, a quote or
  % codes (paypal-login.help\@paypal.com) and come out as clean.
- 177. **File scan: a save cut short can't leave a half answer** that would count a file as clean from then on.
