# Pegasaurus

A free Android anti-spyware app for people who aren't tech experts, so they can have peace of mind.
Made by a survivor of three years of hacking and stalking. Free forever.

**One button, PROTECT ME, does it all:** it scans every app, file and photo, checks for Pegasus-style
zero-click attacks, AI-app risks, email forwarding hijacks, malware in apps and games, SIM tricks, and
tap-to-pay card stealers, and fixes risky settings for you if you allow it.
The optional PC deep scan (`pc/pegasaurus.py`) checks the phone over USB debugging, like Amnesty's MVT.

- `app/`: the Android app (Java). Build with `./build.sh` (needs the Android SDK).
- `pc/`: the computer deep-scan companion.
- `release/`: the newest installable app (APK).
- `UPGRADES.md`: every upgrade and the reasons behind it.

Honest limits: no app can see inside the phone's modem or other apps' private storage, so Pegasaurus
says "no known spyware found", never "your phone is 100% safe".

## Is my copy the real one? (tamper protection)
Every official Pegasaurus is signed with the owner's private certificate (`CN=Pegasaurus, O=okie`, valid to 2054).
Nobody else has that key, so a changed or fake copy can't carry the same signature:
- Android refuses to install a re-signed copy over the real app.
- Pegasaurus checks its own signature every time it opens and warns you if your copy was tampered with.
- You can check it yourself. The official certificate fingerprint (SHA-256) is:
  `A1:AF:B4:ED:ED:D9:39:8D:30:21:C4:40:9D:96:05:55:62:BE:72:62:9C:B0:AC:EC:1F:FF:12:96:B5:B9:71:57`
  (`apksigner verify --print-certs Pegasaurus.apk`), and each release lists the APK's SHA-256 checksum.

Download Pegasaurus only from this GitHub page's Releases or from Google Play.
