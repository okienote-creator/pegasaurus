# Pegasaurus PC scan: start here

## Easiest way (Windows): no typing
1. On github.com/okienote-creator/pegasaurus, press the green **Code** button, then **Download ZIP**. Open the ZIP and
   choose **Extract all**.
2. Turn on USB debugging on the phone (steps below, or tap "How do I turn on USB debugging?" in the app).
3. Open the **pc** folder and double-click **Pegasaurus.bat**. If Python isn't installed, it installs it for you (one
   time).
4. Plug in the phone, tap **Allow** on it, and press **PROTECT MY PHONE**. Pegasaurus installs its phone app, turns on
   "Fix it for me", downloads the newest spyware lists, checks everything, runs the deep search and fixes risky
   settings. You get one screen with the result, what it fixed and what's left for you.

5. Anything that needs your OK gets a card with buttons: **It's mine, keep it**, **Take away its powers**, **Switch it
   off**. Press one and it's done for you: evidence is saved first, then it makes the change and checks it worked. You
   can put it back. For the few things only you can change, like your PIN, it opens the right page on the phone.

No cable? Press **"No cable? Use Wi-Fi"** in the app and type the numbers your phone shows.

## Or step by step (any computer)

**It's simple: about 2 minutes, one time.** You're flipping two switches that come with every Android phone. It's not hacking, it doesn't void your warranty, and you can switch it all back off afterwards.

## On the phone
1. **Turn on Developer mode:** Settings → About phone → *(Samsung: Software information →)* tap **Build number 7 times** fast. Enter your PIN if asked. You'll see "Developer mode has been turned on."
2. **Turn on USB debugging:** Settings → **Developer options** (now at the bottom of Settings) → switch on **USB debugging** → OK.

The Pegasaurus app walks you through this with buttons and ✓ marks: **Phone + PC → "Show me how (2 minutes)"**.

## On the computer (one time)
3. Install **Python** (free) from **python.org**. On Windows, tick **"Add Python to PATH"** on the first screen.
4. Put **pegasaurus.py** and **Pegasaurus-2.0.apk** in the same folder.
5. **Windows + Samsung phone:** install Samsung's **"Android USB Driver for Windows"** (free, from **developer.samsung.com** → search "Android USB Driver"). Without it, Windows may not see the phone at all. Macs and Linux don't need it.

## Run it
6. Plug the phone in with a USB cable. Open a terminal in that folder (Windows: click the folder's address bar, type `cmd`, press Enter) and run:

   On **Windows**, type:
   ```
   py pegasaurus.py --everything
   ```
   On Mac or Linux: `python3 pegasaurus.py --everything`

   Add `--auto-remove` at the end to switch off known spyware without being asked. It doesn't delete it: Pegasaurus
   first saves a copy of the app in the report folder (as evidence), then **disables** it so it stops running. You can
   switch it back on with the line in `undo-commands.txt`. Only if you also add `--uninstall` is it uninstalled (its data stays on the phone as evidence) (and
   only after a full copy is saved; `undo-commands.txt` then has the line that puts it back).

   Family locators and parental-control apps (Life360, Qustodio, FindMyKids and the like) are listed as "check", not
   as spyware: they can show someone where you are or what you do. That's fine if your family agreed to it; if not,
   someone may be using it to watch you. They are never switched off without asking.

   Think about your safety first: if someone you know put spyware on the phone, switching it off can alert them.
   Free, confidential help: stopstalkerware.org.

   The results also show up in the Pegasaurus app (Phone + PC). They're sent straight to the app over the cable, not
   saved in Downloads, so other apps can't read or fake them.
7. The phone asks **"Allow USB debugging?"**: tick *Always allow from this computer* and tap **Allow**.
   Nothing happening? Pull down the notification bar, tap the USB notice, and choose **File transfer**.

## No cable? Use Wi-Fi (Android 11 and newer)
Phone and computer on the same Wi-Fi. Developer options → turn on **Wireless debugging** → tap the words *Wireless debugging* → **Pair device with pairing code**. Then run:
```
py pegasaurus.py --wireless --everything
```
(Mac or Linux: `python3` instead of `py`) and type in the numbers the phone shows. Pegasaurus won't turn Wireless
debugging off while you're using it; turn it off yourself when you're done.

## When you're done
Developer options → turn **off** USB debugging (and Wireless debugging). Next time it's just one switch.
