"""
Pegasaurus for Windows: the PC scan with one button, no typing.

Double-click "Pegasaurus.bat" (or this file). Plug the phone in, press PROTECT MY PHONE, and it does everything:
installs the Pegasaurus phone app, turns on its "Fix it for me", downloads the newest spyware lists, runs every check
and the deep search, and fixes risky settings. It runs pegasaurus.py (next to this file) underneath, so the checks are
exactly the same as the command line version.
"""
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

import tkinter as tk
from tkinter import messagebox, ttk

# pythonw (double-click) has no console: give print() somewhere harmless to go
if sys.stdout is None:
    sys.stdout = open(os.devnull, "w")
if sys.stderr is None:
    sys.stderr = open(os.devnull, "w")

HERE = Path(__file__).resolve().parent
SCANNER = HERE / "pegasaurus.py"
APK_NAME = "Pegasaurus-2.0.apk"
APK_URL = "https://github.com/okienote-creator/pegasaurus/raw/main/release/" + APK_NAME
WIN = sys.platform == "win32"

# colours and fonts
BG, CARD, INK, SOFT = "#f4f6fb", "#ffffff", "#1b1f2a", "#5b6475"
BLUE, GREEN, ORANGE, RED, GREY = "#2952e3", "#1f8f4e", "#d9730d", "#c62828", "#9aa3b2"
FONT = "Segoe UI" if WIN else "DejaVu Sans"

USB_HELP = (
    "One time only, about 2 minutes:\n\n"
    "1.  Open Settings > About phone > Software information.\n"
    "2.  Tap \"Build number\" 7 times. Enter your PIN if asked.\n"
    "     You'll see \"Developer mode has been turned on\".\n"
    "3.  Go back to Settings. At the very bottom, open Developer options.\n"
    "4.  Turn on \"USB debugging\".\n"
    "5.  Plug the phone into this computer with a USB cable and unlock it.\n"
    "6.  Tap \"Allow\" on the phone (tick \"Always allow from this computer\").\n\n"
    "Samsung: if Auto Blocker is on (Settings > Security and privacy > Auto Blocker), turn it off while scanning, "
    "or USB debugging stays greyed out."
)

# progress steps, in the order pegasaurus.py --everything does them, with the words that start each one
STEPS = [
    ("connect", "Connect to your phone", ("Looking for the phone", "Wireless setup")),
    ("app", "Install the phone app and turn on \"Fix it for me\"", ("Installing ", "Fix it for me is ON")),
    ("lists", "Get the newest spyware lists", ("Updating spyware indicator lists",)),
    ("checks", "Check apps, settings and permissions", ("Running ",)),
    ("deep", "Deep search of Android's own records (2-10 minutes)", ("Deep scan:",)),
    ("fix", "Fix risky settings for you", ("=== Fixing ===", "Nothing to fix automatically", "Auto-remove is ON")),
    ("helpers", "Helpers open and read the settings pages for you", ("Helpers: checking",)),
]
SAFETY = ("Think about your safety first.\n\nIf someone you know put this app on your phone, they may notice when it stops "
          "working. If that person could hurt you, choose No and get free, private help first: thehotline.org, "
          "1-800-799-7233, or stopstalkerware.org.\n\nEvidence is saved before anything is changed.\n\nGo ahead?")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def python_exe():
    """python.exe (not pythonw.exe) so the scanner's output can be read."""
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe" and (exe.parent / "python.exe").exists():
        return str(exe.parent / "python.exe")
    return str(exe)


def find_apk():
    for p in (HERE / APK_NAME, HERE.parent / "release" / APK_NAME, Path.home() / "Downloads" / APK_NAME):
        if p.exists() and p.stat().st_size > 100_000 and zipfile.is_zipfile(p):   # not a download that was cut off
            return p
    return None


def hidden():
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if WIN else {}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Pegasaurus: protect your phone")
        self.geometry("760x720")
        self.minsize(640, 600)
        self.configure(bg=BG)
        self.q = queue.Queue()
        self.adb = None
        self.phone_state = "starting"
        self.scanning = False
        self.proc = None
        self.report_dir = None
        self.verdict = None
        self.auto_remove = tk.BooleanVar(value=False)
        self.replace_old, self.busy = False, False
        self.cards, self.card_rows, self.queue_ids, self.bulk = {}, {}, [], None
        self.wifi = None   # (pair address, code, connect address) when scanning over Wi-Fi
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Big.Horizontal.TProgressbar", thickness=14, troughcolor="#e3e7f0", background=BLUE)
        if not SCANNER.exists():
            messagebox.showerror("Pegasaurus", f"pegasaurus.py is missing.\n\nPut it in this folder:\n{HERE}")
            self.destroy()
            return
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.show_home()
        threading.Thread(target=self.watch_phone, daemon=True).start()
        self.after(150, self.pump)

    # ------------------------------------------------------------------ helpers
    def on_close(self):
        if self.busy and not messagebox.askyesno("Pegasaurus", "A fix is still being made on the phone. Close anyway?"):
            return
        if self.scanning and self.proc and self.proc.poll() is None:
            if not messagebox.askyesno("Pegasaurus", "A scan is still running. Stop it and close Pegasaurus?\n\n"
                                                     "Any setting already changed stays changed (the undo file in "
                                                     "the report folder can put it back)."):
                return
            try:
                self.proc.terminate()
            except Exception:
                pass
        self.destroy()

    def clear(self):
        self.unbind_all("<MouseWheel>")
        for w in self.winfo_children():
            w.destroy()

    def label(self, parent, text, size=11, bold=False, color=INK, **kw):
        return tk.Label(parent, text=text, font=(FONT, size, "bold" if bold else "normal"), fg=color,
                        bg=parent["bg"], justify="left", anchor="w", **kw)

    def card(self, parent, **pack):
        f = tk.Frame(parent, bg=CARD, highlightbackground="#dde2ec", highlightthickness=1)
        f.pack(fill="x", padx=24, pady=8, **pack)
        return f

    def big_button(self, parent, text, cmd, color=BLUE, size=17):
        b = tk.Button(parent, text=text, command=cmd, font=(FONT, size, "bold"), fg="white", bg=color,
                      activebackground=color, activeforeground="white", relief="flat", cursor="hand2",
                      padx=24, pady=14, bd=0)
        return b

    def link(self, parent, text, cmd):
        l = tk.Label(parent, text=text, font=(FONT, 11, "underline"), fg=BLUE, bg=parent["bg"], cursor="hand2")
        l.bind("<Button-1>", lambda e: cmd())
        return l

    # --------------------------------------------------------------- home screen
    def show_home(self):
        self.clear()
        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", padx=24, pady=(22, 4))
        self.label(top, "🦖 Pegasaurus", 24, True).pack(anchor="w")
        self.label(top, "Checks your Android phone for spyware and fixes risky settings for you. Free.",
                   12, color=SOFT).pack(anchor="w")

        c1 = self.card(self)
        row = tk.Frame(c1, bg=CARD)
        row.pack(fill="x", padx=18, pady=(16, 6))
        self.dot = tk.Label(row, text="●", font=(FONT, 22), fg=GREY, bg=CARD)
        self.dot.pack(side="left")
        col = tk.Frame(row, bg=CARD)
        col.pack(side="left", padx=10, fill="x", expand=True)
        self.phone_title = self.label(col, "Getting ready…", 15, True)
        self.phone_title.pack(anchor="w")
        self.phone_hint = self.label(col, "", 11, color=SOFT, wraplength=560)
        self.phone_hint.pack(anchor="w")
        links = tk.Frame(c1, bg=CARD)
        links.pack(fill="x", padx=18, pady=(2, 14))
        self.link(links, "How do I turn on USB debugging?", self.show_usb_help).pack(side="left")
        tk.Label(links, text="   ·   ", bg=CARD, fg=GREY).pack(side="left")
        self.link(links, "No cable? Use Wi-Fi", self.show_wifi).pack(side="left")

        c2 = self.card(self)
        cb = tk.Checkbutton(c2, text="  Also remove known spyware for me", variable=self.auto_remove,
                            font=(FONT, 12), bg=CARD, activebackground=CARD, anchor="w",
                            command=self.on_auto_remove)
        cb.pack(fill="x", padx=14, pady=(12, 0))
        self.label(c2, "Off: Pegasaurus shows you what it finds and you decide. Spyware files are never deleted: "
                       "they're evidence.", 10, color=SOFT, wraplength=640).pack(anchor="w", padx=18, pady=(0, 12))

        mid = tk.Frame(self, bg=BG)
        mid.pack(fill="x", padx=24, pady=(14, 4))
        self.go = self.big_button(mid, "PROTECT MY PHONE", self.start, size=20)
        self.go.pack(fill="x")
        self.label(mid, "Takes about 5-15 minutes. Keep the phone plugged in and unlocked.", 11,
                   color=SOFT).pack(pady=8)

        foot = tk.Frame(self, bg=BG)
        foot.pack(side="bottom", fill="x", padx=24, pady=14)
        self.label(foot, "Pegasaurus says \"no known spyware found\", never \"100% safe\". In danger? "
                         "Help: thehotline.org · 1-800-799-7233 · stopstalkerware.org", 9, color=SOFT,
                   wraplength=700).pack(anchor="w")
        self.paint_phone()

    def on_auto_remove(self):
        if self.auto_remove.get():
            ok = messagebox.askyesno(
                "Remove spyware automatically?",
                "If Pegasaurus finds KNOWN spyware, it will switch it off right away (a copy is kept as evidence).\n\n"
                "Whoever installed it may notice it stopped working. If that person could hurt you, choose No, "
                "scan first, and make a safety plan (stopstalkerware.org).\n\nTurn on automatic removal?")
            self.auto_remove.set(ok)

    def show_usb_help(self):
        w = tk.Toplevel(self, bg=CARD)
        w.title("Turn on USB debugging")
        w.geometry("560x430")
        self.label(w, "Turn on USB debugging", 16, True).pack(anchor="w", padx=20, pady=(18, 6))
        self.label(w, USB_HELP, 11, wraplength=510).pack(anchor="w", padx=20)
        self.big_button(w, "Got it", w.destroy, size=12).pack(pady=16)

    def show_wifi(self):
        w = tk.Toplevel(self, bg=CARD)
        w.title("Scan over Wi-Fi")
        w.geometry("560x470")
        self.label(w, "Scan over Wi-Fi (no cable)", 16, True).pack(anchor="w", padx=20, pady=(18, 4))
        self.label(w, "Phone and computer must be on the same Wi-Fi. On the phone: Settings > Developer options > "
                      "Wireless debugging > On. Tap the words \"Wireless debugging\", then \"Pair device with pairing "
                      "code\".", 11, wraplength=510).pack(anchor="w", padx=20)
        entries = []
        for text, hint in (("Pairing box: IP address & port", "like 192.168.1.23:37199"),
                           ("Pairing box: 6-digit code", "like 482913"),
                           ("Main Wireless debugging screen: IP address & port", "like 192.168.1.23:41567")):
            self.label(w, text, 11, True).pack(anchor="w", padx=20, pady=(10, 0))
            e = tk.Entry(w, font=(FONT, 12))
            e.pack(fill="x", padx=20)
            self.label(w, hint, 9, color=SOFT).pack(anchor="w", padx=20)
            entries.append(e)

        def go():
            vals = [e.get().strip() for e in entries]
            if not re.fullmatch(r"[\w.\-\[\]:]+:\d{2,5}", vals[0]) or not re.fullmatch(r"\d{6}", vals[1]) \
                    or not re.fullmatch(r"[\w.\-\[\]:]+:\d{2,5}", vals[2]):
                messagebox.showwarning("Pegasaurus", "Please type the numbers exactly as the phone shows them.",
                                       parent=w)
                return
            self.wifi = tuple(vals)
            w.destroy()
            self.start()
        self.big_button(w, "Connect and protect", go, size=12).pack(pady=16)

    # ------------------------------------------------------------ phone watcher
    def watch_phone(self):
        """Find (or download) adb, then report the phone's state every 2 seconds while not scanning."""
        try:
            sys.path.insert(0, str(HERE))
            import pegasaurus as P  # noqa: same folder
            self.q.put(("phone", "preparing", ""))
            adb = P.find_adb(None)
            subprocess.run([adb, "start-server"], capture_output=True, timeout=60, **hidden())
            self.adb = adb
        except (Exception, SystemExit):  # find_adb exits when adb can't be downloaded
            self.q.put(("phone", "noadb", ""))
            return
        while True:
            if not self.scanning:
                try:
                    out = subprocess.run([self.adb, "devices", "-l"], capture_output=True, text=True,
                                         timeout=15, **hidden()).stdout
                except Exception:
                    out = ""
                devs = [l.split() for l in out.splitlines()[1:] if l.strip()]
                ready = [d for d in devs if len(d) > 1 and d[1] == "device"]
                if len(ready) > 1:   # the same phone on Wi-Fi and on the cable is one phone
                    one = P.same_phone(self.adb, [d[0] for d in ready])
                    ready = [d for d in ready if d[0] in one]
                if len(ready) > 1:
                    self.q.put(("phone", "many", ""))
                elif ready:
                    model = next((x.split(":", 1)[1] for x in ready[0] if x.startswith("model:")), "phone")
                    self.q.put(("phone", "ready", model.replace("_", " ")))
                elif any(len(d) > 1 and d[1] == "unauthorized" for d in devs):
                    self.q.put(("phone", "allow", ""))
                elif devs:
                    self.q.put(("phone", "waking", ""))
                else:
                    self.q.put(("phone", "none", ""))
            time.sleep(2)

    PHONE_TEXT = {
        "starting": (GREY, "Getting ready…", ""),
        "preparing": (GREY, "Getting ready…", "Setting up the connection tools (first time only, about a minute)."),
        "noadb": (RED, "Couldn't set up the connection tools", "Pegasaurus downloads Google's free phone "
                  "connection tool the first time. Check the internet connection, then close and reopen Pegasaurus."),
        "none": (ORANGE, "Plug in your phone", "Use a USB cable, unlock the phone, and turn on USB debugging "
                 "(see the link below). On the phone, set USB to \"File transfer\" if it asks."),
        "allow": (ORANGE, "Look at your phone: tap \"Allow\"", "Tick \"Always allow from this computer\" first."),
        "waking": (ORANGE, "Phone found, waking it up…", "Unlock the phone."),
        "many": (RED, "More than one phone is plugged in", "Unplug the others and leave only the one to check."),
    }

    def paint_phone(self):
        if not hasattr(self, "phone_title") or not self.phone_title.winfo_exists():
            return
        st = self.phone_state
        if st == "ready":
            color, title, hint = GREEN, f"✓ {self.phone_model} is connected", "Ready. Press the big button."
        else:
            color, title, hint = self.PHONE_TEXT.get(st, self.PHONE_TEXT["starting"])
        self.dot.config(fg=color)
        self.phone_title.config(text=title, fg=color if st != "ready" else INK)
        self.phone_hint.config(text=hint)

    # ------------------------------------------------------------------- scan
    def start(self):
        if self.scanning:
            return
        if self.busy:
            messagebox.showinfo("Pegasaurus", "Still finishing the last fix. Try again in a moment.")
            return
        if self.phone_state in ("starting", "preparing"):
            messagebox.showinfo("Pegasaurus", "Still setting up the connection tools. Try again in a moment.")
            self.wifi = None
            return
        if self.phone_state != "ready" and not self.wifi:
            if not messagebox.askyesno("Pegasaurus", "The phone isn't connected yet.\n\nStart anyway? Pegasaurus "
                                                     "will wait up to 90 seconds for it."):
                return
        self.scanning = True
        self.lines = []
        self.verdict = None
        self.report_dir = None
        self.old_app = False
        self.show_progress()
        threading.Thread(target=self.run_scan, daemon=True).start()

    def run_scan(self):
        apk = find_apk()
        if not apk:
            self.q.put(("log", "Downloading the Pegasaurus phone app…"))
            tmp = HERE / (APK_NAME + ".part")
            try:
                with urllib.request.urlopen(APK_URL, timeout=30) as r, open(tmp, "wb") as f:
                    while True:
                        chunk = r.read(65536)
                        if not chunk:
                            break
                        f.write(chunk)
                if tmp.stat().st_size > 100_000 and zipfile.is_zipfile(tmp):
                    tmp.replace(HERE / APK_NAME)
                    apk = HERE / APK_NAME
                else:
                    tmp.unlink(missing_ok=True)
                    self.q.put(("log", "The phone app download wasn't a real app file. Scanning without installing it."))
            except Exception as e:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
                self.q.put(("log", f"Couldn't download the phone app ({e}). Scanning without installing it."))
        cmd = [python_exe(), "-u", str(SCANNER), "--everything"]
        if self.adb:
            cmd += ["--adb", str(self.adb)]
        if apk:
            cmd += ["--setup", str(apk)]
        if self.auto_remove.get():
            cmd.append("--auto-remove")
        if self.replace_old:
            cmd.append("--replace-old")
            self.replace_old = False
        stdin_text = ""
        if self.wifi:
            cmd.append("--wireless")
            stdin_text = "\n".join(self.wifi) + "\n"
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUNBUFFERED="1")
        try:
            self.proc = subprocess.Popen(cmd, cwd=str(HERE), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, env=env, **hidden())
            # answers for the Wi-Fi questions, then end of input: any yes/no question is answered "no"
            self.proc.stdin.write(stdin_text.encode())
            self.proc.stdin.close()
            for raw in iter(self.proc.stdout.readline, b""):
                self.q.put(("log", ANSI.sub("", raw.decode("utf-8", "replace")).rstrip("\r\n")))
            rc = self.proc.wait()
        except Exception as e:
            self.q.put(("log", f"Pegasaurus couldn't start the scan: {e}"))
            rc = -1
        self.q.put(("done", rc))

    def show_progress(self):
        self.clear()
        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", padx=24, pady=(22, 6))
        self.label(top, "Protecting your phone…", 22, True).pack(anchor="w")
        self.now = self.label(top, "Starting", 12, color=SOFT, wraplength=700)
        self.now.pack(anchor="w")
        self.bar = ttk.Progressbar(self, mode="determinate", maximum=len(STEPS), style="Big.Horizontal.TProgressbar")
        self.bar.pack(fill="x", padx=24, pady=(8, 6))
        c = self.card(self)
        self.step_rows = {}
        for key, text, _ in STEPS:
            r = tk.Frame(c, bg=CARD)
            r.pack(fill="x", padx=16, pady=5)
            icon = tk.Label(r, text="○", font=(FONT, 14), fg=GREY, bg=CARD, width=2)
            icon.pack(side="left")
            lab = self.label(r, text, 12, color=SOFT)
            lab.pack(side="left", padx=6)
            self.step_rows[key] = (icon, lab)
        self.state = {key: "pending" for key, _, _ in STEPS}
        self.started = time.time()
        self.timer = self.label(self, "", 10, color=SOFT)
        self.timer.pack(anchor="w", padx=26)
        self.label(self, "Keep the phone plugged in and unlocked. If the phone asks something, tap Allow.", 11,
                   color=INK).pack(anchor="w", padx=26, pady=(6, 4))
        self.det_btn = self.link(self, "Show details", self.toggle_details)
        self.det_btn.pack(anchor="w", padx=26, pady=(6, 0))
        self.log = tk.Text(self, height=12, font=("Consolas" if WIN else "DejaVu Sans Mono", 9), bg="#111827",
                           fg="#d1d5db", relief="flat", wrap="word")
        self.log_shown = False
        self.tick()

    def toggle_details(self):
        self.log_shown = not self.log_shown
        if self.log_shown:
            self.log.pack(fill="both", expand=True, padx=24, pady=(4, 14))
            self.det_btn.config(text="Hide details")
        else:
            self.log.pack_forget()
            self.det_btn.config(text="Show details")

    def tick(self):
        if self.scanning and hasattr(self, "timer") and self.timer.winfo_exists():
            m, s = divmod(int(time.time() - self.started), 60)
            self.timer.config(text=f"Time so far: {m}:{s:02d}")
            self.after(1000, self.tick)

    def set_step(self, key, st):
        """Each step is pending, active, done, failed or skipped. Starting a step finishes the one before it."""
        if self.state.get(key) in ("failed", "done") and st == "active":
            return
        if st == "active":
            for k, v in self.state.items():
                if v == "active" and k != key:
                    self.state[k] = "done"
        self.state[key] = st
        look = {"pending": ("○", GREY, SOFT, "normal"), "active": ("●", BLUE, INK, "bold"),
                "done": ("✓", GREEN, INK, "normal"), "failed": ("✗", RED, RED, "normal"),
                "skipped": ("–", GREY, SOFT, "normal")}
        for k, (icon, lab) in self.step_rows.items():
            i, ic, tc, w = look[self.state[k]]
            icon.config(text=i, fg=ic)
            lab.config(fg=tc, font=(FONT, 12, w))
        self.bar["value"] = sum(v in ("done", "failed", "skipped") for v in self.state.values()) + \
            0.5 * sum(v == "active" for v in self.state.values())

    def on_line(self, line):
        self.lines.append(line)
        if hasattr(self, "log") and self.log.winfo_exists():
            self.log.insert("end", line + "\n")
            self.log.see("end")
        s0 = line.strip()
        for key, _, keys in STEPS:
            if any(s0.startswith(k) for k in keys):   # start of line only: details from the phone can't move steps
                if key == "app" and "Fix it for me is ON" in line:
                    self.set_step("app", "done")
                else:
                    self.set_step(key, "active")
        # a yes/no prompt has no newline, so the next line is glued to it: look anywhere in the line
        # take only the text after a glued prompt, and only before the checks start: detail lines from the phone (account
        # names, app names) are written by other apps and must never be able to fake a failure
        tail = s0.rsplit("[y/N] ", 1)[-1]
        if self.state.get("checks") == "pending":
            if tail.startswith(("Install failed", "Couldn't turn on Fix it for me", "Nothing was changed. To do it",
                                "Couldn't uninstall the old Pegasaurus")) or \
                    tail.endswith("--setup path/to/Pegasaurus-2.0.apk"):
                self.set_step("app", "failed")
            if tail.startswith("The Pegasaurus already on this phone is an older version (1.0)"):
                self.old_app = True
            elif tail.startswith("Installed."):   # the old one was replaced
                self.old_app = False
        m = re.match(r"Full report: (.+report\.html)\s*$", line)
        if m:
            self.report_dir = Path(m.group(1)).parent
        if line.startswith("VERDICT: "):
            self.verdict = line[len("VERDICT: "):]
        s = line.strip()
        if s and not s.startswith(("=", "-", "[")) and len(s) < 160 and hasattr(self, "now") and self.now.winfo_exists():
            self.now.config(text=s)

    def pump(self):
        try:
            while True:
                kind, *val = self.q.get_nowait()
                if kind == "phone":
                    self.phone_state, extra = val
                    if self.phone_state == "ready":
                        self.phone_model = extra
                    elif self.phone_state == "noadb":
                        self.phone_err = extra
                    self.paint_phone()
                elif kind == "log":
                    self.on_line(val[0])
                elif kind == "done":
                    self.finish(val[0])
                elif kind == "acted":
                    self.acted(*val[0])
        except queue.Empty:
            pass
        self.after(150, self.pump)

    # ----------------------------------------------------------------- result
    def finish(self, rc):
        self.scanning = False
        self.wifi = None
        if hasattr(self, "state"):
            for k, v in list(self.state.items()):
                if v == "active":
                    self.state[k] = "done" if self.verdict is not None else "failed"
                elif v == "pending":
                    self.state[k] = "skipped"
        findings = read_report(self.report_dir) if self.report_dir else []
        fixed_titles = set()
        try:
            fixed_titles = set(json.loads((self.report_dir / "fixed.json").read_text("utf-8")))
        except Exception:
            pass
        review = read_review(self.report_dir)
        carded = {x["title"] for x in review["cards"]}   # still needs something, like a restart
        for f in findings:   # report.txt was written before fixing: a check whose fixes all went through is done
            if f["status"] in ("WARN", "BAD") and f["title"] in fixed_titles and f["title"] not in carded:
                f["status"] = "FIXED"
        self.cards = {x["id"]: x for x in review["cards"]}
        self.card_rows, self.queue_ids, self.bulk, self.count_cards = {}, [], None, False
        self.handled = set()
        covered = set(review["covered"]) | set(review["carded"]) | set(review["kept_titles"])
        states = dict(getattr(self, "state", {}))
        names = {k: t for k, t, _ in STEPS}
        problems = []
        if self.old_app:
            problems.append("An old Pegasaurus (version 1.0) is on the phone and has to be replaced first. Press "
                            "\"Replace it and scan again\" below.")
        for k, v in states.items():
            if v == "failed":
                problems.append(f"Didn't work: {names[k]}. Press \"Show details\" next time to see why.")
        if states.get("app") == "skipped":
            problems.append("The phone app couldn't be installed or updated this time (no internet?). If \"Fix it "
                            "for me\" was set up before, it still works.")
        # fix results are printed after the verdict; findings' details (which hold phone text) come before it
        vi = max((i for i, l in enumerate(self.lines) if l.startswith("VERDICT: ")), default=len(self.lines))
        after = self.lines[vi + 1:]
        problems += [l.strip() for l in after if re.match(r"\s*(FAILED|PARTLY done)", l)]
        if rc not in (0, None) and self.verdict is not None:
            problems.append("The scan stopped with an error after the checks. Some fixes may not have been tried.")
        self.clear()
        if self.verdict is None:
            color, icon, head = RED, "!", "The scan didn't finish"
            text = scan_problem(self.lines)
        else:
            left = [f for f in findings if f["title"] not in covered]   # the rest are judged by their cards
            bad = (any(f["status"] == "BAD" for f in left) or "FOUND" in self.verdict
                   or any(x["level"] == "BAD" for x in review["cards"]))
            warn = any(f["status"] == "WARN" for f in left) or bool(problems) or bool(review["cards"])
            if self.verdict.startswith("Pegasaurus couldn't fully check"):
                color, icon, head = (RED if bad else ORANGE), "!", "Couldn't fully check for known spyware"
            elif bad:
                color, icon, head = RED, "!", "Pegasaurus found something serious"
            elif warn:
                color, icon, head = ORANGE, "✓", "No known spyware found. A few things to check"
            else:
                color, icon, head = GREEN, "✓", "No known spyware found"
            text = self.verdict
            # a finding no button can fix (like changed system software) keeps its full warning up here
            stuck = review["known"] or any(f["status"] == "BAD" for f in left) or text.startswith(
                "Pegasaurus couldn't fully check")
            self.count_cards = bool(review["cards"]) and not stuck
            if self.count_cards:
                k = len(review["cards"])
                text = f"{k} thing{'s need' if k > 1 else ' needs'} your OK. Press a button on each card and it's done for you."
            elif review["kept"] and not (bad or warn):
                text = "The only things worth a look are ones you already said are yours."
            elif review["covered"] and not (bad or warn):
                text = "Only lower-risk notes this time. They're listed below."
        top = tk.Frame(self, bg=color)
        top.pack(fill="x")
        row = tk.Frame(top, bg=color)
        row.pack(fill="x", padx=24, pady=18)
        tk.Label(row, text=icon, font=(FONT, 34, "bold"), fg="white", bg=color).pack(side="left", padx=(0, 14))
        col = tk.Frame(row, bg=color)
        col.pack(side="left", fill="x", expand=True)
        tk.Label(col, text=head, font=(FONT, 18, "bold"), fg="white", bg=color, anchor="w",
                 justify="left", wraplength=600).pack(anchor="w")
        self.head_text = tk.Label(col, text=text, font=(FONT, 11), fg="white", bg=color, anchor="w", justify="left",
                                  wraplength=600)
        self.head_text.pack(anchor="w")

        fixed = [m.group(1) for m in (re.match(r"\s*done: (.+)", l) for l in after) if m]
        decide = [m.group(1) for m in (re.match(r"\s*skipped \(needs your decision[^)]*\): (.+)", l)
                                       for l in self.lines) if m]
        by_hand, on = [], False
        for l in self.lines:
            if l.startswith("These need you to do something on the phone"):
                on = True
            elif on and l.startswith("  - "):
                by_hand.append(l[4:])
            elif on and l.strip():
                on = False
        btns = tk.Frame(self, bg=BG)
        btns.pack(side="bottom", fill="x", padx=24, pady=14)
        if self.report_dir and (self.report_dir / "report.html").exists():
            self.big_button(btns, "Open full report", lambda: open_path(self.report_dir / "report.html"),
                            size=12).pack(side="left")
        self.big_button(btns, "Scan again", self.show_home, color="#4b5563", size=12).pack(side="right")

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)
        canvas = tk.Canvas(body, bg=BG, highlightthickness=0)
        sb = ttk.Scrollbar(body, orient="vertical", command=canvas.yview)
        inner = tk.Frame(canvas, bg=BG)
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=inner, anchor="nw", width=720)
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))

        if problems:
            self.label(inner, "Not finished", 15, True, color=RED).pack(anchor="w", padx=24, pady=(14, 2))
            c = tk.Frame(inner, bg=CARD, highlightbackground=RED, highlightthickness=1)
            c.pack(fill="x", padx=24, pady=5)
            for l in problems[:20]:
                self.label(c, "✗  " + l, 10, wraplength=640).pack(anchor="w", padx=14, pady=2)
            if self.old_app:
                self.big_button(c, "Replace it and scan again", self.replace_and_scan, size=11).pack(
                    anchor="w", padx=14, pady=4)
            tk.Frame(c, bg=CARD, height=6).pack()
        self.show_cards(inner, review)
        fixed += [f["title"] for f in findings if f["status"] == "FIXED"]
        todo = [f for f in findings if f["status"] in ("BAD", "WARN") and f["title"] not in covered]
        noted = [f for f in findings if f["status"] in ("BAD", "WARN") and f["title"] in review["covered"]]
        if covered or review["cards"]:   # the cards replace these two lists
            by_hand, decide = [], []
        if todo:
            self.label(inner, "What to look at", 15, True).pack(anchor="w", padx=24, pady=(14, 2))
            for f in todo:
                c = tk.Frame(inner, bg=CARD, highlightbackground="#dde2ec", highlightthickness=1)
                c.pack(fill="x", padx=24, pady=5)
                tag, tcol = ("Serious", RED) if f["status"] == "BAD" else ("Check", ORANGE)
                h = tk.Frame(c, bg=CARD)
                h.pack(fill="x", padx=14, pady=(10, 0))
                tk.Label(h, text=f" {tag} ", font=(FONT, 9, "bold"), fg="white", bg=tcol).pack(side="left")
                self.label(h, "  " + f["title"], 12, True).pack(side="left")
                self.label(c, f["plain"], 10, color=SOFT, wraplength=640).pack(anchor="w", padx=14, pady=(2, 4))
                for d in f["details"][:6]:
                    self.label(c, "•  " + d, 10, wraplength=630).pack(anchor="w", padx=22)
                if len(f["details"]) > 6:
                    self.label(c, f"…and {len(f['details']) - 6} more in the full report", 10,
                               color=SOFT).pack(anchor="w", padx=22)
                tk.Frame(c, bg=CARD, height=8).pack()
        if fixed:
            self.label(inner, "Fixed for you", 15, True).pack(anchor="w", padx=24, pady=(14, 2))
            c = tk.Frame(inner, bg=CARD, highlightbackground="#dde2ec", highlightthickness=1)
            c.pack(fill="x", padx=24, pady=5)
            for l in fixed[:30]:
                self.label(c, "✓  " + l, 10, wraplength=640).pack(anchor="w", padx=14, pady=1)
            tk.Frame(c, bg=CARD, height=6).pack()
        for title, items, note in (
                ("Do these on your phone", by_hand, "They can't be changed from a computer. Each one takes a minute."),
                ("Waiting for your OK", decide, "These affect an app, so Pegasaurus didn't touch them. Open the "
                                                "Pegasaurus app on your phone to decide.")):
            if items:
                self.label(inner, title, 15, True).pack(anchor="w", padx=24, pady=(14, 2))
                self.label(inner, note, 10, color=SOFT, wraplength=660).pack(anchor="w", padx=24)
                c = tk.Frame(inner, bg=CARD, highlightbackground="#dde2ec", highlightthickness=1)
                c.pack(fill="x", padx=24, pady=5)
                for l in items[:30]:
                    self.label(c, "→  " + l, 10, wraplength=640).pack(anchor="w", padx=14, pady=2)
                tk.Frame(c, bg=CARD, height=6).pack()
        if review["notes"]:
            self.label(inner, "What the helpers checked for you", 15, True).pack(anchor="w", padx=24, pady=(14, 2))
            c = tk.Frame(inner, bg=CARD, highlightbackground="#dde2ec", highlightthickness=1)
            c.pack(fill="x", padx=24, pady=5)
            for st, l in review["notes"]:
                self.label(c, ("✓  " if st == "ok" else "–  ") + l, 10, wraplength=640).pack(anchor="w", padx=14, pady=2)
            tk.Frame(c, bg=CARD, height=6).pack()
        if review["kept"]:
            self.label(inner, "You said these are yours", 15, True).pack(anchor="w", padx=24, pady=(14, 2))
            self.label(inner, ", ".join(review["kept"]), 10, color=SOFT, wraplength=660).pack(anchor="w", padx=24)
        if noted:
            self.label(inner, "Lower-risk notes", 15, True).pack(anchor="w", padx=24, pady=(14, 2))
            self.label(inner, "Apps on these lists that looked risky have a card above. The rest are in the full report: "
                              + ", ".join(f"{f['title']} ({len(f['details'])})" for f in noted), 10, color=SOFT,
                       wraplength=660).pack(anchor="w", padx=24)
        good = [f for f in findings if f["status"] == "OK"]
        if good:
            self.label(inner, f"{len(good)} checks passed", 15, True).pack(anchor="w", padx=24, pady=(14, 2))
            self.label(inner, ", ".join(f["title"] for f in good), 10, color=SOFT,
                       wraplength=660).pack(anchor="w", padx=24)
        self.label(inner, "When you're done: turn off USB debugging (Settings > Developer options).", 11,
                   color=INK).pack(anchor="w", padx=24, pady=(16, 18))


    # ------------------------------------------------- cards: one problem, a few buttons, done for you
    def replace_and_scan(self):
        self.replace_old = True
        self.start()
        if not self.scanning:
            self.replace_old = False

    def show_cards(self, inner, review):
        if not review["cards"]:
            return
        self.label(inner, "Needs your OK", 15, True).pack(anchor="w", padx=24, pady=(14, 2))
        self.label(inner, "Press a button and Pegasaurus does it for you. It saves evidence first, makes the change, then "
                          "checks that it worked.", 10, color=SOFT, wraplength=660).pack(anchor="w", padx=24)
        self.bulk_ids = [x["id"] for x in review["cards"] if x["kind"] == "app" and not x["safety"]]
        if len(self.bulk_ids) > 1:
            self.bulk = self.big_button(inner, f"Take away the powers of all {len(self.bulk_ids)} apps", self.do_all, size=12)
            self.bulk.pack(anchor="w", padx=24, pady=(8, 2))
        for cd in review["cards"]:
            red = cd["level"] == "BAD"
            c = tk.Frame(inner, bg=CARD, highlightbackground=RED if red else ORANGE, highlightthickness=1)
            c.pack(fill="x", padx=24, pady=5)
            h = tk.Frame(c, bg=CARD)
            h.pack(fill="x", padx=14, pady=(10, 0))
            tk.Label(h, text=" Serious " if red else " Check ", font=(FONT, 9, "bold"), fg="white",
                     bg=RED if red else ORANGE).pack(side="left")
            self.label(h, "  " + cd["title"], 12, True, wraplength=540).pack(side="left")
            if cd["pkg"] and cd["pkg"] != cd["title"]:
                self.label(c, cd["pkg"], 9, color=SOFT).pack(anchor="w", padx=14)
            for r in cd["reasons"][:8]:
                self.label(c, "•  " + r[:300], 10, wraplength=630).pack(anchor="w", padx=20)
            row = tk.Frame(c, bg=CARD)
            row.pack(fill="x", padx=14, pady=(8, 2))
            bs = []
            if cd["trust"]:
                bs.append(self.big_button(row, cd["keep"], lambda i=cd["id"]: self.press(i, "keep"), color=GREEN, size=10))
            for n, b in enumerate(cd["buttons"]):
                color = "#4b5563" if b["act"] == "open" else BLUE
                bs.append(self.big_button(row, b["label"], lambda i=cd["id"], n=n: self.press(i, n), color=color, size=10))
            for i, w in enumerate(bs):   # two on a row, so long labels always fit
                w.config(padx=12, pady=6)
                w.grid(row=i // 2, column=i % 2, sticky="w", padx=(0, 8), pady=3)
            msg = self.label(c, "", 10, True, wraplength=640)
            undo = self.link(c, "Put it back the way it was", lambda i=cd["id"]: self.press(i, "undo"))
            tk.Frame(c, bg=CARD, height=8).pack(side="bottom")
            self.card_rows[cd["id"]] = {"row": row, "msg": msg, "undo": undo, "btns": bs}

    def do_all(self):
        if self.busy:
            return
        if messagebox.askyesno("Pegasaurus", f"Take away the risky powers (reading texts, screen, notifications, "
                               f"microphone, background location...) of these {len(self.bulk_ids)} apps?\n\nThe apps stay "
                               "installed, but some features may stop working. Evidence is saved first and each one "
                               "can be put back."):
            ids = [i for i in self.bulk_ids if i not in self.handled]
            self.queue_ids = ids[1:]
            if ids:
                self.press(ids[0], 0)

    def press(self, cid, what):
        """what: a button number, "keep" or "undo"."""
        if self.busy or self.scanning:
            return
        cd = self.cards[cid]
        if isinstance(what, int):
            b = cd["buttons"][what]
            if b["act"] in ("restrict", "disable") and cd["safety"]:
                if not messagebox.askyesno("Pegasaurus", SAFETY, icon="warning", default="no"):
                    return
            elif b["act"] == "disable" and not messagebox.askyesno(
                    "Pegasaurus", f"Switch off {cd['title']}?\n\nIt stops working completely. A copy is saved as evidence "
                                  "first, nothing is deleted, and you can put it back."):
                return
            elif b["confirm"] and not messagebox.askyesno("Pegasaurus", b["confirm"]):
                return
        self.set_busy(True)
        r = self.card_rows[cid]
        r["msg"].config(text="Working on it… keep the phone plugged in.", fg=SOFT)
        r["msg"].pack(anchor="w", padx=14, pady=(2, 0))
        do = f"{cid}:{what}" if isinstance(what, int) else f"{what}:{cid}"
        threading.Thread(target=self.run_do, args=(cid, what, do, self.report_dir), daemon=True).start()

    def run_do(self, cid, what, do, report):
        cmd = [python_exe(), "-u", str(SCANNER), "--do", do, "--report", str(report)]
        if self.adb:
            cmd += ["--adb", str(self.adb)]
        res = {"ok": False, "msg": "It didn't answer. Check the cable and try again."}
        try:
            p = subprocess.run(cmd, cwd=str(HERE), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=1800,
                               env=dict(os.environ, PYTHONIOENCODING="utf-8"), **hidden())
            for l in p.stdout.decode("utf-8", "replace").splitlines():
                if l.startswith("RESULT: "):
                    res = json.loads(l[8:])
        except Exception as e:
            res["msg"] = f"It couldn't run ({e})."
        self.q.put(("acted", (cid, what, res)))

    def set_busy(self, on):
        self.busy = on
        for r in self.card_rows.values():
            for b in r["btns"]:
                if b.winfo_exists():
                    b.config(state="disabled" if on else "normal")
        if getattr(self, "bulk", None) and self.bulk.winfo_exists():
            self.bulk.config(state="disabled" if on else "normal")

    def acted(self, cid, what, res):
        r = self.card_rows.get(cid)
        if not r or not r["msg"].winfo_exists():   # another screen is showing now
            self.busy = False
            return
        self.set_busy(False)
        r["msg"].config(text=("✓  " if res["ok"] else "✗  ") + res["msg"], fg=GREEN if res["ok"] else RED)
        act = self.cards[cid]["buttons"][what]["act"] if isinstance(what, int) else what
        if res["ok"] and act == "undo":
            self.handled.discard(cid)
            for b in r["btns"]:
                b.grid()
            r["row"].pack(fill="x", padx=14, pady=(8, 2), before=r["msg"])
        elif res["ok"] and act == "restrict":   # the app is still on: "Switch it off" stays within reach
            off = [n for n, b in enumerate(self.cards[cid]["buttons"]) if b["act"] == "disable"]
            skip = len(r["btns"]) - len(self.cards[cid]["buttons"])
            for n, b in enumerate(r["btns"]):
                if n - skip not in off:
                    b.grid_remove()
            if self.cards[cid]["trust"]:   # known spyware that's still running isn't dealt with
                self.handled.add(cid)
        elif res["ok"] and act not in ("open", "save_files"):
            self.handled.add(cid)
            r["row"].pack_forget()   # done: only the result (and the way back) stays
        if res.get("undo"):
            r["undo"].pack(anchor="w", padx=14)
        else:
            r["undo"].pack_forget()
        if self.count_cards and self.head_text.winfo_exists():
            k = len(set(self.card_rows) - self.handled)
            self.head_text.config(text=f"{k} thing{'s' if k > 1 else ''} still need{'' if k > 1 else 's'} your OK." if k else
                                  "You've dealt with everything on this list. Scan again to double-check.")
        if self.queue_ids:
            self.press(self.queue_ids.pop(0), 0)


def read_review(folder):
    """The result cards (review.json). Empty when the scan didn't get that far."""
    empty = {"cards": [], "covered": [], "carded": [], "kept": [], "kept_titles": [], "notes": [], "known": False}
    try:
        return {**empty, **json.loads((folder / "review.json").read_text("utf-8"))}
    except Exception:
        return empty


def read_report(folder):
    """Findings from report.txt: [{status, title, plain, details}]."""
    try:
        text = (folder / "report.txt").read_text("utf-8", "replace")
    except Exception:
        return []
    out, cur = [], None
    for line in text.splitlines():
        m = re.match(r"\[(\w+)\s*\]\s+\d+\.\s+(.*)", line)
        if m:
            cur = {"status": m.group(1).upper(), "title": m.group(2).strip(), "plain": "", "details": []}
            out.append(cur)
        elif cur is not None and line.startswith("          - "):
            cur["details"].append(line[12:].strip())
        elif cur is not None and line.startswith("        ") and not cur["plain"]:
            cur["plain"] = line.strip()
    return out


def scan_problem(lines):
    """A plain reason the scan stopped early, from the last thing it said."""
    text = "\n".join(lines[-40:])
    if "Gave up waiting for the phone" in text:
        return "The phone wasn't found. Check the cable, unlock the phone, tap Allow, then press Scan again."
    if "Pairing didn't work" in text or "Couldn't connect" in text:
        return "The Wi-Fi connection didn't work. Check the numbers on the phone and try again."
    if "Couldn't read the phone's app list" in text or "The phone stopped answering during the scan" in text:
        return "The phone stopped answering. Unlock it, plug it in again, then press Scan again."
    if "More than one phone" in text:
        return "More than one phone is plugged in. Unplug the others and try again."
    last = next((l.strip() for l in reversed(lines) if l.strip()), "")
    return "Last message: " + (last[:200] or "none") + "\nPress \"Show details\" next time, or send the report to " \
                                                        "whoever helps you."


def open_path(p):
    try:
        if WIN:
            os.startfile(str(p))  # noqa
        elif sys.platform == "darwin":
            subprocess.Popen(["open", str(p)])
        else:
            subprocess.Popen(["xdg-open", str(p)])
    except Exception as e:
        messagebox.showinfo("Pegasaurus", f"Open this file yourself:\n{p}\n\n({e})")


if __name__ == "__main__":
    App().mainloop()
