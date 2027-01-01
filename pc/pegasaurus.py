#!/usr/bin/env python3
"""
Pegasaurus - an Android phone health and spyware check over USB (adb).

Runs 50 checks on a phone connected with USB debugging, compares it with the
latest public spyware and stalkerware indicators (the same lists MVT uses,
plus the Echap stalkerware list), explains the results in plain words, and
with --fix can turn safe settings back to secure values.

Needs only Python 3.8+ (no extra packages). If adb is missing it downloads
Google's official Android platform-tools into ./tools.

    python pegasaurus.py              # scan only, changes nothing
    python pegasaurus.py --fix        # scan, then fix: safe items on their own,
                                      # anything that touches an app asks first

Everything stays on this computer: reports go to ./reports.
"""

import argparse
import datetime as dt
import html
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

VERSION = "1.0"
HERE = Path(__file__).resolve().parent
TOOLS = HERE / "tools"
IOC_DIR = TOOLS / "indicators"
REPORTS = HERE / "reports"

MVT_INDEX = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
EXTRA_IOCS = {
    "Stalkerware (Echap stalkerware-indicators)":
        "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/stalkerware.stix2",
}
# The same list in Echap's own format: it says which addresses are a seller's website and which ones a spy app reports to.
ECHAP_SITES = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/ioc.yaml"
FALLBACK_IOCS = {
    "NSO Group Pegasus":
        "https://raw.githubusercontent.com/AmnestyTech/investigations/master/2021-07-18_nso/pegasus.stix2",
    "Intellexa Predator":
        "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/intellexa_predator/predator.stix2",
}

# Installers that count as an official store.
STORES = {
    "com.android.vending": "Google Play",
    "com.sec.android.app.samsungapps": "Galaxy Store",
    "com.google.android.packageinstaller": None,  # sideload via file manager
}
OFFICIAL_STORES = {"com.android.vending", "com.sec.android.app.samsungapps"}

DANGEROUS = {
    "sms": ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS"],
    "calls": ["android.permission.READ_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS"],
    "camera": ["android.permission.CAMERA"],
    "microphone": ["android.permission.RECORD_AUDIO"],
    "location": ["android.permission.ACCESS_BACKGROUND_LOCATION"],
    "contacts": ["android.permission.READ_CONTACTS"],
}

SUSPICIOUS_WORDS = re.compile(
    r"(spy|track|monitor|stealth|hidden|keylog|sms.?forward|call.?record|"
    r"remote.?control|rat$|\.rat\.|systemservice|system.?update|wifi.?service|"
    r"sync.?service|device.?health|android.?service)", re.I)

# ---------------------------------------------------------------- terminal --

# sys.stdout is None when imported from a windowless program (the Windows app, pythonw)
USE_COLOR = bool(sys.stdout) and sys.stdout.isatty()
if os.name == "nt" and USE_COLOR:
    os.system("")  # turn on ANSI colours in Windows 10+ consoles


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


ICON = {"ok": c("[ OK ]", "32"), "info": c("[INFO]", "36"), "warn": c("[WARN]", "33"),
        "bad": c("[ !! ]", "31;1"), "skip": c("[SKIP]", "90")}


def say(msg=""):
    print(msg, flush=True)


def ask(question):
    try:
        return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


# --------------------------------------------------------------------- adb --

def in_wsl():
    return "microsoft" in platform.release().lower()


def find_adb(user_path=None):
    if user_path:
        return user_path
    exe = "adb.exe" if os.name == "nt" else "adb"
    local = TOOLS / "platform-tools" / exe
    if local.exists():
        return str(local)
    found = shutil.which("adb")
    if found:
        return found
    osname = {"Windows": "windows", "Linux": "linux", "Darwin": "darwin"}[platform.system()]
    url = f"https://dl.google.com/android/repository/platform-tools-latest-{osname}.zip"
    say(f"adb not found. Downloading Google's platform-tools from {url}")
    TOOLS.mkdir(parents=True, exist_ok=True)
    zpath = TOOLS / "platform-tools.zip"
    try:
        http_get(url, zpath)
        with zipfile.ZipFile(zpath) as z:
            z.extractall(TOOLS)
        zpath.unlink()
    except Exception as e:
        say(c(f"Couldn't download adb ({e}).", "31"))
        if "CERTIFICATE" in str(e).upper() and platform.system() == "Darwin":
            say("  On a Mac this usually means Python's certificates aren't installed yet. Open the Python folder in\n"
                "  Applications and double-click 'Install Certificates.command', then run this again.")
        say("  Check the internet connection, or download 'SDK Platform-Tools' yourself from\n"
            "  developer.android.com/tools/releases/platform-tools, unzip it next to pegasaurus.py into a folder\n"
            "  named tools, and run this again (or pass --adb with the path to adb).")
        sys.exit(2)
    if os.name != "nt":
        os.chmod(local, 0o755)
    return str(local)


class PhoneLost(Exception):
    """The phone didn't answer, so nothing can be said about it (never read silence as "it's gone")."""


GONE_RE = re.compile(r"no devices/emulators found|device '[^']*' not found|device offline|device unauthorized|"
                     r"error: closed|device still authorizing", re.I)


class ADB:
    def __init__(self, path, serial=None):
        self.path, self.serial = path, serial
        self.log = []  # (command, output) for the raw evidence file
        self.lost = False  # True once the phone dropped out: every empty answer since then means nothing
        self.unread = []   # questions the phone never answered although it was still there

    def run_full(self, *args, timeout=120):
        """Run adb and return (stdout, stderr, returncode). returncode is None on a timeout or start failure."""
        cmd = [self.path] + (["-s", self.serial] if self.serial else []) + list(args)
        rc = None
        try:
            p = subprocess.run(cmd, capture_output=True, timeout=timeout)
            out = p.stdout.decode("utf-8", "replace")
            err = p.stderr.decode("utf-8", "replace")
            rc = p.returncode
        except subprocess.TimeoutExpired:
            out, err = "", "timeout"
        except OSError as e:
            out, err = "", str(e)
        if rc != 0 and GONE_RE.search(err):
            self.lost = True
        self.log.append((" ".join(args), out + (("\n[stderr] " + err) if err.strip() else "")))
        return out.replace("\r\n", "\n"), err.replace("\r\n", "\n"), rc

    def run(self, *args, timeout=120):
        return self.run_full(*args, timeout=timeout)[0]

    def raw(self, *args, timeout=60):
        """Run adb and return its output as bytes (screenshots). b"" when it fails."""
        cmd = [self.path] + (["-s", self.serial] if self.serial else []) + list(args)
        try:
            return subprocess.run(cmd, capture_output=True, timeout=timeout).stdout
        except (OSError, subprocess.TimeoutExpired):
            return b""

    def sh(self, command, timeout=120):
        out, _, rc = self.run_full("shell", command, timeout=timeout)
        if rc is None and not self.lost:   # it hung: one more try, then never read the silence as "nothing there"
            out, _, rc = self.run_full("shell", command, timeout=timeout)
            if rc is None:
                if "still here" in self.run_full("shell", "echo still here", timeout=30)[0]:
                    self.unread.append(command)
                else:
                    self.lost = True
        return out.strip()

    def sh_full(self, command, timeout=120):
        out, err, rc = self.run_full("shell", command, timeout=timeout)
        return out.strip(), err.strip(), rc

    def answered(self):
        """True when the phone never dropped out and still answers now."""
        return not self.lost and "still here" in self.sh("echo still here", timeout=30)

    @property
    def wireless(self):
        """True when connected over Wi-Fi (ip:port, or an mDNS name like adb-XXXX._adb-tls-connect._tcp)."""
        s = self.serial or ""
        return ":" in s or "._adb-tls-connect." in s

    def read(self, command, timeout=120):
        """Like sh(), but a command that didn't run raises instead of looking like an empty answer."""
        out, err, rc = self.sh_full(command, timeout=timeout)
        if rc != 0:
            raise PhoneLost(flat(err or out or "no answer"))
        return out

    def packages(self, opts=""):
        """'pm list packages'. Android 13-14 refuse the whole list when another profile (work, Secure Folder) blocks
        the computer; then ask for the main profile alone."""
        cmd = f"pm list packages {opts}".strip()
        out = self.sh(cmd)
        return out if "package:" in out else self.sh(cmd + " --user 0")

    def setting(self, ns, key):
        v = self.sh(f"settings get {ns} {key}")
        return None if v in ("", "null") else v


class PhoneFile:
    """A file on the phone that can be read piece by piece, so an app's signature can be checked without copying the
    whole app (some are bigger than 1 GB)."""
    CHUNK = 65536

    def __init__(self, adb, path):
        self.adb, self.path, self.pos, self.cache = adb, path.replace("'", "'\\''"), 0, {}
        size = adb.sh(f"stat -c %s '{self.path}'")
        if not size.isdigit() or not int(size):
            raise OSError("can't read the file")
        self.size = int(size)

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        self.pos = max(0, off + (0 if whence == 0 else self.pos if whence == 1 else self.size))
        return self.pos

    def read(self, n=-1):
        end = self.size if n is None or n < 0 else min(self.size, self.pos + n)
        out = b""
        while self.pos < end:
            i = self.pos // self.CHUNK
            if i not in self.cache:
                want = min(self.CHUNK, self.size - i * self.CHUNK)
                got = self.adb.raw("exec-out", f"dd if='{self.path}' bs={self.CHUNK} skip={i} count=1 2>/dev/null")
                if len(got) != want:
                    raise OSError("the phone didn't send the file")
                self.cache[i] = got
            part = self.cache[i][self.pos % self.CHUNK:][:end - self.pos]
            out += part
            self.pos += len(part)
        return out


def _der(b, i):
    """One ASN.1 item at i: (tag, where its content starts, where it ends)."""
    n, h = b[i + 1], 2
    if n & 128:
        k = n & 127
        n, h = int.from_bytes(b[i + 2:i + 2 + k], "big"), 2 + k
    if i + h + n > len(b):
        raise ValueError("cut off")
    return b[i], i + h, i + h + n


def apk_certs(f):
    """The certificates an app file is signed with, as {(sha1, sha256)}. f is any seekable file. Raises when unreadable."""
    import hashlib
    import struct

    def piece(b, o):
        n = struct.unpack_from("<I", b, o)[0]
        if o + 4 + n > len(b):
            raise ValueError("cut off")
        return b[o + 4:o + 4 + n], o + 4 + n
    found = set()
    size = f.seek(0, 2)
    f.seek(max(0, size - 65557))
    tail = f.read()
    e = tail.rfind(b"PK\5\6")
    if e < 0:
        raise ValueError("not an app file")
    cd = struct.unpack_from("<I", tail, e + 16)[0]
    if cd >= 32:
        f.seek(cd - 24)
        foot = f.read(24)
        n = struct.unpack("<Q", foot[:8])[0]
        if foot[8:] == b"APK Sig Block 42" and 24 <= n <= min(cd - 8, 32 << 20):
            f.seek(cd - n)
            block, i = f.read(n - 24), 0
            while i + 12 <= len(block):
                ln, kind = struct.unpack_from("<QI", block, i)
                v = block[i + 12:i + 8 + ln]
                i += 8 + ln
                if kind in (0x7109871a, 0xf05368c0, 0x1b93ad61):   # signature schemes v2, v3 and v3.1
                    signers, o = piece(v, 0)[0], 0
                    while o < len(signers):
                        signer, o = piece(signers, o)
                        data = piece(signer, 0)[0]
                        _, q = piece(data, 0)
                        certs, q = piece(data, q)
                        found.add(piece(certs, 0)[0])
                        if kind != 0x7109871a:   # v3: the keys this app was signed with before ("proof of rotation")
                            attrs, p = piece(data, q + 8)[0], 0
                            while p < len(attrs):
                                attr, p = piece(attrs, p)
                                if struct.unpack_from("<I", attr)[0] == 0x3ba06f8c:
                                    levels, w = attr[8:], 0
                                    while w < len(levels):
                                        level, w = piece(levels, w)
                                        found.add(piece(piece(level, 0)[0], 0)[0])
    if not found:   # old apps: the certificate is in META-INF
        with zipfile.ZipFile(f) as z:
            for info in z.infolist():
                if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", info.filename, re.I) and info.file_size < 1 << 20:
                    b = z.read(info)
                    _, i, _ = _der(b, 0)          # ContentInfo
                    _, _, i = _der(b, i)          # its type
                    _, i, _ = _der(b, i)          # [0]
                    _, i, end = _der(b, i)        # SignedData: version, digests, content, [0] certificates
                    while i < end:
                        tag, s, nxt = _der(b, i)
                        if tag == 0xA0:
                            while s < nxt:
                                _, _, stop = _der(b, s)
                                found.add(b[s:stop])
                                s = stop
                            break
                        i = nxt
    if not found:
        raise ValueError("no signature found")
    return {(hashlib.sha1(x).hexdigest(), hashlib.sha256(x).hexdigest()) for x in found}


FAIL_RE = re.compile(r"exception|failure|error:|permission denial|not allowed|unknown package", re.I)


def failed(out, err, rc):
    """A command failed if adb says so: non-zero exit, a timeout, or an error word in its output."""
    text = re.sub(r"\S*[./]\S*", " ", (out or "") + "\n" + (err or ""))   # package names/paths can contain such words
    return rc is None or rc != 0 or bool(FAIL_RE.search(text))


def run_tool(cmd, timeout=30):
    """Run adb pair/connect/devices/start-server with a time limit, so a stuck adb can't hang forever."""
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout,   # no black window popping up on Windows
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return "timeout (no answer in %d seconds)" % timeout
    except OSError as e:
        return str(e)


SETUP_HELP = """
  First time? It's simple, two switches on the phone (about 2 minutes, one time):
    1. Settings > About phone > (Samsung: Software information >) tap "Build number" 7 times.
       Enter your PIN if asked. You'll see "Developer mode has been turned on".
    2. Settings > Developer options (bottom of Settings) > turn on "USB debugging".
    3. Plug in the cable, unlock the phone, and tap "Allow" on the "Allow USB debugging?" box
       (tick "Always allow from this computer").
  No cable? Run:  python pegasaurus.py --wireless --everything
  The Pegasaurus app has the same steps with buttons: Phone + PC > "Show me how".
"""


def wireless_connect(adb_path):
    """Pair and connect over Wi-Fi (Android 11+ Wireless debugging), no cable needed."""
    say(c("\nWireless setup (phone and computer on the same Wi-Fi)", "1"))
    say("  On the phone: Settings > Developer options > Wireless debugging > ON, then tap the words\n"
        "  'Wireless debugging' > 'Pair device with pairing code'.")
    pair = input("  Type the IP address & port shown in the pairing box (like 192.168.1.23:37199): ").strip()
    code = input("  Type the 6-digit Wi-Fi pairing code: ").strip()
    out = run_tool([adb_path, "pair", pair, code])
    if "Successfully paired" not in out:
        say(c("  Pairing didn't work: " + (out.strip() or "no answer") + ". Check the numbers and try again.", "31"))
        sys.exit(2)
    say(c("  Paired.", "32"))
    conn = input("  Now type the IP address & port on the main Wireless debugging screen (NOT the pairing one): ").strip()
    out = run_tool([adb_path, "connect", conn])
    if "connected" not in out or "cannot" in out.lower() or "failed" in out.lower():
        say(c("  Couldn't connect: " + out.strip(), "31"))
        sys.exit(2)
    say(c("  Connected over Wi-Fi.", "32"))
    return conn


def same_phone(adb_path, serials):
    """adb lists one phone twice when it's on Wi-Fi and on the cable (or under two Wi-Fi names). Then only one of the
    names is returned, the cable first. Two real phones stay two."""
    if len(serials) < 2:
        return serials
    ids = set()
    for s in serials:   # the boot id is different for every phone; cheap phones can share a serial number
        out = run_tool([adb_path, "-s", s, "shell", "getprop ro.serialno; cat /proc/sys/kernel/random/boot_id"], 10).split()
        if len(out) != 2 or not re.fullmatch(r"[0-9a-f-]{36}", out[1]):
            return serials
        ids.add(tuple(out))
    return serials if len(ids) > 1 else sorted(serials, key=lambda s: ":" in s or "._adb-tls" in s)[:1]


def wait_for_device(adb_path, serial):
    say("Looking for the phone...")
    for i in range(90):
        out = run_tool([adb_path, "devices"])
        devs = [l.split() for l in out.splitlines()[1:] if l.strip()]
        devs = [d for d in devs if len(d) >= 2 and (not serial or d[0] == serial)]
        ready = same_phone(adb_path, [d[0] for d in devs if d[1] == "device"])
        if len(ready) == 1:
            return ready[0]
        if len(ready) > 1:
            say("More than one phone is connected. Run again with --serial and one of: " + ", ".join(ready))
            sys.exit(2)
        if i % 10 == 0:
            if any(d[1] == "unauthorized" for d in devs):
                say("  The phone is asking for permission: unlock it and tap 'Allow' on the USB debugging prompt.")
            elif not devs:
                say("  No phone yet. Check the cable, unlock the phone, and set USB mode to 'File transfer'.")
                if i == 0:
                    say(SETUP_HELP)
                if in_wsl():
                    say("  You are in WSL, which can't see USB devices by default. Run this script with Windows"
                        " Python instead (py pegasaurus.py), or attach the phone with usbipd.")
        time.sleep(1)
    say("Gave up waiting for the phone.")
    sys.exit(2)


# -------------------------------------------------------------- indicators --

# STIX indicator kinds read from the files. MVT writes "android-property:name"; the old
# "android-property-name:value" spelling is still accepted in case an older file uses it.
IOC_KINDS = ("app:id", "domain-name:value", "process:name", "file:name", "file:path", "file:hashes.sha256",
             "android-property:name", "app:cert.sha256", "app:cert.sha1")
# Echap marks some apps "Watchware application": family locators and parental controls (Life360, Qustodio, Kaspersky
# SafeKids, Microsoft Family Safety, FindMyKids, Net Nanny...). They are kept apart from spyware: shown as "check",
# never counted as known spyware, never switched off without asking. iocs[WATCH] = {kind: {value: name}}.
WATCH = "watchware"


def have_lists(iocs):
    """True when there is at least one spyware/malware indicator (monitoring-app entries alone don't count).
    The built-in list alone makes this True: use full_lists() to know whether a downloaded list was read."""
    return any(v for k, v in iocs.items() if k != WATCH)


class IocSet(dict):
    """The indicator set from update_indicators(). nfiles = how many list files were actually read (0 when
    the lists couldn't be downloaded and there was no saved copy: then only BUILTIN_IOCS is in it)."""
    nfiles = 0
    missing = ()   # lists that couldn't be downloaded and have no saved copy
    sites = frozenset()   # ordinary websites of companies that sell stalkerware
    mixed = frozenset()   # the ones the spy app itself also reports to


def full_lists(iocs):
    """True when every downloaded spyware list was read (not just some, or the small built-in list). A plain dict
    (made by hand) counts as full lists when it has any spyware indicator."""
    if isinstance(iocs, IocSet):
        return iocs.nfiles > 0 and not iocs.missing
    return have_lists(iocs)


# Said by every known-spyware check when some lists (or all but the built-in one) couldn't be used.
PARTIAL_LISTS = ("not every spyware list could be checked (some couldn't be downloaded: check the internet and run "
                 "again)")


IND_RE = re.compile(
    r"\[\s*(app:id|domain-name:value|process:name|file:name|file:path|file:hashes\.sha256|"
    r"android-property:name|android-property-name:value|app:cert\.sha256|app:cert\.sha1)\s*=\s*'([^']+)'\s*\]")


# Process names that are Android's (or Samsung's) own programs. Some spyware lists were written for iPhones and
# name iOS processes that share a name with a normal Android program (Amnesty's Pegasus list has "gatekeeperd",
# "payload", "backupagent"...). These are never treated as spyware when seen on an Android phone.
ANDROID_PROCESSES = {
    # names from iPhone lists that also exist on Android
    "gatekeeperd", "payload", "vm_stats", "backupagent", "dhcp4d", "diagnosticd", "bh", "updaterd", "stagingd",
    # AOSP core daemons and services
    "init", "ueventd", "logd", "lmkd", "servicemanager", "hwservicemanager", "vndservicemanager", "vold", "netd",
    "zygote", "zygote64", "webview_zygote", "app_zygote", "usap32", "usap64", "system_server", "surfaceflinger",
    "audioserver", "cameraserver", "drmserver", "mediaserver", "mediaextractor", "mediametrics", "media.codec",
    "media.extractor", "media.metrics", "media.swcodec", "media.hwcodec", "installd", "keystore", "keystore2",
    "statsd", "storaged", "tombstoned", "traced", "traced_probes", "incidentd", "apexd", "adbd", "healthd",
    "wificond", "wpa_supplicant", "hostapd", "dhcpcd", "dnsmasq", "rild", "credstore", "thermalserviced",
    "gpuservice", "update_engine", "update_verifier", "perfetto", "heapprofd", "logcat", "dumpstate", "bugreport",
    "bootstat", "iorapd", "idmap2d", "artd", "odsign", "otapreopt", "dex2oat", "dexoptanalyzer", "profcollectd",
    "prng_seeder", "snapuserd", "llkd", "lpdumpd", "mdnsd", "racoon", "mtpd", "clatd", "ip6tables-restore",
    "iptables-restore", "gsid", "fsck", "e2fsck", "sdcard", "fuse", "kworker", "ksoftirqd", "kthreadd",
    "migration", "watchdogd", "rcu_preempt", "logwrapper", "sh", "toybox", "app_process", "app_process64",
    "android.hardware.gatekeeper", "evsmanagerd", "linkerconfig", "virtualizationservice", "wait_for_keymaster",
    "blank_screen", "charger", "recovery", "shell", "cmd", "pm", "am", "settings", "dumpsys", "ps", "top",
    # Samsung
    "secure_storage", "tlc_server", "mobicore", "mcdriverdaemon", "teegris", "tzdaemon", "teecd", "argosd",
    "epmlogd", "esecomm", "faced", "irisd", "pass_mock", "samsungpowersoundplay", "smdexe", "ssgtzd",
    "vaultkeeperd", "wsmd", "dsmsd", "kumiho.decoder", "proca", "connfwexe", "jpegdecoderd", "factory.ssc",
    "cass", "diagexe", "ddexe", "multiclientd", "icd", "rpmbd", "lhd", "sec_diag_uart_log", "smart_switch",
}
# Indicator kinds that only make sense on Android: a list with none of these was written for iPhones.
ANDROID_KINDS = ("app:id", "android-property:name", "android-property-name:value", "app:cert.sha256", "app:cert.sha1")


# Built-in indicators from research newer than the downloaded lists (Dec 2026). Added on every run, so an
# update or an offline run can never drop them. Sources: ESET github.com/eset/malware-ioc (darkswordbroker_ghostbroker,
# tzrat, promptspy), Cyble (CorpMDM "Cargo Hijack", Dec 22), CyberXTron (RatHat, Dec 12).
BUILTIN_IOCS = {
    "file:hashes.sha256": {
        "89204e6f16b97625c774b068e026283283028dcfea0fa31b5c37b52ab5b36a05": "CoreServices, the fake File Manager spy app (Dec 2026)",
        **{h: "Bazuka (ThreatFabric)" for h in (
            "f046b50166c8229b49839eeebcc7fd14bf3f198e4ec1bfde8a5b271e1407dec5",
            "4d572669d6000304a692874c1583021dfdb4f2f113ea487e470f7e4c486e503a",
            "3cb8711a51331123247476eef768c435d6286a21cd8ac5479a6276349632c82b")},
        "a20808c5b9e399332eea33c8037182c2811b93a850791e970d8826658d21916a": "GhostBroker (ESET)",
        "b6da1611b0c069e449b3f497ea55b59e7a9f3271ff2b208485d8f1f86f46c9c4": "GhostBroker (ESET)",
        "6e7c435eb3a492dc11fce7660b8c833a5cb27f3d7f394ee39e1c2bd5194011d9": "TZRat (ESET)",
        "405e5db480051b5ec14886d8089bf47577a4e0e2be21119eef2eefd8ab4b1f74": "TZRat (ESET)",
        "f86aaa903207427491c4c728049befce7f2dca88824032d42fb983eb286a5ec8": "CorpMDM Cargo Hijack (Cyble)",
        "61954bab16df91e7a1c940a2bdd5a5cf3c61b529a7c75a5ff21ac78f15c61a86": "CorpMDM Cargo Hijack (Cyble)",
        **{h: "PromptSpy (ESET)" for h in (
            "db7a1c352c7d1ac75e0ba31b71cf4b0e3304a22b8d0d636fa80b5d5095be1e00",
            "11f5c91d24c9d1eee16dacacfb9160e299544c1a854af92f79daf88364cea0b6",
            "4ee3b09dd9a787ebbb02a637f8af192a7e91d4b7af1515d8e5c21e1233f0f1c7",
            "468eed1131e4b562ae32ff2734d9feb37c9b8e2097df05431867279614c8502a",
            "d076268a34eb62ba17aaf3cfb244998bd3a1a9a4c1ca98d21944d94da30f42a8",
            "6a3f0bf6739ee69012b4c2b61e43a2ce7c7d9ee145b4efe0395961e08e3beac7",
            "067d5dbbd24f988f0c945a08556dec3a1c789398ae46842038ea96a9b2384427",
            "b420b96e0d76702f51ba0e3364da881aaf766e00538059e58fec6b7676a68e6c",
            "299ae5afdf4338e1e5d68656c67719346277deae20d9d013079244302040db7e")},
    },
    "domain-name:value": {
        **{d: "GhostBroker (ESET)" for d in ("auroraex.info", "h5.auroraex.net", "admin.168.bot", "relay.168.bot", "a.168.bot")},
        **{d: "TZRat (ESET)" for d in ("3z4.xyz", "a2d.pw", "4ad.pw", "13d.pw", "2x1.xyz", "g5k.xyz", "l9t.xyz",
                                         "1f46k.sbs", "3gi8r.sbs", "v2.p9a.xyz", "v3.p9a.xyz", "v5.p9a.xyz")},
        "cargo-portal-europe.com": "CorpMDM Cargo Hijack (Cyble)",
        "indianoil.cc": "RatHat (CyberXTron)",
        # CyberDakait servers only: its fake bank pages are left out, because tapping a scam link isn't an infection
        "install-update.xyz": "CyberDakait (Group-IB)",
        "app2-update2.site": "CyberDakait (Group-IB)",
        "update-app.online": "CyberDakait (Group-IB)",
        "aptabase.fud2026.xyz": "CyberDakait (Group-IB)",
        "fud2026.com": "CyberDakait (Group-IB)",
        **{d: "RatHat (Zimperium)" for d in (
            "adidasabc.com", "xiongmaocs.help", "xiongmaocs.mom", "xiongmaocs.pics", "uuokxx.com",
            "andxxxo.com", "blackcat880.shop", "cheng770.cyou", "fjbjwgyuyftg.qpon", "niaotong2.top",
            "heilongyk.top", "gpgmk.com", "krgdef.cn", "etlva.cn", "terh5.cn")},
        # look-alikes on purpose: gvvt1.com is not Google's gvt1.com, ytimg2.com is not ytimg.com
        **{d: "Keenadu, built into some cheap phones at the factory (Kaspersky, Sophos)" for d in (
            "keepgo123.com", "gsonx.com", "fbsimg.com", "tmgstatic.com", "gbugreport.com",
            "aifacecloud.com", "goaimb.com", "proczone.com", "gvvt1.com", "playstations.click",
            "uscelluliar.com", "gstatic2.com", "glogstatic.com", "ytimg2.com", "gmsstatic.com",
            "sliidee.com", "newsroomlabss.com", "fbgraph.com", "dllpgd.click")},
        **{d: "GravityRAT (Lookout)" for d in (
            "an-east.androidannotations.com", "api.androiddevpool.com", "api.androidwebsys.com",
            "connectivity.androidstaticserve.com", "meta.androidasynclib.com", "static.androidufslib.com")},
        "brokerok.org": "Bazuka (ThreatFabric)",
        "gargona.cash": "Bazuka (ThreatFabric)",
        "beta666888.cc": "Godfather Tech (CloudSEK)",
        "ts5025.cc": "Godfather Tech (CloudSEK)",
        "nfcrackatm.com": "DevilNFC card stealer (Cleafy)",
        "spicynagets.shop": "DevilNFC card stealer (Cleafy)",
        "ilovepng.info": "Mirax (Cleafy)",
        "api.kingcardnfc.com": "SuperCard X card stealer (Cleafy)",
        "mgardownload.com": "PromptSpy (ESET)",
        "m-mgarg.com": "PromptSpy (ESET)",
    },
    # com.shell.a and com.service.util (also RatHat) are left out: too generic. com.auroraex.app (GhostBroker) is
    # third-party-reported, so it's a "check" item in the app checks instead of a known-spyware match.
    "app:id": {**{p: "RatHat (CyberXTron)" for p in (
        "com.pnzy.smqpt.dkjtxg", "com.yoiloc.tbojrf", "com.xyt.wbpazt.fzggu.vjyddp", "com.node.quick.pure")},
        # daily research Dec 28 2026: same names as the phone app (AppGuard.java, ThreatDb.java)
        "tech.intel.dialer.updater": "Manic",
        "org.honor.secure.helper": "Manic",
        "tech.apple.dialer.scheduler": "Manic",
        "org.lenovo.storage.processor": "Manic",
        "dev.huawei.media.helper": "Manic",
        "io.motorola.secure.executor": "Manic",
        "net.iceflow.arcticlink": "ArcticRAT",
        "net.frostlink.iceforge": "ArcticRAT",
        "com.tool.move.good": "Godfather Tech",
        "com.acjvxogy.dfmtdk": "Godfather Tech",
        "com.se.lfi.p01": "Godfather Tech",
        "com.app16330.core20461": "TrickMo",
        "com.app15318.core1173": "TrickMo",
        "uncle.collop416.wifekin78": "TrickMo",
        "nibong.lida531.butler836": "TrickMo",
        "com.oblivion.client": "Oblivion RAT",
        "com.android.tigertv": "MoYu / BADBOX 2.0",
        "com.android.tigersport": "MoYu / BADBOX 2.0",
        "com.android.mioplus": "MoYu / BADBOX 2.0",
        "com.android.miosport": "MoYu / BADBOX 2.0",
        "com.android.vo_vivo": "MoYu / BADBOX 2.0",
        "com.android.vo_fixture": "MoYu / BADBOX 2.0",
        "com.android.system.lite": "Midnight Mimosa, built into some cheap phones (Bitdefender)",
        "com.android.sys.prot": "Midnight Mimosa, built into some cheap phones (Bitdefender)",
        "com.android.sys.gmsprot": "Midnight Mimosa, built into some cheap phones (Bitdefender)",
        "com.android.sys.bcprot": "Midnight Mimosa, built into some cheap phones (Bitdefender)",
        "net.axiom.runtime": "NetAxiom",
        "com.me4dymbu.ysbf4ghb": "DragonDoll",
        "io.base.one887": "StreamRAT",
        "io.meat.hint": "StreamRAT",
        "com.modol.nap": "NFCShare",
        "com.tiktok.premium": "Bazuka",
        "com.tiktok.premium.pro": "Bazuka",
        "com.xcvuc.ocnsxn": "Perseus",
        "com.tvtapps.live": "Perseus",
        "com.streamview.players": "Perseus",
        "com.onev.vip": "Hirudo",
        "com.koishort.app": "Hirudo",
        "com.zoyatv.app": "Hirudo",
        "com.zk7qpx.mv9wlt": "Hirudo",
        "com.r9nkvx.qw2mpl": "Hirudo",
        "org.lgvvfj.pluscqpuj": "Mirax",
        "org.yjeiwd.plusdc71": "Mirax",
        "org.dawme.secure5ny": "Mirax",
        "org.azgaw.managergst1d": "Mirax",
        "org.xifbep.utilityt50": "Mirax",
        "net.wgrjvz.toolyt93a": "Mirax",
        "org.xrmhvlfx.litewnj3h": "Mirax",
        "com.ninja.magic.safe": "Godfather Tech",
        "net.mobile.gateway.sn55": "Godfather Tech",
        "com.icontrol.protector": "Godfather Tech",
        "com.mobile.applock.en": "Midnight Mimosa (Bitdefender)",
        "com.mobile.applock.wt": "Midnight Mimosa (Bitdefender)",
        "com.mobile.applock.tg": "Midnight Mimosa (Bitdefender)",
        "com.messages.sms.messenger.textmessage.owyo": "Phone-bill fraud (CERT Polska)",
        "com.ms.phonecleaner.clean.junk.pkoza": "Phone-bill fraud (CERT Polska)",
        "com.colorsms.poetry.messages": "Phone-bill fraud (CERT Polska)",
        "x.cpe": "XCPE, built into some TV boxes (Google)",
        "com.abc.nexus": "XCPE, built into some TV boxes (Google)",
        "com.android.system.ntp": "XCPE, built into some TV boxes (Google)",
        "com.earth.earth_vpn": "DCHSpy (Lookout)",
        "com.comodoapp.comodovpn": "DCHSpy (Lookout)",
        "com.hv.hide_vpn": "DCHSpy (Lookout)",
    },
}
# Files in /data/local/tmp (the phone's hidden temp folder). Checked by name there only, never as free text in the
# deep scan: some of these names are short or common. name -> (malware, confidence: "bad" or "warn")
TMP_FILES = {
    "tz_keylog.db": ("TZRat keystroke log (ESET)", "bad"),
    "ka_silence.wav": ("TZRat keep-alive sound file (ESET, lower confidence)", "warn"),
    "liblocal-service.so": ("RatHat remote-control library (CyberXTron)", "bad"),
    "frpc": ("RatHat tunnel program 'frpc' (CyberXTron): lets someone reach the phone from the internet", "bad"),
}
# MOTT.ADB botnet (CloudSEK) drops ".b" and ".w": generic names, so only counted when debugging over port 5555 is open too.
MOTT_FILES = (".b", ".w")


def add_builtin_iocs(iocs):
    """Merge BUILTIN_IOCS into a loaded indicator set (never overwrites a downloaded label)."""
    for kind, items in BUILTIN_IOCS.items():
        bucket = iocs.setdefault(kind, {})
        for k, fam in items.items():
            bucket.setdefault(k, fam)
    for kind, items in malware_list().items():
        bucket = iocs.setdefault(kind, {})
        for k, fam in items.items():
            bucket.setdefault(k, fam)
    return iocs


def malware_list():
    """tools/known-malware.txt: Android malware app fingerprints and servers from Zimperium, ESET and AndroDR (same file as the phone app).
    A missing or damaged file only means fewer fingerprints: the other lists still work."""
    sha, dom, fam = {}, {}, None
    try:
        text = (TOOLS / "known-malware.txt").read_text(encoding="ascii", errors="replace")
    except OSError:
        text = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#"):
            h = [x.strip() for x in s[1:].split("|")]   # family | source | type
            fam = f"{h[0]} {dict(spyware='government spyware', stalkerware='stalkerware').get(h[-1], 'malware')} ({h[1] if h[1:] else 'Zimperium'})"
        elif fam and re.fullmatch(r"[0-9a-f]{64}", s):
            sha[s] = fam
        elif fam and re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", s):
            dom[s] = fam
    return {"file:hashes.sha256": sha, "domain-name:value": dom}


def http_get(url, dest, check=None):
    """Download to a side file and only then replace dest, so a broken download never wipes a good saved copy.
    check(path) may raise to reject what came down (e.g. a Wi-Fi login page instead of the list)."""
    dest = Path(dest)
    tmp = dest.with_name(dest.name + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "pegasaurus"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f)
        if check:
            check(tmp)
        os.replace(tmp, dest)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _check_stix(p):
    data = json.loads(Path(p).read_text("utf-8"))
    if not any(o.get("type") == "indicator" for o in data.get("objects", [])):
        raise ValueError("not an indicator list")


def _check_index(p):
    if "name:" not in Path(p).read_text("utf-8", errors="replace"):
        raise ValueError("not MVT's index")


def _check_sites(p):
    if "websites:" not in Path(p).read_text("utf-8", errors="replace"):
        raise ValueError("not Echap's list")


def seller_sites(text, c2=None):
    """The addresses under "websites:" in Echap's ioc.yaml (plain "- name" lines). The ones under "c2:" -> "domains:"
    (where the spy apps report to) go into the set c2, if one is given."""
    out, into, parent = set(), None, ""
    for line in text.splitlines():
        head = re.match(r"\s*(?:-\s+)?([a-z0-9_]+):\s*$", line)
        if head:
            h = head.group(1)
            into = out if h == "websites" else c2 if h == "domains" and parent == "c2" else None
            if h not in ("domains", "ips", "ip"):
                parent = h
        elif into is not None:
            m = re.match(r"\s*-\s+['\"]?([A-Za-z0-9._-]+)['\"]?\s*(?:#.*)?$", line)
            if m:
                into.add(m.group(1).lower())
            elif line.strip() and not line.lstrip().startswith("#"):
                into = None
    return out


# Services that ordinary apps and websites use too: app analytics (Umeng), app protection (360 Jiagu), Google's video-call
# demo. (Names that start with waws-prod-, Microsoft's hosting front doors, are left out the same way.) A trace of one says nothing about a spy app. The spy apps the list ties them
# to are still found by their own names, certificates, files and servers.
SHARED_SERVERS = ("umeng.com", "appjiagu.com", "apprtc.appspot.com")
PLAIN_SITE = re.compile(r"(?:www\.)?[^.]+\.(?:(?:com|co|net|org)\.)?[a-z]+")   # name.com, www.name.com, name.co.uk


def update_indicators(offline=False):
    """Download the latest STIX2 files listed by MVT plus the stalkerware list."""
    IOC_DIR.mkdir(parents=True, exist_ok=True)
    sources = dict(EXTRA_IOCS)
    idx, missing, gone = IOC_DIR / "mvt-indicators.yaml", [], set()
    if not offline:
        try:
            http_get(MVT_INDEX, idx, _check_index)
        except Exception as e:
            say(f"  Couldn't download MVT's indicator list ({e}); using the saved copy if there is one.")
    try:
        for block in re.split(r"\n\s*-\s*\n", idx.read_text("utf-8")):
            name = re.search(r"name:\s*(.+)", block)
            g = {k: re.search(rf"{k}:\s*(\S+)", block) for k in ("owner", "repo", "branch", "path")}
            if name and all(g.values()):
                sources[name.group(1).strip()] = ("https://raw.githubusercontent.com/{}/{}/{}/{}".format(
                    *(g[k].group(1) for k in ("owner", "repo", "branch", "path"))))
    except (OSError, ValueError):
        missing.append("MVT's indicator list")
        sources.update(FALLBACK_IOCS)
    for name, url in sources.items():
        dest = IOC_DIR / (re.sub(r"[^A-Za-z0-9]+", "_", name)[:60] + ".stix2")
        if not offline:
            try:
                http_get(url, dest, _check_stix)
            except Exception as e:
                say(f"  Couldn't download '{name}' ({e}); using the saved copy if there is one.")
                if getattr(e, "code", None) in (404, 410) and name not in EXTRA_IOCS:
                    gone.add(name)   # taken down by its owner: not something running again can fix
        try:
            _check_stix(dest)
        except Exception:
            if name not in gone:
                missing.append(name)
    servers = set()
    known_sites, site_file = None, IOC_DIR / "echap-ioc.yaml"
    if not offline:
        try:
            http_get(ECHAP_SITES, site_file, _check_sites)
        except Exception:
            pass   # the saved copy is used
    try:
        _check_sites(site_file)
        known_sites = seller_sites(site_file.read_text("utf-8", errors="replace"), servers)
    except Exception:
        pass
    iocs = IocSet({k: {} for k in IOC_KINDS})
    iocs[WATCH] = {}
    files = sorted(IOC_DIR.glob("*.stix2"))
    parsed = 0
    all_watch_names = set()
    sites, other = set(), set()
    for f in files:
        try:
            data = json.loads(f.read_text("utf-8"))
            objs = data.get("objects", [])
            if not isinstance(objs, list):
                continue
        except Exception:
            continue
        # a file only counts as a list that was read when it has indicators in it (not an empty or broken download)
        if any(isinstance(o, dict) and o.get("type") == "indicator" for o in objs):
            parsed += 1
        malware = {o["id"]: o.get("name", "?") for o in objs if o.get("type") == "malware"}
        watch_ids = {o["id"] for o in objs if o.get("type") == "malware"
                     and "watchware" in str(o.get("description", "")).lower()}
        # Echap lists some apps twice under one name (one entry "Stalkerware", one "Watchware"): go by the NAME, like
        # the phone app does, so FindMyKids/WiseMo are monitoring apps whichever entry an indicator is linked to
        watch_names = {malware[i] for i in watch_ids}
        all_watch_names.update(watch_names)
        watch_ind = set()
        label = {}
        for o in objs:
            if o.get("type") == "relationship" and o.get("target_ref") in malware:
                label[o.get("source_ref")] = malware[o["target_ref"]]
                if o["target_ref"] in watch_ids or malware[o["target_ref"]] in watch_names:
                    watch_ind.add(o.get("source_ref"))
        fallback = f.stem.replace("_", " ")
        found = [(o, kind, value) for o in objs if o.get("type") == "indicator"
                 for kind, value in IND_RE.findall(o.get("pattern", ""))]
        # Process names are only taken from lists made for Android phones. iPhone lists (Pegasus 2021, Operation
        # Triangulation, KingSpawn) name iOS processes, and some of those names are normal Android programs.
        android_list = any(kind in ANDROID_KINDS for _, kind, _ in found)
        for o, kind, value in found:
            if kind == "android-property-name:value":
                kind = "android-property:name"
            if kind == "process:name" and (not android_list or value.lower() in ANDROID_PROCESSES
                                           or len(value) < 4 or value.lower().startswith("com.apple.")):
                continue
            if kind in ("file:name", "file:path"):
                key = value
            elif kind.startswith("app:cert."):
                key = re.sub(r"[^0-9a-f]", "", value.lower())
            else:
                key = value.lower()
            if o["id"] in watch_ind:
                iocs[WATCH].setdefault(kind, {}).setdefault(key, label.get(o["id"], fallback))
            else:
                iocs[kind].setdefault(key, label.get(o["id"], fallback))
                if kind == "domain-name:value":
                    (sites if f.stem.startswith("Stalkerware") else other).add(key)
    # a value that some list calls spyware stays spyware; it isn't also reported as a monitoring app
    for kind, bucket in iocs[WATCH].items():
        for key in [k for k in bucket if k in iocs.get(kind, {})]:
            if iocs[kind][key] in all_watch_names:   # the "spyware" label is itself a monitoring app's name
                del iocs[kind][key]
            else:
                del bucket[key]
    add_builtin_iocs(iocs)
    iocs.nfiles, iocs.missing = parsed, missing
    # without Echap's own split, only addresses that look like an ordinary website (name.com, www.name.com) count as one
    sites = {d for d in sites if (d in known_sites if known_sites else d.count(".") == 1 or d.startswith("www."))}
    # on both of Echap's lists: users.name.com is a server; name.com itself can be either one
    sites = {d for d in sites if d not in servers or PLAIN_SITE.fullmatch(d)}
    iocs.sites = frozenset(sites - other - set(BUILTIN_IOCS["domain-name:value"]))
    iocs.mixed = frozenset(iocs.sites & servers)
    doms = iocs["domain-name:value"]
    for d in [d for d in doms if d not in BUILTIN_IOCS["domain-name:value"]
              and (d.startswith("waws-prod-") or any(d == x or d.endswith("." + x) for x in SHARED_SERVERS))]:
        del doms[d]
    total = sum(len(v) for k, v in iocs.items() if k != WATCH) + sum(len(v) for v in iocs[WATCH].values())
    return iocs, parsed, total


# ------------------------------------------------------------------ checks --

def flat(text):
    """Collapse every run of whitespace (newlines included) into one space."""
    return " ".join(str(text).split())


# Apps with a bug used in real attacks: package -> (name, first fixed version, what the bug does). Same list as APP_FIXES
# in the phone app's ZeroClick.java. WeChat: Citizen Lab, Dec 17 2026. WhatsApp: CVE-2026-23871, in CISA's exploited list
# since Dec 9 2026. Chrome: CVE-2026-125350, fixed in 157.0.8103.50 (last number left out: Android's build can differ there).
_WA = "can reveal your internet address (IP), so your rough location, from one crafted message (CVE-2026-23871)"
CHROMIUM_FIXED = "157.0.8103"
APP_FIXES = {
    "com.tencent.mm": ("WeChat", "8.0.80", "lets Candiru spyware break in without a tap (Citizen Lab, December 2026)"),
    "com.whatsapp": ("WhatsApp", "2.26.17.4", _WA),
    "com.whatsapp.w4b": ("WhatsApp Business", "2.26.17.4", _WA),
    "com.android.chrome": ("Chrome", CHROMIUM_FIXED, "lets a web page run an attacker's code (CVE-2026-125350)"),
}


def older(version, fixed):
    """True if version < fixed, number by number ("8.0.9" < "8.0.80"). None when it can't be read."""
    m = re.match(r"\s*(\d+(?:\.\d+)*)", version or "")
    if not m:
        return None
    a, b = ([int(x) for x in v.split(".")] for v in (m.group(1), fixed))
    n = max(len(a), len(b))
    return a + [0] * (n - len(a)) < b + [0] * (n - len(b))


class Finding:
    def __init__(self, num, title, status, plain, details=None, fixes=None, known=False):
        # text from the phone (account names, app labels) is written by other apps: a newline in it must never start a
        # line of its own, where it could pass for a "done:"/"FAILED" line or a new finding in report.txt
        self.num, self.title, self.status, self.plain = num, flat(title), status, flat(plain)
        self.details = [flat(d) for d in (details or [])]
        self.fixes = fixes or []  # list of Fix
        self.known = known  # True when this matches KNOWN spyware or malware (drives the headline verdict)
        self.lists_missing = False  # True when this check could only use the small built-in list (no downloaded lists)


class Fix:
    def __init__(self, label, commands, undo, safe, warning=None, pkg=None, app=None, prepare=None):
        self.label, self.commands, self.undo, self.safe, self.warning = flat(label), commands, undo, safe, warning
        # prepare(adb) -> (commands, undo), worked out right before the fix runs (from the phone's state at that
        # moment), or None when there is nothing left to change
        self.prepare = prepare
        self.pkg = pkg  # set for KNOWN spyware, so --auto-remove can switch it off without asking
        self.app = app or pkg  # the app this fix switches off: a copy of it is saved as evidence first


def sh_quote(v):
    """Quote a value for the phone's shell."""
    return "'" + str(v).replace("'", "'\\''") + "'"


# app-op names in Android's own number order (AppOpsManager, Android 15; numbers never change, new ops are added at
# the end; "-" is an unused slot). Used to tell where the uid-mode lines of 'appops get' end.
APPOP_ORDER = {n: i for i, n in enumerate((
    "COARSE_LOCATION FINE_LOCATION GPS VIBRATE READ_CONTACTS WRITE_CONTACTS READ_CALL_LOG WRITE_CALL_LOG "
    "READ_CALENDAR WRITE_CALENDAR WIFI_SCAN POST_NOTIFICATION NEIGHBORING_CELLS CALL_PHONE READ_SMS WRITE_SMS "
    "RECEIVE_SMS RECEIVE_EMERGENCY_BROADCAST RECEIVE_MMS RECEIVE_WAP_PUSH SEND_SMS READ_ICC_SMS WRITE_ICC_SMS "
    "WRITE_SETTINGS SYSTEM_ALERT_WINDOW ACCESS_NOTIFICATIONS CAMERA RECORD_AUDIO PLAY_AUDIO READ_CLIPBOARD "
    "WRITE_CLIPBOARD TAKE_MEDIA_BUTTONS TAKE_AUDIO_FOCUS AUDIO_MASTER_VOLUME AUDIO_VOICE_VOLUME AUDIO_RING_VOLUME "
    "AUDIO_MEDIA_VOLUME AUDIO_ALARM_VOLUME AUDIO_NOTIFICATION_VOLUME AUDIO_BLUETOOTH_VOLUME WAKE_LOCK "
    "MONITOR_LOCATION MONITOR_HIGH_POWER_LOCATION GET_USAGE_STATS MUTE_MICROPHONE TOAST_WINDOW PROJECT_MEDIA "
    "ACTIVATE_VPN WRITE_WALLPAPER ASSIST_STRUCTURE ASSIST_SCREENSHOT READ_PHONE_STATE ADD_VOICEMAIL USE_SIP "
    "PROCESS_OUTGOING_CALLS USE_FINGERPRINT BODY_SENSORS READ_CELL_BROADCASTS MOCK_LOCATION READ_EXTERNAL_STORAGE "
    "WRITE_EXTERNAL_STORAGE TURN_SCREEN_ON GET_ACCOUNTS RUN_IN_BACKGROUND AUDIO_ACCESSIBILITY_VOLUME "
    "READ_PHONE_NUMBERS REQUEST_INSTALL_PACKAGES PICTURE_IN_PICTURE INSTANT_APP_START_FOREGROUND "
    "ANSWER_PHONE_CALLS RUN_ANY_IN_BACKGROUND CHANGE_WIFI_STATE REQUEST_DELETE_PACKAGES "
    "BIND_ACCESSIBILITY_SERVICE ACCEPT_HANDOVER MANAGE_IPSEC_TUNNELS START_FOREGROUND BLUETOOTH_SCAN "
    "USE_BIOMETRIC ACTIVITY_RECOGNITION SMS_FINANCIAL_TRANSACTIONS READ_MEDIA_AUDIO WRITE_MEDIA_AUDIO "
    "READ_MEDIA_VIDEO WRITE_MEDIA_VIDEO READ_MEDIA_IMAGES WRITE_MEDIA_IMAGES LEGACY_STORAGE ACCESS_ACCESSIBILITY "
    "READ_DEVICE_IDENTIFIERS ACCESS_MEDIA_LOCATION QUERY_ALL_PACKAGES MANAGE_EXTERNAL_STORAGE "
    "INTERACT_ACROSS_PROFILES ACTIVATE_PLATFORM_VPN LOADER_USAGE_STATS - AUTO_REVOKE_PERMISSIONS_IF_UNUSED "
    "AUTO_REVOKE_MANAGED_BY_INSTALLER NO_ISOLATED_STORAGE PHONE_CALL_MICROPHONE PHONE_CALL_CAMERA "
    "RECORD_AUDIO_HOTWORD MANAGE_ONGOING_CALLS MANAGE_CREDENTIALS USE_ICC_AUTH_WITH_DEVICE_IDENTIFIER "
    "RECORD_AUDIO_OUTPUT SCHEDULE_EXACT_ALARM FINE_LOCATION_SOURCE COARSE_LOCATION_SOURCE MANAGE_MEDIA "
    "BLUETOOTH_CONNECT UWB_RANGING ACTIVITY_RECOGNITION_SOURCE BLUETOOTH_ADVERTISE RECORD_INCOMING_PHONE_AUDIO "
    "NEARBY_WIFI_DEVICES ESTABLISH_VPN_SERVICE ESTABLISH_VPN_MANAGER ACCESS_RESTRICTED_SETTINGS "
    "RECEIVE_SOUNDTRIGGER_AUDIO RECEIVE_EXPLICIT_USER_INTERACTION_AUDIO RUN_USER_INITIATED_JOBS "
    "READ_MEDIA_VISUAL_USER_SELECTED SYSTEM_EXEMPT_FROM_SUSPENSION SYSTEM_EXEMPT_FROM_DISMISSIBLE_NOTIFICATIONS "
    "READ_WRITE_HEALTH_DATA FOREGROUND_SERVICE_SPECIAL_USE SYSTEM_EXEMPT_FROM_POWER_RESTRICTIONS "
    "SYSTEM_EXEMPT_FROM_HIBERNATION SYSTEM_EXEMPT_FROM_ACTIVITY_BG_START_RESTRICTION "
    "CAPTURE_CONSENTLESS_BUGREPORT_ON_USERDEBUG_BUILD DEPRECATED_2 USE_FULL_SCREEN_INTENT CAMERA_SANDBOXED "
    "RECORD_AUDIO_SANDBOXED RECEIVE_SANDBOX_TRIGGER_AUDIO DEPRECATED_3 CREATE_ACCESSIBILITY_OVERLAY "
    "MEDIA_ROUTING_CONTROL ENABLE_MOBILE_DATA_BY_USER OP_RESERVED_FOR_TESTING "
    "RAPID_CLEAR_NOTIFICATIONS_BY_LISTENER READ_SYSTEM_GRAMMATICAL_GENDER DEPRECATED_4 ARCHIVE_ICON_OVERLAY "
    "UNARCHIVAL_CONFIRMATION EMERGENCY_LOCATION RECEIVE_SENSITIVE_NOTIFICATIONS"
).split()) if n != "-"}


class AppOps(dict):
    """{op: mode} from 'appops get', plus .uid = {op: mode} for the ops whose value came from a uid-mode line."""
    def __init__(self):
        super().__init__()
        self.uid = {}


def parse_appops(text):
    """Read 'appops get' output into {op: mode}. Android prints the uid mode first ("Uid mode overrides package
    mode"), then the package mode, so the first value that is not "default" wins.
    Only the FIRST uid line has the "Uid mode: " prefix; the other uid lines look like package lines. Android lists
    each part in op-number order and uid lines never carry times, so the uid part ends at the first line that has
    a time, repeats an op, or does not go up in op number. When unsure, a line counts as a package line."""
    ops = AppOps()
    in_uid, last, seen = False, None, set()
    for line in text.splitlines():
        m = re.match(r"(Uid mode: )?([A-Z][A-Z0-9_]*): ([a-z]+)(.*)", line.strip())
        if not m:
            in_uid = False
            continue
        prefix, op, mode, rest = m.groups()
        code = APPOP_ORDER.get(op)
        if prefix:
            in_uid, seen = True, set()
        elif in_uid and (re.search(r"time=|rejectTime=|duration=|\(running\)", rest) or op in seen
                         or code is None or last is None or code <= last):
            in_uid = False
        last = code
        seen.add(op)
        if ops.get(op, "default") == "default":
            ops[op] = mode
            if in_uid:
                ops.uid[op] = mode
            else:
                ops.uid.pop(op, None)
    return ops


def uid_owner(uid, uid2pkg):
    """Who owns a Linux uid. Other profiles (work profile, Secure Folder user 150) add user*100000 to the app's uid,
    so 15010234 is the same app as 10234; under 10000 is Android itself."""
    base = int(uid) % 100000
    return "system" if base < 10000 else uid2pkg.get(str(base), f"uid {uid}")


def acc_readd_cmd(comp):
    """A shell line that adds one accessibility entry back to whatever the list holds when it is run."""
    q = "'" + comp.replace("'", "") + "'"
    return (f"cur=$(settings get secure enabled_accessibility_services); case :$cur: in ::|:null:) cur={q};; "
            f"*:{q}:*) ;; *) cur=$cur:{q};; esac; settings put secure enabled_accessibility_services $cur")


def appop_fix(label, pkg, op, ops):
    """A Fix that sets one app-op to deny where it actually counts. A uid mode overrides the package mode, so when
    the value came from a uid-mode line only 'appops set --uid' changes anything. Right before the fix runs it asks
    again for just this op ('appops get <pkg> <op>'), where the only uid line is the one with "Uid mode: "."""
    def build(cur):
        mode = cur.get(op, "default")
        if mode in ("deny", "ignore", "default"):
            return None
        flag = "--uid " if op in getattr(cur, "uid", {}) else ""
        return ([f"appops set {flag}{pkg} {op} deny"], [f"appops set {flag}{pkg} {op} {mode}"])

    def prepare(adb):
        out = adb.sh(f"appops get {pkg} {op}")
        cur = parse_appops(out)
        if op not in cur and "No operations" not in out:
            return build(ops)   # no clear answer: go by what the scan read
        return build(cur)
    cmds, undo = build(ops) or ([f"appops set {pkg} {op} deny"], [f"appops set {pkg} {op} allow"])
    return Fix(label, cmds, undo, False, prepare=prepare)


KNOWN_FILES = "Known spyware installer files in your storage"


def check_installers(adb, iocs, paths):
    """(how many could be read, [known spyware ones], all paths) for the app installer files in the phone's storage."""
    apks, known, read = [l for l in paths if l.startswith("/")], [], 0
    for x in apks[:300]:
        h = adb.sh(f"sha256sum {sh_quote(x)}", timeout=120).split()
        if h and re.fullmatch(r"[0-9a-fA-F]{64}", h[0]):
            read += 1
            fam = iocs["file:hashes.sha256"].get(h[0].lower())
            if fam:
                known.append(f"{flat(x)}  ->  {fam}")
    return read, known, apks


def acc_remover(pkg):
    def prepare(adb):
        # read(): a phone that doesn't answer raises, instead of looking like "already done"
        cur = [y for y in adb.read("settings get secure enabled_accessibility_services").split(":") if y not in ("", "null")]
        gone = [y for y in cur if y.split("/")[0] == pkg]
        if not gone:
            return None
        keep = ":".join(y for y in cur if y.split("/")[0] != pkg) or "null"
        return [f"settings put secure enabled_accessibility_services {sh_quote(keep)}"], [acc_readd_cmd(y) for y in gone]
    return prepare


class Scanner:
    def __init__(self, adb, iocs, hash_apks=True):
        # remember whether a downloaded list was read BEFORE the built-in list is added: the built-in list alone
        # is small, so a clean result from it must never be reported as "no known spyware"
        if not isinstance(iocs, IocSet):
            full = have_lists(iocs)
            iocs = IocSet(iocs)
            iocs.nfiles = 1 if full else 0
        self.adb, self.iocs, self.hash_apks = adb, iocs, hash_apks
        add_builtin_iocs(self.iocs)
        self.findings = []
        self.app_flags = {}  # pkg -> list of reasons (for the risk score)

    # ---------- data collection
    def collect(self):
        a = self.adb
        say("Reading phone information...")
        self.phone = phone_id(a)   # now, while it answers: the buttons on the result screen find the phone by this
        self.props = dict(re.findall(r"^\[([^\]]+)\]: \[([^\]]*)\]", a.sh("getprop"), re.M))
        say("Listing apps...")
        self.third = {}
        for line in a.packages("-3 -i -U").splitlines():
            m = re.match(r"package:(\S+)\s+(?:uid:(\d+))?\s*installer=(\S+)", line.replace("  ", " "))
            if not m:
                m2 = re.match(r"package:(\S+)", line)
                if m2:
                    self.third[m2.group(1)] = {"installer": "null", "uid": None}
                continue
            self.third[m.group(1)] = {"installer": m.group(3), "uid": m.group(2)}
        self.uid2pkg = {}
        for line in a.packages("-U").splitlines():
            m = re.match(r"package:(\S+)\s+uid:(\d+)", line)
            if m:
                self.uid2pkg.setdefault(m.group(2), m.group(1))
        self.all_pkgs = set(re.findall(r"package:(\S+)", a.packages()))
        if not self.all_pkgs:   # every phone has apps: an empty list means the phone didn't answer, not "clean"
            say("Couldn't read the phone's app list, so nothing can be checked. Unlock the phone, plug it in again and "
                "scan again.")
            sys.exit(2)
        self.disabled = set(re.findall(r"package:(\S+)", a.sh("pm list packages -d --user 0")))
        # where each downloaded app's file lives (package:/data/app/.../base.apk=com.example)
        self.apk_paths = {m.group(2): m.group(1) for m in
                          re.finditer(r"^package:(\S+)=([A-Za-z0-9_.]+)\s*$", a.packages("-f -3"), re.M)}
        launcher = a.sh("cmd package query-activities --brief -a android.intent.action.MAIN "
                        "-c android.intent.category.LAUNCHER")
        self.launcher = set(re.findall(r"^\s*([A-Za-z0-9_.]+)/", launcher, re.M))
        n = len(self.third)
        say(f"Reading details of {n} downloaded apps (this takes a minute)...")
        self.pkginfo = {}
        for i, pkg in enumerate(sorted(self.third), 1):
            dump = a.sh(f"dumpsys package {pkg}")
            granted = set(re.findall(r"(android\.permission\.[A-Z_]+): granted=true", dump))
            first = re.search(r"firstInstallTime=([\d\- :]+)", dump)
            ops = parse_appops(a.sh(f"appops get {pkg}"))
            info = {"granted": granted, "first": first.group(1).strip() if first else "",
                    "ops": ops, "sha256": None, "path": None, "certs": None}
            if self.hash_apks:
                path = a.sh(f"pm path {pkg}").splitlines()
                base = next((p[8:] for p in path if p.endswith("base.apk")),
                            next((p[8:] for p in path if p.startswith("package:/")), None))
                # an app that's only in another profile (work, Secure Folder): 'pm path' says nothing, the app list did
                base = base or self.apk_paths.get(pkg)
                if base:
                    info["path"] = base
                    h = a.sh(f"sha256sum '{base}'").split()
                    info["sha256"] = h[0].lower() if h and re.fullmatch(r"[0-9A-Fa-f]{64}", h[0]) else None
                    if not a.lost:
                        try:
                            info["certs"] = apk_certs(PhoneFile(a, base))
                        except Exception:   # unreadable or damaged: counted as "not checked" below
                            pass
            self.pkginfo[pkg] = info
            if i % 10 == 0 or i == n:
                say(f"  {i}/{n}")

    def flag(self, pkg, reason):
        self.app_flags.setdefault(pkg, []).append(reason)

    def add(self, *a, **k):
        f = Finding(len(self.findings) + 1, *a, **k)
        self.findings.append(f)
        return f

    def label(self, pkg):
        return f"{pkg} (installed from {self.store_name(pkg)})" if pkg in self.third else pkg

    def store_name(self, pkg):
        inst = self.third.get(pkg, {}).get("installer", "null")
        if inst in OFFICIAL_STORES:
            return STORES[inst]
        if inst in ("null", "None", ""):
            return "unknown source / USB"
        return f"outside the store, via {inst}"

    # ---------- the 50 checks
    def run_checks(self):
        a, p = self.adb, self.props
        g = lambda k: p.get(k, "")

        # 1 Device
        model = g("ro.product.model")
        self.add("Phone identified", "info",
                 f"{g('ro.product.manufacturer')} {model}, Android {g('ro.build.version.release')}, "
                 f"build {g('ro.build.display.id')}.")

        # 2 Security patch
        sp = g("ro.build.version.security_patch")
        try:
            age = (dt.date.today() - dt.date.fromisoformat(sp)).days
        except ValueError:
            age = None
        if age is None:
            self.add("Security updates", "skip", "Couldn't read the security patch date.")
        elif age > 365:
            self.add("Security updates", "bad",
                     f"The last security update is from {sp}, {age // 30} months ago. Known holes that spyware "
                     "uses are not fixed. Go to Settings > Software update > Download and install. If nothing "
                     "is offered, Samsung has stopped updating this model: it is safer to replace it for "
                     "banking and private chats.")
        elif age > 120:
            self.add("Security updates", "warn",
                     f"The last security update is from {sp} ({age} days ago). Check Settings > Software update.")
        else:
            self.add("Security updates", "ok", f"Security patch {sp} is recent.")

        # 2b Apps with a bug that is being used in real attacks right now
        old, seen, unread, self.old_apps = [], 0, [], []
        fixes = dict(APP_FIXES)
        wv = re.search(r"Current WebView package[^:]*: \(([\w.]+),", a.sh("dumpsys webviewupdate"))
        if wv and wv.group(1) not in fixes:
            fixes[wv.group(1)] = ("Android System WebView",) + APP_FIXES["com.android.chrome"][1:]
        for pkg, (name, fixed, bug) in fixes.items():
            if pkg not in self.all_pkgs or pkg in self.disabled:
                continue
            # the first versionName is the app in use; a factory copy, if any, is listed after it
            m = re.search(r"versionName=(\S+)", a.sh(f"dumpsys package {pkg}"))
            late = older(m.group(1), fixed) if m else None
            if late is None:
                unread.append(name)
                continue
            seen += 1
            if late:
                old.append(f"{name} {m.group(1)}: its bug {bug}. Fixed in {fixed}.")
                self.old_apps.append((pkg, name))
        if old:
            self.add("Apps with a bug used in real attacks", "warn",
                     "Attackers are using bugs in these apps right now, and the fix is already out. On the phone: Play Store > "
                     "your picture > Manage apps & device > Update all. If no update is offered, this Android version may be "
                     "too old to get it.", old)
        elif unread:
            self.add("Apps with a bug used in real attacks", "skip", "Couldn't read the version of: " + ", ".join(unread) + ".")
        elif seen:
            self.add("Apps with a bug used in real attacks", "ok",
                     f"The {seen} app(s) checked (WhatsApp, WeChat, Chrome, WebView) have the latest known fixes.")

        # 3 Bootloader
        locked = g("ro.boot.flash.locked") or ("1" if g("ro.boot.vbmeta.device_state") == "locked" else "")
        if locked == "1" or g("ro.boot.vbmeta.device_state") == "locked":
            self.add("Bootloader locked", "ok", "The phone only starts Samsung's own software.")
        elif locked == "0" or g("ro.boot.vbmeta.device_state") == "unlocked":
            self.add("Bootloader locked", "bad",
                     "The bootloader is unlocked, so modified system software can be installed. If you "
                     "didn't do this yourself, someone else may have.")
        else:
            self.add("Bootloader locked", "skip", "The phone doesn't report this.")

        # 4 Verified boot
        vb = g("ro.boot.verifiedbootstate")
        st = {"green": "ok", "yellow": "warn", "orange": "bad", "red": "bad"}.get(vb, "skip")
        self.add("Verified boot", st,
                 {"ok": "The system passed its start-up integrity check (green).",
                  "skip": "The phone doesn't report its start-up integrity state."}.get(
                     st, f"The start-up integrity check reports '{vb}', meaning the system software is not "
                         "the original. Treat the phone as tampered with."))

        # 5 Knox warranty bit
        wb = g("ro.boot.warranty_bit")
        if wb == "1":
            self.add("Samsung Knox tamper fuse", "bad",
                     "Knox's tamper fuse is tripped: unofficial software was installed at some point.")
        elif wb == "0":
            self.add("Samsung Knox tamper fuse", "ok", "Knox reports no unofficial software was ever flashed.")
        else:
            self.add("Samsung Knox tamper fuse", "skip", "Not reported by this phone.")

        # 6 SELinux
        se = a.sh("getenforce")
        self.add("System protection (SELinux)", "ok" if se == "Enforcing" else ("bad" if se else "skip"),
                 "Apps are kept apart from each other as they should be." if se == "Enforcing"
                 else f"App separation is '{se or 'unknown'}', not 'Enforcing'. That only happens on a "
                      "modified phone.")

        # 7 Root
        # /system/csk: a root helper path that MVT checks for alongside the usual su locations
        su = a.sh("for f in /system/bin/su /system/xbin/su /sbin/su /su/bin/su /data/local/su "
                  "/data/local/bin/su /data/local/xbin/su /system/csk; do [ -e $f ] && echo $f; done; which su")
        rooters = [x for x in ("com.topjohnwu.magisk", "eu.chainfire.supersu", "com.koushikdutta.superuser",
                               "me.weishu.kernelsu", "com.kingroot.kinguser") if x in self.all_pkgs]
        if su or rooters:
            self.add("Rooting", "bad",
                     "The phone is rooted: something can take full control of it, bypassing all "
                     "protections. If you didn't root it, this is a serious sign of tampering.",
                     (su.splitlines() + rooters))
        else:
            self.add("Rooting", "ok", "No signs that the phone has been rooted.")

        # 8 Build signature
        tags, dbg, sec = g("ro.build.tags"), g("ro.debuggable"), g("ro.secure")
        ok = tags == "release-keys" and dbg in ("0", "") and sec in ("1", "")
        self.add("Official system build", "ok" if ok else "bad",
                 "The system is a normal signed release build." if ok else
                 f"The system build looks unofficial (tags={tags}, debuggable={dbg}, secure={sec}).")

        # 9 Encryption
        cs = g("ro.crypto.state")
        self.add("Storage encryption", "ok" if cs == "encrypted" else ("warn" if cs else "skip"),
                 "Your data is encrypted on the phone." if cs == "encrypted" else
                 f"Storage encryption reports '{cs or 'unknown'}'.")

        # 10 Screen lock
        # Without --old, "verify" only succeeds when there is NO lock. When a lock is set, Android 12-15 refuse the empty
        # credential with an error on stderr ("Credential can't be null or empty" / "Error while executing command:
        # verify") and Android 16 prints "old credential was not provided". In both cases Android stops before
        # checking anything, so this never counts as a wrong unlock attempt (AOSP LockSettingsShellCommand and
        # LockSettingsService.doVerifyCredential, android12-release to main).
        v, verr, _ = a.sh_full("cmd lock_settings verify")
        both = (v + "\n" + verr).lower()
        lock_set = any(m in both for m in ("credential can't be null or empty", "old credential was not provided",
                                           "error while executing command: verify"))
        if "verified successfully" in v.lower():
            self.add("Screen lock", "bad",
                     "There is no PIN, pattern or password. Anyone who picks up the phone can install "
                     "spyware in a minute. Set one in Settings > Lock screen > Screen lock type.")
        elif lock_set or v:
            self.add("Screen lock", "ok", "A PIN, pattern or password is set.")
        else:
            self.add("Screen lock", "skip", "Couldn't check the screen lock.")

        # 11 Screen timeout
        to = a.setting("system", "screen_off_timeout")
        if to and to.isdigit() and int(to) > 600000:
            self.add("Screen turns off by itself", "warn",
                     f"The screen stays on {int(to) // 60000} minutes when idle. Shorter is safer.",
                     fixes=[Fix("Set the screen to turn off after 1 minute",
                                ["settings put system screen_off_timeout 60000"],
                                [f"settings put system screen_off_timeout {to}"], True)])
        else:
            self.add("Screen turns off by itself", "ok", "The screen timeout is reasonable.")

        # 12 Developer options
        self.add("Developer options", "info",
                 "Developer options and USB debugging are on (needed for this scan). Turn them off when "
                 "done: Pegasaurus offers to do it at the end with --fix.")

        # 13 Wireless debugging
        aw = a.setting("global", "adb_wifi_enabled")
        port = g("service.adb.tcp.port") or g("persist.adb.tcp.port")
        if getattr(a, "wireless", False):
            # this scan itself is running over Wi-Fi: never offer to cut the connection we're using
            self.add("Wireless debugging", "info",
                     "Wireless debugging is on because you're using it for this scan. Turn it off when you're done: "
                     "Settings > Developer options > Wireless debugging > off.",
                     [f"adb_wifi_enabled={aw}", f"tcp port={port}"])
        elif aw != "1" and port and port not in ("0", "-1"):
            # only the tcp port is set (left by an "adb tcpip" command): the Wireless debugging switch doesn't control
            # it, so turning that switch off wouldn't close the port. A restart does.
            self.add("Wireless debugging", "bad",
                     f"The phone is accepting debugging connections over the network on port {port} (usually left "
                     "on by an 'adb tcpip' command). Anyone on the same network who was ever allowed could control "
                     "the phone. Restart the phone to close it. If it's open again after the restart, something on "
                     "the phone keeps opening it."
                     + (" Port 5555 is what botnets like MOTT.ADB (CloudSEK) search the internet for. After the "
                        "restart, in Developer options tap 'Revoke USB debugging authorizations'." if port == "5555" else ""),
                     [f"adb_wifi_enabled={aw}", f"tcp port={port}"])
        elif aw == "1":
            # the Wireless debugging switch is on. An extra tcp port (left by "adb tcpip") is NOT closed by turning
            # that switch off: only a restart closes it, so never say turning it off closes everything
            tcp = port and port not in ("0", "-1")
            self.add("Wireless debugging", "bad",
                     "Debugging over Wi-Fi is on: anyone on the same Wi-Fi who was ever allowed can "
                     "control the phone remotely."
                     + (f" The phone is also accepting debugging connections on port {port}. Turning off Wireless "
                        f"debugging doesn't close that port: restart the phone to close port {port}. If it's open "
                        "again after the restart, something on the phone keeps opening it." if tcp else "")
                     + (" Port 5555 is what botnets like MOTT.ADB (CloudSEK) search the internet for. After the "
                        "restart, in Developer options tap 'Revoke USB debugging authorizations'." if port == "5555" else ""),
                     [f"adb_wifi_enabled={aw}", f"tcp port={port}"],
                     fixes=[Fix("Turn off wireless debugging" + (f" (then restart the phone to close port {port})"
                                                                  if tcp else ""),
                                ["settings put global adb_wifi_enabled 0"],
                                ["settings put global adb_wifi_enabled 1"], True)])
        else:
            self.add("Wireless debugging", "ok", "Debugging over Wi-Fi is off.")

        # 14 Stay awake
        so = a.setting("global", "stay_on_while_plugged_in")
        if so and so != "0":
            self.add("Stay awake while charging", "warn",
                     "The screen never locks while charging, leaving it open to anyone nearby.",
                     fixes=[Fix("Turn off 'stay awake'", ["settings put global stay_on_while_plugged_in 0"],
                                [f"settings put global stay_on_while_plugged_in {so}"], True)])
        else:
            self.add("Stay awake while charging", "ok", "Off.")

        # 15 Play Protect / app verification
        try:
            sdk = int(self.props.get("ro.build.version.sdk", "0") or 0)
        except ValueError:
            sdk = 0
        if sdk >= 30:
            # Android 11+: package_verifier_enable is no longer used, and Play Protect's own switch lives inside
            # Google Play services (not readable over USB). The real setting here is for apps installed from a computer.
            if a.setting("global", "verifier_verify_adb_installs") == "0":
                self.add("Apps installed from a computer are not checked", "warn",
                         "Play Protect no longer looks at apps installed over USB, so someone with your phone and a "
                         "computer could slip an app on. Also open Play Store > profile > Play Protect and make sure "
                         "'Scan apps with Play Protect' is on.",
                         fixes=[Fix("Turn checking of computer-installed apps back on",
                                    ["settings put global verifier_verify_adb_installs 1"],
                                    ["settings put global verifier_verify_adb_installs 0"], True)])
            else:
                self.add("Play Protect app scanning", "info",
                         "Its switch can't be read over USB. Open Play Store > profile > Play Protect and make sure "
                         "'Scan apps with Play Protect' is on.")
        else:
            pv = a.setting("global", "package_verifier_enable")
            if pv == "0":
                self.add("Play Protect app scanning", "bad",
                         "App scanning is turned off, so harmful apps install without warning. Spyware "
                         "installers often turn it off.",
                         fixes=[Fix("Turn app scanning back on", ["settings put global package_verifier_enable 1"],
                                    ["settings put global package_verifier_enable 0"], True)])
            else:
                self.add("Play Protect app scanning", "ok",
                         "Not switched off. Also open Play Store > profile > Play Protect > Scan.")

        # 16 Proxy
        pkeys = ("http_proxy", "global_http_proxy_host", "global_http_proxy_port", "global_http_proxy_exclusion_list",
                 "global_proxy_pac_url")
        pold = {k: a.setting("global", k) for k in pkeys}
        # our own fix leaves http_proxy at ":0", so skip unset values and ":0" and look at the next key
        unset = (None, "", ":0", "null")
        proxy = None
        if pold["http_proxy"] not in unset:
            proxy = pold["http_proxy"]
        elif pold["global_http_proxy_host"] not in unset:
            port = pold["global_http_proxy_port"]
            proxy = pold["global_http_proxy_host"] + (f":{port}" if port not in unset else "")
        elif pold["global_proxy_pac_url"] not in unset:
            proxy = pold["global_proxy_pac_url"]
        what = (f"Web traffic is sent through whatever proxy the set-up file at '{proxy}' picks"
                if proxy and proxy == pold["global_proxy_pac_url"] else f"All web traffic is sent through a proxy at '{proxy}'")
        # the PAC key is only touched when it was set (deleting an unset key changes nothing)
        fkeys = [k for k in pkeys if k != "global_proxy_pac_url" or pold[k] is not None]
        if proxy:
            hit = self.ioc_domain(re.sub(r"^[a-z]+://", "", proxy, flags=re.I).split("/")[0].split(":")[0])
            self.add("Internet proxy", "bad",
                     f"{what}. Unless your work set this up, "
                     "someone may be reading your traffic." + (f" It matches known {hit} infrastructure." if hit else ""),
                     fixes=[Fix("Remove the proxy",
                                # delete first: putting ":0" when it already holds ":0" changes nothing, so
                                # Android would not notice and a proxy from the keys below would stay live
                                ["settings delete global http_proxy", "settings put global http_proxy :0"] +
                                [f"settings delete global {k}" for k in fkeys[1:]],
                                # undo puts back each exact old value (or deletes it again if it wasn't set)
                                [f"settings put global {k} {sh_quote(pold[k])}" if pold[k] is not None
                                 else f"settings delete global {k}" for k in fkeys], False)], known=bool(hit))
        else:
            self.add("Internet proxy", "ok", "No proxy is redirecting your traffic.")

        # 17 Private DNS
        mode, host = a.setting("global", "private_dns_mode"), a.setting("global", "private_dns_specifier")
        if mode == "hostname" and host:
            hit = self.ioc_domain(host)
            self.add("Private DNS", "bad" if hit else "info",
                     f"Website lookups go through '{host}'." +
                     (f" That server is listed as {hit} infrastructure!" if hit else
                      " That's fine if you chose it (e.g. dns.google, one.one.one.one); otherwise set "
                      "Private DNS back to Automatic."), known=bool(hit))
        else:
            self.add("Private DNS", "ok", f"Mode: {mode or 'automatic'}.")

        # 18 VPN
        vpn = a.setting("secure", "always_on_vpn_app")
        tun = re.findall(r"^\d+:\s*(tun\d+|ppp\d+)", a.sh("ip link"), re.M)
        if vpn or tun:
            self.add("VPN", "warn",
                     "A VPN is active or set to always on. If you don't use a VPN app, an unknown app may be "
                     "routing your traffic.", [f"always-on VPN app: {vpn}", f"tunnels: {', '.join(tun)}"])
        else:
            self.add("VPN", "ok", "No VPN app is running.")

        # 19 Hosts file
        hosts = [l for l in a.sh("cat /system/etc/hosts").splitlines()
                 if l.strip() and not l.startswith("#") and not re.search(r"\blocalhost\b|ip6-", l)]
        self.add("Hosts file", "bad" if hosts else "ok",
                 "The system's address book was changed to redirect websites." if hosts
                 else "The system's website address book is untouched.", hosts[:20])

        # 20/21 Network connections and listening ports
        listen, remote = self.netstat()
        if listen is None:
            self.add("Apps waiting for incoming connections", "skip", "This Android version hides this information.")
            self.add("Active internet connections", "skip", "This Android version hides this information.")
        else:
            odd = [x for x in listen if x.split(" on port ")[0] in self.third or x.startswith("uid ")]
            self.add("Apps waiting for incoming connections", "warn" if odd else "ok",
                     "Some apps accept connections from outside, which remote-control tools do." if odd
                     else "No unusual app is accepting incoming connections.", odd[:20])
            self.add("Active internet connections", "info",
                     f"{len(remote)} connections were open at scan time (listed for reference).", remote[:40])

        # 22 Sideloaded apps
        side = [k for k, v in self.third.items() if v["installer"] not in OFFICIAL_STORES]
        for k in side:
            self.flag(k, "installed from outside the official stores")
        self.add("Apps from outside the official stores", "warn" if side else "ok",
                 "These apps didn't come from Google Play or the Galaxy Store. Most spyware is installed "
                 "this way. Make sure you recognise every one." if side
                 else "Every downloaded app came from Google Play or the Galaxy Store.",
                 [self.label(k) for k in sorted(side)])

        # 23 Recently installed
        cutoff = (dt.datetime.now() - dt.timedelta(days=30)).strftime("%Y-%m-%d")
        recent = sorted((v["first"], k) for k, v in self.pkginfo.items() if v["first"][:10] >= cutoff)
        for _, k in recent:
            self.flag(k, "installed in the last 30 days")
        self.add("Apps installed in the last 30 days", "info" if recent else "ok",
                 "Check you installed each of these yourself." if recent else "No apps installed recently.",
                 [f"{d[:10]}  {k}" for d, k in recent])

        # 24 Device admins
        dp = a.sh("dumpsys device_policy")
        admins = set(re.findall(r"ComponentInfo\{([^/}]+)/", dp))
        # AOSP prints enabled admins as "  com.example/.AdminReceiver:" under "Enabled Device Admins (User 0, ...):"
        for sec in re.findall(r"Enabled Device Admins[^\n]*\n((?:[ \t]+\S.*\n?)*)", dp):
            admins |= set(re.findall(r"^\s+([A-Za-z0-9_.]+)/\S+:\s*$", sec, re.M))
        admins = sorted(admins)
        sus_admins = [x for x in admins if x in self.third]
        for x in sus_admins:
            self.flag(x, "is a device administrator (hard to uninstall)")
        self.add("Device administrator apps", "bad" if sus_admins else "ok",
                 "These downloaded apps have device-admin rights, which lets them lock the phone, wipe it "
                 "or stop you uninstalling them. Ransomware and stalkerware use this. Check Settings > "
                 "Security > Device admin apps." if sus_admins else
                 "Only built-in apps have device-admin rights.", [self.label(x) for x in sus_admins] or admins)

        # 25 Accessibility
        acc = a.setting("secure", "enabled_accessibility_services") or ""
        comps = [x for x in acc.split(":") if x]
        sus_acc = [x for x in comps if x.split("/")[0] in self.third]
        for x in sus_acc:
            self.flag(x.split("/")[0], "can read the screen and press buttons (accessibility)")
        # Each fix reads the list again when it runs and takes out only its own app, so turning off a second app
        # can't switch the first one back on. Its undo puts back only that app's own entries.
        acc_pkgs = list(dict.fromkeys(x.split("/")[0] for x in sus_acc))
        fixes = [Fix(f"Turn off accessibility access for {k}",
                     [f"settings put secure enabled_accessibility_services "
                      f"'{':'.join(y for y in comps if y.split('/')[0] != k) or 'null'}'"],
                     [acc_readd_cmd(y) for y in comps if y.split("/")[0] == k], False, prepare=acc_remover(k))
                 for k in acc_pkgs]
        self.add("Apps that can read your screen", "bad" if sus_acc else "ok",
                 "These apps have accessibility access: they can see everything on screen, read your "
                 "messages and tap buttons for you. This is the number one tool of Android spyware. "
                 "Keep only apps you knowingly gave it to." if sus_acc
                 else "No downloaded app can read your screen.", sus_acc, fixes=fixes)

        # 26 Notification listeners
        nl = a.setting("secure", "enabled_notification_listeners") or ""
        ncomps = [x for x in nl.split(":") if x]
        sus_nl = [x for x in ncomps if x.split("/")[0] in self.third]
        for x in sus_nl:
            self.flag(x.split("/")[0], "reads all your notifications")
        self.add("Apps that read your notifications", "warn" if sus_nl else "ok",
                 "These apps see every notification (messages, codes from your bank). Fine for a "
                 "smartwatch app; suspicious otherwise." if sus_nl else "No downloaded app reads your notifications.",
                 sus_nl, fixes=[Fix(f"Stop {x.split('/')[0]} reading notifications",
                                    [f"cmd notification disallow_listener {shlex.quote(x)}"],
                                    [f"cmd notification allow_listener {shlex.quote(x)}"], False) for x in sus_nl])

        # 27 Default SMS
        sms = self.sms_app()
        if sms in self.third and sms != "com.google.android.apps.messaging":
            self.flag(sms, "is the default SMS app")
        self.add("Default messaging app", "warn" if sms in self.third and sms not in (
            "com.google.android.apps.messaging", "org.thoughtcrime.securesms") else "ok" if sms else "skip",
                 f"Texts are handled by {sms}." if sms else "The phone didn't say which app handles your texts.")

        # 28-33 Sensitive permissions
        names = {"sms": "your text messages", "calls": "your call history", "camera": "the camera",
                 "microphone": "the microphone", "location": "your location in the background",
                 "contacts": "your contacts"}
        for key, perms in DANGEROUS.items():
            apps = sorted(k for k, v in self.pkginfo.items() if v["granted"] & set(perms))
            for k in apps:
                if key in ("sms", "calls", "location", "microphone"):
                    self.flag(k, f"can use {names[key]}")
            level = "info" if apps else "ok"
            if key in ("sms", "calls", "location") and len(apps) > 0:
                level = "warn"
            self.add(f"Apps allowed to use {names[key]}", level,
                     f"Make sure each of these really needs {names[key]}. Remove it in "
                     "Settings > Security and privacy > Permission manager." if apps else
                     f"No downloaded app can use {names[key]}.", [self.label(k) for k in apps])

        # 34 Install other apps
        inst = sorted(k for k, v in self.pkginfo.items() if v["ops"].get("REQUEST_INSTALL_PACKAGES") == "allow")
        for k in inst:
            self.flag(k, "can install other apps")
        self.add("Apps allowed to install other apps", "warn" if inst else "ok",
                 "These apps can install more apps, which is how spyware droppers work." if inst
                 else "No downloaded app can install other apps.", inst,
                 fixes=[appop_fix(f"Stop {k} installing apps", k, "REQUEST_INSTALL_PACKAGES", self.pkginfo[k]["ops"])
                        for k in inst])

        # 35 Overlay
        ov = sorted(k for k, v in self.pkginfo.items() if v["ops"].get("SYSTEM_ALERT_WINDOW") == "allow")
        for k in ov:
            self.flag(k, "can draw over other apps")
        self.add("Apps that can draw over other apps", "info" if ov else "ok",
                 "These apps can put windows on top of other apps. Banking trojans use this to show fake "
                 "login screens." if ov else "None.", ov,
                 fixes=[appop_fix(f"Stop {k} drawing over other apps", k, "SYSTEM_ALERT_WINDOW", self.pkginfo[k]["ops"])
                        for k in ov])

        # 36 Usage access
        us = sorted(k for k, v in self.pkginfo.items() if v["ops"].get("GET_USAGE_STATS") == "allow")
        for k in us:
            self.flag(k, "can see which apps you use")
        self.add("Apps that track which apps you use", "warn" if us else "ok",
                 "These apps have 'usage access': they see what you open and when." if us else "None.", us,
                 fixes=[appop_fix(f"Remove usage access from {k}", k, "GET_USAGE_STATS", self.pkginfo[k]["ops"])
                        for k in us])

        # 37 Hidden apps
        if self.launcher:
            hidden = sorted(k for k in self.third if k not in self.launcher and k not in self.disabled)
            for k in hidden:
                self.flag(k, "has no icon (hidden from the app drawer)")
            self.add("Apps with no icon", "warn" if hidden else "ok",
                     "These downloaded apps don't appear in your app drawer. Some are harmless helpers "
                     "(keyboards, plugins), but hiding the icon is a classic spyware trick." if hidden
                     else "Every downloaded app has a visible icon.", [self.label(k) for k in hidden])
        else:
            self.add("Apps with no icon", "skip", "Couldn't list the app drawer.")

        # 38 Fake system names (Samsung's own removable apps that came with the phone are not counted)
        fake = sorted(k for k in self.third if re.match(r"(com\.android\.|android\.|com\.samsung\.|"
                                                         r"com\.sec\.|com\.google\.android\.)", k)
                      and self.third[k]["installer"] not in OFFICIAL_STORES and not self.is_preload(k))
        for k in fake:
            self.flag(k, "pretends to be a system app")
        self.add("Apps disguised as system apps", "bad" if fake else "ok",
                 "These apps use system-looking names but were installed from outside the store." if fake
                 else "No app is pretending to be part of Android or Samsung.", fake)

        # 39 Suspicious names
        sname = sorted(k for k in self.third if SUSPICIOUS_WORDS.search(k))
        for k in sname:
            self.flag(k, "has a suspicious name")
        self.add("Apps with suspicious names", "warn" if sname else "ok",
                 "These app names contain words often used by monitoring apps." if sname else "None.", sname)

        # 40 Known spyware / stalkerware by app name
        self.factory_apps = {k for k in self.all_pkgs if self.is_factory_core(k)}
        hits = [(k, self.iocs["app:id"][k.lower()]) for k in self.all_pkgs
                if k.lower() in self.iocs["app:id"] and k not in self.factory_apps]
        for k, fam in hits:
            self.flag(k, f"is KNOWN spyware/stalkerware ({fam})")
        self.ioc_finding("Known spyware apps (by name)", hits,
                         "No installed app matches a known spyware or stalkerware name.")
        # 40b Monitoring apps (Echap "watchware": family locators, parental controls). Not spyware, not removed.
        wl_ids = self.iocs.get(WATCH, {}).get("app:id", {})
        wl_hash = self.iocs.get(WATCH, {}).get("file:hashes.sha256", {})
        known_ids = {k for k, _ in hits}
        watch = {}
        for k in self.all_pkgs:
            if k in known_ids:
                continue
            sha = (self.pkginfo.get(k) or {}).get("sha256")
            if k.lower() in wl_ids:
                watch[k] = wl_ids[k.lower()]
            elif sha and sha in wl_hash and sha not in self.iocs["file:hashes.sha256"]:
                watch[k] = wl_hash[sha]
            else:
                fam = self.cert_family(k, self.iocs.get(WATCH, {}))
                if fam and not self.cert_family(k, self.iocs):
                    watch[k] = fam
        for k in watch:
            self.flag(k, "is a monitoring app (can share where you are or what you do)")
        if watch:
            self.add("Monitoring apps (family locators, parental controls)", "warn",
                     "These apps can show someone where you are or what you do on the phone. That's fine if your "
                     "family agreed to it (for example a family locator you set up together). If not, someone may be "
                     "using it to watch you. " + STALKER_WARNING,
                     [f"{k}  ->  {fam} (monitoring app)" for k, fam in sorted(watch.items())])
        # TZRat (ESET, Dec 2026): its package names contain "tianzeadmin" (the name of its control panel)
        tz = sorted(k for k in self.all_pkgs if "tianzeadmin" in k.lower())
        for k in tz:
            self.flag(k, "is KNOWN malware (TZRat)")
        if tz:
            self.add("TZRat spy malware", "bad",
                     "These apps carry TZRat's name. It streams the screen to criminals, logs typing and pairs wireless "
                     "debugging with itself to take full control. Turn off Wireless debugging, tap 'Revoke USB debugging "
                     "authorizations' in Developer options, then switch the app off. " + STALKER_WARNING,
                     [f"{k}  ->  TZRat (ESET)" for k in tz], known=True)   # the switch-off fix comes from "Riskiest apps overall" (KNOWN flag)
        # GhostBroker (ESET, Dec 2026): package name reported by a third party, so "check", not "known"
        gb = sorted(k for k in self.all_pkgs if k.lower() == "com.auroraex.app")
        if gb:
            self.add("Possible GhostBroker app (fake AuroraEx trading app)", "warn",
                     "ESET found a fake AuroraEx trading app (GhostBroker) that roots the phone and streams the screen. "
                     "This package name was reported by a third party, not by ESET itself, so it may be the real app. If "
                     "you didn't install AuroraEx on purpose, remove it.", gb)

        # 41 Known spyware by file fingerprint
        if self.hash_apks:
            hh = [(k, self.iocs["file:hashes.sha256"][v["sha256"]]) for k, v in self.pkginfo.items()
                  if v["sha256"] and v["sha256"] in self.iocs["file:hashes.sha256"]]
            for k, fam in hh:
                self.flag(k, f"file fingerprint matches KNOWN spyware ({fam})")
            self.file_finding("Known spyware apps (by file fingerprint)", hh, "sha256",
                              "app files match a known spyware fingerprint.")
            # 41b Known spyware by signing certificate: catches a renamed or rebuilt spy app from the same maker
            ch = [(k, fam) for k in self.pkginfo for fam in [self.cert_family(k, self.iocs)] if fam]
            for k, fam in ch:
                self.flag(k, f"is signed by the maker of KNOWN spyware ({fam})")
            self.file_finding("Known spyware apps (by who signed them)", ch, "certs",
                              "apps are signed by a known spyware maker.")
        else:
            self.add("Known spyware apps (by file fingerprint)", "skip", "Skipped (--no-hash).")

        # 42 Known spyware processes (only names from Android spyware lists; Android's own programs never count)
        ps = a.sh("ps -A -o USER,PID,NAME")
        procs = [l.split()[-1] for l in ps.splitlines()[1:] if l.split()]
        self.procs = procs
        ph = sorted({(x, self.iocs["process:name"][x.lower()]) for x in procs if x.lower() in self.iocs["process:name"]})
        self.ioc_finding("Known spyware running right now", ph, f"None of the {len(procs)} running processes "
                         "match a known spyware name.")

        # 43 Odd processes
        # NAME has the folder cut off, so look at the full command lines too (that's where /data/local/tmp shows)
        args = a.sh("ps -A -o USER,PID,ARGS")
        odd = sorted({l.strip() for l in (ps + "\n" + args).splitlines()
                      if re.search(r"/data/local/tmp|frida(?!y)|\bsu$|magisk", l)})
        self.add("Unusual programs running", "bad" if odd else "ok",
                 "Programs are running from places normal apps never use." if odd else "Nothing unusual is running.",
                 odd[:20])

        # 44 /data/local/tmp
        tmp = [l for l in a.sh("ls -la /data/local/tmp").splitlines()
               if l and not l.startswith("total") and not re.search(r"\s\.\.?$", l)]
        fh = [l for l in tmp if l.split()[-1] in self.iocs["file:name"]]
        # named malware files (TZRat, RatHat) and the MOTT.ADB pair (only with debugging port 5555 open: generic names)
        names = {l.split()[-1] for l in tmp}
        prop5555 = "5555" in (g("service.adb.tcp.port"), g("persist.adb.tcp.port"))
        net5555 = any(x.endswith(" on port 5555") for x in (listen or []))
        port5555 = prop5555 or net5555
        if net5555 and not prop5555 and not getattr(a, "wireless", False):
            self.add("Something listens on the debugging port 5555", "warn",
                     "A program on the phone accepts connections on port 5555, the port used for debugging over the "
                     "network. Botnets like MOTT.ADB (CloudSEK) search the internet for phones open on it. Restart the "
                     "phone and scan again; if it's still there, turn off USB and Wireless debugging and tap 'Revoke "
                     "USB debugging authorizations' in Developer options.",
                     [x for x in listen if x.endswith(" on port 5555")])
        mal = [(n, TMP_FILES[n]) for n in sorted(names) if n in TMP_FILES]
        if port5555 and all(n in names for n in MOTT_FILES):
            mal += [(n, ("MOTT.ADB botnet file (CloudSEK), found together with debugging open on port 5555", "bad"))
                    for n in MOTT_FILES]
        if mal:
            worst = "bad" if any(conf == "bad" for _, (_, conf) in mal) else "warn"
            self.add("Malware files in the hidden temp folder", worst,
                     ("These file names match malware that researchers published. " if worst == "bad" else
                      "These file names have been seen with malware, but other tools could use the same name. ")
                     + "Don't delete them yet (evidence): save this report. Turn off Wireless debugging, tap 'Revoke USB "
                     "debugging authorizations' in Developer options, and restart the phone.",
                     [f"/data/local/tmp/{n}  ->  {why}" for n, (why, _) in mal], known=worst == "bad")
        self.add("Hidden temporary folder", "bad" if fh else ("warn" if tmp else "ok"),
                 ("Files there match known spyware!" if fh else
                  "There are files in the phone's hidden temp folder, where hacking tools are usually "
                  "dropped. They may also be left by other PC tools you used.") if tmp
                 else "The hidden temp folder is empty.", tmp[:20], known=bool(fh))

        # 45 APK files on storage
        apks = a.sh("find /sdcard/ -maxdepth 4 -iname '*.apk' 2>/dev/null").splitlines()
        self.add("App installer files in your storage", "warn" if apks else "ok",
                 "These installer files are sitting in your storage. If you don't know where they came "
                 "from, keep them for now (they may be evidence); save this report first." if apks else "No loose app installer files.", apks[:30])
        self.installers = check_installers(a, self.iocs, apks)
        if self.installers[1]:   # before the verdict and the report, so they say it too
            self.add(KNOWN_FILES, "bad", "These files are installers for known spyware. That doesn't mean it's installed: the "
                     "app checks above say that. " + STALKER_WARNING, self.installers[1], known=True)

        # 46 System properties from indicators
        prop_hits = [(f"{k} = {p[k]}", self.iocs["android-property:name"][k.lower()]) for k in p
                     if k.lower() in self.iocs["android-property:name"]]
        self.ioc_finding("System settings left behind by spyware", prop_hits,
                         "No system setting matches known spyware traces.")

        # 46b Files left behind by spyware (file:path indicators; only Android-style paths are tested)
        paths = sorted(x for x in self.iocs["file:path"]
                       if x.startswith(("/data/", "/sdcard/", "/storage/", "/system/", "/vendor/", "/sbin/", "/apex/"))
                       and "'" not in x)
        found = []
        for i in range(0, len(paths), 30):
            cmd = "; ".join(f"[ -e '{x}' ] && echo '{x}'" for x in paths[i:i + 30]) + "; true"
            found += [l.strip() for l in a.sh(cmd, timeout=60).splitlines() if l.strip() in paths]
        self.ioc_finding("Files left behind by spyware", [(x, self.iocs["file:path"][x]) for x in sorted(set(found))],
                         f"None of the {len(paths)} known spyware file locations exist on this phone.")

        # 46c-d Traces of spyware that deleted itself, and odd crashes
        self.run_trace_checks()

        # 47 Battery whitelist
        wl = a.sh("dumpsys deviceidle whitelist")
        bw = sorted({m for m in re.findall(r"^user,([^,]+),", wl, re.M) if m in self.third})
        for k in bw:
            self.flag(k, "is allowed to run in the background without limits")
        self.add("Apps allowed to run non-stop in the background", "info" if bw else "ok",
                 "These apps are exempt from battery saving, so they can run all the time." if bw else "None.", bw)

        # 48 Extra users / work profiles
        users = re.findall(r"UserInfo\{(\d+):([^:]*):", a.sh("pm list users"))
        extra = [f"{u} {n}" for u, n in users if u != "0"]
        self.add("Extra user accounts or work profiles", "warn" if extra else "ok",
                 "There are extra profiles on the phone. A work profile you didn't set up can hide apps." if extra
                 else "Only your own profile exists.", extra)

        # 49 Disabled security apps
        sec_pkgs = {"com.google.android.gms": "Google Play services (Play Protect)",
                    "com.android.vending": "Google Play Store",
                    "com.samsung.android.sm.devicesecurity": "Samsung device security"}
        dis = [f"{v} ({k})" for k, v in sec_pkgs.items() if k in self.disabled]
        self.add("Security apps switched off", "bad" if dis else "ok",
                 "Built-in security apps were disabled. Malware does this to stop being detected." if dis
                 else "Built-in security apps are switched on.", dis)

        # 50 Overall app risk score
        weights = {"KNOWN": 10, "monitoring app": 3, "accessibility": 3, "device administrator": 3, "no icon": 3,
                   "system app": 3, "outside the official": 2, "notifications": 2, "text messages": 2,
                   "install other apps": 2, "suspicious name": 2, "call history": 1, "microphone": 1,
                   "location": 1, "draw over": 1, "which apps": 1, "background": 1, "30 days": 1}
        scored = []
        for pkg, reasons in self.app_flags.items():
            s = sum(w for r in set(reasons) for k, w in weights.items() if k in r)
            scored.append((s, pkg, sorted(set(reasons))))
        scored.sort(reverse=True)
        high = [x for x in scored if x[0] >= 7]
        # red only for known spyware/malware or an app from outside the official stores; otherwise "check"
        serious = any(any("KNOWN" in r for r in self.app_flags[pkg]) or
                      (pkg in self.third and self.third[pkg].get("installer") not in OFFICIAL_STORES)
                      for _, pkg, _ in high)
        fixes = []
        for s, pkg, _ in high:
            known = any("KNOWN" in r for r in self.app_flags[pkg])
            fixes.append(Fix(f"Switch off (disable) {pkg}", [f"pm disable-user --user 0 {pkg}"],
                             [f"pm enable {pkg}"], False,
                             warning=STALKER_WARNING if known or pkg in watch else None,
                             pkg=pkg if known else None, app=pkg))   # monitoring apps never get pkg: never auto-removed
        self.add("Riskiest apps overall", ("bad" if serious else "warn") if high else ("info" if scored else "ok"),
                 "These apps combine several warning signs. Look at each one: if you don't recognise it "
                 "or didn't install it, it should go." if high else
                 "No app combines enough warning signs to look dangerous.",
                 [f"risk {s:>2}  {pkg}: " + "; ".join(r) for s, pkg, r in scored[:15]], fixes=fixes)

    # ---------- "is someone watching my screen or getting my texts and calls?"
    REMOTE_APPS = {
        "com.teamviewer.quicksupport.market": "TeamViewer QuickSupport", "com.teamviewer.host.market": "TeamViewer Host",
        "com.teamviewer.teamviewer.market.mobile": "TeamViewer", "com.anydesk.anydeskandroid": "AnyDesk",
        "com.carriez.flutter_hbb": "RustDesk", "com.sand.airdroid": "AirDroid", "com.sand.airmirror": "AirMirror",
        "com.sand.airdroidkidp": "AirDroid Kids (monitoring)", "com.sand.airdroidbiz": "AirDroid Business",
        "com.splashtop.streamer.addon.knox": "Splashtop Streamer", "com.splashtop.sos": "Splashtop SOS",
        "com.zoho.assist.agent": "Zoho Assist", "com.logmein.rescuemobile": "LogMeIn Rescue",
        "com.bomgar.thinclient.android": "BeyondTrust Support", "com.apowersoft.mirror": "ApowerMirror",
        "com.koushikdutta.vysor": "Vysor", "com.rsupport.mobizen.sec": "Mobizen Mirroring", "com.realvnc.server": "VNC Server"}
    TEXT_COPY_APPS = {
        "com.microsoft.appmanager": "Link to Windows / Phone Link", "org.kde.kdeconnect_tp": "KDE Connect",
        "com.pushbullet.android": "Pushbullet", "com.joaomgcd.join": "Join",
        "com.samsung.android.mdecservice": "Samsung Call & text on other devices"}

    def run_watch_checks(self):
        a = self.adb
        on = self.all_pkgs - self.disabled

        # 51 Screen being recorded or mirrored right now
        mp = a.sh("dumpsys media_projection")
        active = set()
        # Android prints the capturing app on its own line: "(com.evil.spy, uid=10234): TYPE_SCREEN_CAPTURE"
        for m in re.finditer(r"^\s*\(([A-Za-z0-9_.]+), uid=\d+\)", mp, re.M):
            if m.group(1) not in ("android", "com.android.systemui"):
                active.add(m.group(1))
        for line in mp.splitlines():
            if "projection" in line.lower() and "null" not in line.lower():
                for pk in re.findall(r"\b([a-z][a-z0-9_]*(?:\.[a-z0-9_]+){1,})\b", line):
                    if pk not in ("android", "com.android.systemui") and not pk.startswith("android.media"):
                        active.add(pk)
        self.add("Screen being recorded or mirrored right now", "bad" if active else "ok",
                 "An app is capturing your screen this second. If you didn't start a screen recording, cast or share, "
                 "someone may be watching. Turn off Wi-Fi and mobile data, save this report, and read the safety note before "
                 "removing anything (the app may be evidence)." if active else
                 "No screen recording or mirroring was seen at the moment of the scan.", sorted(active))

        # 52 Remote-control / screen-sharing apps
        rem = [f"{v} ({k})" for k, v in self.REMOTE_APPS.items() if k in on]
        self.add("Apps that let someone view or control the screen", "warn" if rem else "ok",
                 "With these, someone on another device can watch and often control your screen. Remove any you didn't "
                 "set up yourself." if rem else "No remote-control or screen-mirroring apps installed.", rem,
                 fixes=[Fix(f"Switch off (disable) {k}", [f"pm disable-user --user 0 {k}"], [f"pm enable {k}"], False,
                            app=k) for k in self.REMOTE_APPS if k in on])

        # 53 Texts and calls copied to another device
        tc = [f"{v} ({k})" for k, v in self.TEXT_COPY_APPS.items() if k in on]
        comp = [l.strip() for l in a.sh("dumpsys companiondevice").splitlines()
                if "association" in l.lower() and ("package" in l.lower() or "display" in l.lower())]
        self.add("Texts and calls copied to another device", "warn" if comp else ("info" if tc else "ok"),
                 ("Your phone is linked to these devices. Each can receive notifications, and some can receive texts "
                  "and calls. Remove any you don't recognize in Settings > Connected devices." if comp else
                  "These apps can copy texts and calls to a computer. Fine if you linked your own. Open each one and "
                  "remove devices you don't recognize." if tc else
                  "No linked companion devices and no text-copying apps found.") +
                 " Also check Google Messages > Device pairing and WhatsApp > Linked devices; those can't be seen over USB.",
                 comp[:20] + tc)

        # 54 Accounts signed in on the phone
        accts = sorted(set(re.findall(r"Account \{name=([^,]+), type=([^}]+)\}", a.sh("dumpsys account"))))
        google = [n for n, t in accts if t == "com.google"]
        self.add("Accounts signed in on this phone", "warn" if len(google) > 1 else ("info" if accts else "skip"),
                 (f"{len(google)} Google accounts are signed in. Make sure every one is yours; someone else's account here "
                  "can sync your photos, location and contacts to them." if len(google) > 1 else
                  "Make sure you recognize every account below."),
                 [f"{n}  ({t})" for n, t in accts[:30]])

        # 55 Bluetooth pairings
        bt = a.sh("dumpsys bluetooth_manager")
        m = re.search(r"Bonded devices:\n((?:[ \t]+\S.*\n?)+)", bt)
        bonded = [l.strip() for l in m.group(1).splitlines()] if m else []
        if not bonded and "Bonded devices:" not in bt:
            self.add("Bluetooth devices paired with this phone", "skip",
                     "Couldn't list them (Bluetooth is probably off). Turn Bluetooth on and scan again to check.")
        else:
            self.add("Bluetooth devices paired with this phone", "info" if bonded else "ok",
                     "Paired devices can connect without asking. Remove any you don't recognize in Settings > Connections > "
                     "Bluetooth." if bonded else "No paired Bluetooth devices.", bonded[:30])

        # 56 Call forwarding and the SIM-swap warning sign
        reg = a.sh("dumpsys telephony.registry")
        fwd = re.search(r"mCallForwarding=true", reg) is not None
        airplane = a.setting("global", "airplane_mode_on") == "1"
        simst = getattr(self, "props", {}).get("gsm.sim.state", "")
        sim_in = not simst or re.search(r"LOADED|READY", simst) is not None
        nosvc = (not airplane) and sim_in and self.sim_no_service(reg)
        self.add("Call forwarding", "bad" if fwd else "ok",
                 "Calls are being forwarded to another number. If you didn't do this, someone may be getting your calls and "
                 "voice codes. On the phone, dial *#21# to see the number and ##21# to switch it off." if fwd else
                 "Calls aren't being forwarded.")
        if airplane or not sim_in:
            self.add("SIM swap warning sign", "skip",
                     "Couldn't check: airplane mode is on." if airplane else
                     "Couldn't check: no SIM card is in (or it isn't ready).")
        else:
            self.add("SIM swap warning sign", "warn" if nosvc else "ok",
                     "The SIM is in but there's no service. If it lasts where you normally have signal, your number may "
                     "have been moved to someone else's SIM. Call your carrier from another phone now, then change your "
                     "email and bank passwords." if nosvc else
                     "The phone has mobile service, so no sign of a SIM swap right now.")

        # 57 SIMs and eSIMs
        isub = a.sh("dumpsys isub")
        lines = sim_records(isub)
        carriers = sorted({n for n, _, _ in lines if n})
        esim = sum(1 for _, _, e in lines if e)
        self.add("SIM cards and eSIMs", "info" if (esim or carriers) else "skip",
                 (f"{esim} eSIM profile(s) found. " if esim else "") + "Make sure every line below is yours. A SIM or eSIM "
                 "someone else added can get texts meant for a number. Also lock your SIM with a PIN and turn on your "
                 "carrier's number lock: the phone app's \"SIM & number lock\" walks you through it.",
                 [f"carrier: {c_.strip()}" for c_ in carriers[:10]])


    # ---------- helpers
    def is_factory_core(self, pkg):
        """Morpheus spyware calls itself com.android.core; some phones ship an app of their own with that name. Same rule as
        the phone app: a built-in app signed with the phone maker's own key isn't the spyware. Unsure = not skipped."""
        if pkg.lower() not in ("com.android.core", "com.android.cored", "com.android.corew") or pkg in self.third:
            return False
        try:
            maker = apk_certs(PhoneFile(self.adb, "/system/framework/framework-res.apk"))
            path = self.adb.sh(f"pm path {pkg}").splitlines()[0].replace("package:", "")
            return bool(maker & apk_certs(PhoneFile(self.adb, path)))
        except Exception:
            return False

    PRELOAD_DIRS = ("/product/", "/vendor/", "/preload/", "/system/", "/system_ext/", "/prism/", "/optics/",
                    "/odm/", "/oem/", "/carrier/", "/apex/", "/hidden/", "/data/preload/")

    def is_preload(self, pkg):
        """True for apps that came with the phone: their file sits on a factory partition, or it's a Samsung
        package with no installer that was there from the phone's first start (removable Samsung preloads)."""
        path = getattr(self, "apk_paths", {}).get(pkg) or (self.pkginfo.get(pkg, {}).get("path") or "")
        if path.startswith(self.PRELOAD_DIRS):
            return True
        if pkg.startswith(("com.samsung.", "com.sec.")):
            return self.signed_like_samsung_system(pkg)
        return False

    def signed_like_samsung_system(self, pkg):
        """A Samsung-named app outside the factory folders counts as Samsung's only if it's signed with the same key
        as a real Samsung system app (com.samsung.android.app.galaxyfinder, ...): a name is free to fake, a key isn't."""
        def cert(p):
            out = self.adb.sh(f"dumpsys package {p}", timeout=60)
            m = re.search(r"signatures=PackageSignatures\{[^}]*\[([0-9a-f, ]+)\]", out) or re.search(r"Signatures: \[([0-9a-f, ]+)\]", out)
            return m.group(1).strip() if m else None
        if not hasattr(self, "_samsung_keys"):
            self._samsung_keys = set()
            for ref in ("com.samsung.android.app.galaxyfinder", "com.sec.android.app.launcher", "com.samsung.android.dialer",
                        "com.sec.android.app.myfiles"):
                k = cert(ref)
                if k:
                    self._samsung_keys.add(k)
        mine = cert(pkg)
        return bool(mine and mine in self._samsung_keys)

    @staticmethod
    def sim_no_service(reg):
        """SIM-swap sign: a SIM is in, but NO slot has service. On dual-SIM phones an empty or unused slot always
        says 'out of service', so one slot without service is normal as long as another slot has it."""
        parts = re.split(r"Phone Id=\d+", reg)
        parts = [x for x in parts if "mServiceState" in x] or ([reg] if "mServiceState" in reg else [])
        if not parts:
            return False
        in_service, active = False, False
        for x in parts:
            st = re.search(r"mServiceState=.*", x)
            st = st.group(0) if st else x
            if re.search(r"(?:mVoiceRegState|mVoiceRegistrationState|mDataRegState|mDataRegistrationState)=0"
                         r"|\bIN_SERVICE\b", st):
                in_service = True
            # a slot counts only if it has an active subscription (a real SIM / eSIM line)
            sub = re.search(r"(?:mSubId|subId)=(-?\d+)", x)
            if (sub is None or int(sub.group(1)) >= 0) and not re.search(r"\bPOWER_OFF\b", st):
                active = True
        return active and not in_service

    # ---------- traces of spyware that already removed itself
    TRACE_SOURCES = (
        ("dumpsys batterystats --history", "battery history"),
        ("dumpsys usagestats", "app usage history"),
        ("pm list packages -u", "apps removed but with data kept"),
        ("dumpsys appops", "permission-use history"),
        ("dumpsys dropbox --print", "system crash and event log"),
    )
    CRASH_WATCH = ("mediaserver", "media.codec", "com.whatsapp", "libimagecodec.quram.so", "com.samsung.ipservice")
    PKG_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+")

    def run_trace_checks(self):
        """Spyware like Pegasus deletes itself, but Android's own history keeps its name for a while.
        Read-only: only dumpsys / pm list, each with a time limit; a failed command is just skipped."""
        a = self.adb
        ids = self.iocs.get("app:id", {})
        system = set(re.findall(r"package:(\S+)", a.packages("-s")))
        seen, dropbox, read = {}, "", []
        for cmd, where in self.TRACE_SOURCES:
            try:
                out = a.sh(cmd, timeout=240)
            except Exception:
                out = ""
            if not out or out == "timeout":
                continue
            read.append(where)
            if cmd.startswith("dumpsys dropbox"):
                dropbox = out
            if cmd.startswith("pm list packages -u"):   # only apps removed with data kept, not the installed ones
                out = "\n".join(l for l in out.splitlines() if l.replace("package:", "").strip() not in self.all_pkgs)
            installed = {x.lower() for x in self.all_pkgs}
            for t in set(self.PKG_TOKEN.findall(out)):
                k = t.lower()
                if k in ids and t not in system and k not in installed:   # installed spyware is already reported by the app check
                    seen.setdefault(k, set()).add(where)
        hits = []
        for k in sorted(seen):
            state = "NOT installed now (it may have deleted itself, or been removed; its data can still be on the phone)"
            hits.append((f"{k}: {state}; seen in {', '.join(sorted(seen[k]))}", ids[k]))
        if not ids:
            self.add("Traces of spyware that deleted itself", "skip", "No spyware indicator lists could be loaded (no internet?).")
        elif hits:
            self.add("Traces of spyware that deleted itself", "bad",
                     "Android's own history mentions known spyware or stalkerware, even if it's gone now. Don't reset "
                     "the phone yet: these records are evidence. Save this report and contact Amnesty Security Lab "
                     "(securitylab.amnesty.org) or Access Now's free helpline (accessnow.org/help). " + STALKER_WARNING,
                     [f"{k}  ->  {fam}" for k, fam in hits], known=True)
        elif read and not full_lists(self.iocs):
            self.partial("Traces of spyware that deleted itself",
                         f"Searched the {', '.join(read)} for {len(ids):,} built-in spyware app names only.")
        elif read:
            self.add("Traces of spyware that deleted itself", "ok",
                     f"Searched the {', '.join(read)} for {len(ids):,} known spyware app names. No match.")
        else:
            self.add("Traces of spyware that deleted itself", "skip", "Android didn't share its history logs this time.")

        # native crashes in the parts that zero-click attacks go through (images, media, messaging)
        crashes = []
        entry = None
        for line in dropbox.splitlines():
            m = re.match(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+(\S+)", line)
            if m:
                entry = (m.group(1), m.group(2)) if re.search(r"native_crash|TOMBSTONE", m.group(2), re.I) else None
                continue
            if entry and re.search(r"^(Process|Cmdline|Build|ABI|pid):|#\d+\s+pc\s", line.strip()) is None:
                continue   # library lists name every loaded library: only the crashed process and stack frames count
            if entry:
                for w in self.CRASH_WATCH:
                    if w in line:
                        item = f"{entry[0]} {entry[1]}: {w}"
                        if item not in crashes:
                            crashes.append(item)
        if crashes:
            self.add("Crashes in media or messaging parts", "info",
                     "These parts of Android crashed. Usually it's just a bug, but zero-click attacks (like the ones "
                     "sent through images or WhatsApp) sometimes leave crashes like these. Worth a closer look: keep "
                     "this report, and mention it if you contact a helpline.", crashes[:40])

    def ioc_domain(self, host):
        host = host.lower().strip(".")
        parts = host.split(".")
        for i in range(len(parts) - 1):
            d = ".".join(parts[i:])
            if d in self.iocs["domain-name:value"]:
                return self.iocs["domain-name:value"][d]
        return None

    def sms_app(self):
        """The app that handles texts. Android 10+ keeps it as a "role"; the old setting is no longer updated there."""
        m = re.match(r"\s*([A-Za-z][\w.]*\.\w+)\s*$", self.adb.sh("cmd role get-role-holders --user 0 android.app.role.SMS"))
        if not m or m.group(1) not in self.all_pkgs:   # before Android 14 that command doesn't exist
            m = re.search(r"name=android\.app\.role\.SMS\s[^{}]*?holders=\[?\s*([\w.]+)", self.adb.sh("dumpsys role"))
        if m and m.group(1) in self.all_pkgs:
            return m.group(1)
        sdk = self.props.get("ro.build.version.sdk", "")
        return self.adb.setting("secure", "sms_default_application") if sdk.isdigit() and int(sdk) < 29 else None

    def partial(self, title, what):
        """A list-based check found nothing, but not every list could be used."""
        f = self.add(title, "warn", f"No match, but {PARTIAL_LISTS}. {what}")
        f.lists_missing = True
        return f

    def cert_family(self, pkg, iocs):
        """The spyware family whose maker signed this app, or None."""
        for s1, s256 in sorted((self.pkginfo.get(pkg) or {}).get("certs") or ()):
            fam = iocs.get("app:cert.sha1", {}).get(s1) or iocs.get("app:cert.sha256", {}).get(s256)
            if fam:
                return fam
        return None

    def file_finding(self, title, hits, key, clean):
        """Like ioc_finding, for checks that read each app's file: apps that couldn't be read are named, never "OK"."""
        missing = sorted(k for k, v in self.pkginfo.items() if not v[key])
        read = len(self.pkginfo) - len(missing)
        if read or hits or not missing:
            self.ioc_finding(title, hits, f"None of the {read} {clean}")
        if missing:
            f = self.add(title + ": some apps couldn't be read", "warn",
                         "The phone didn't let Pegasaurus read these apps' files, so this can't say they're clean. Unlock "
                         "the phone, restart it and scan again.", missing)
            f.unread = True

    def ioc_finding(self, title, hits, clean):
        if hits:   # a match from the built-in list counts just the same
            self.add(title, "bad", "MATCH WITH KNOWN SPYWARE. " + STALKER_WARNING,
                     [f"{k}  ->  {fam}" for k, fam in hits], known=True)
        elif not have_lists(self.iocs):
            self.add(title, "skip", "No spyware indicator lists could be loaded (no internet?).")
        elif not full_lists(self.iocs):
            self.partial(title, "So this can't say there's no known spyware here.")
        else:
            self.add(title, "ok", clean)

    def netstat(self):
        listen, remote = [], []
        raw = self.adb.sh("cat /proc/net/tcp /proc/net/tcp6 2>/dev/null")
        rows = [l.split() for l in raw.splitlines() if re.match(r"\s*\d+:", l)]
        if not rows:
            return None, None
        for r in rows:
            try:
                lip, lport = r[1].rsplit(":", 1)
                rip, rport = r[2].rsplit(":", 1)
                state, uid = r[3], r[7]
                # uids under 10000 belong to Android itself (a shared system uid can map to any built-in package)
                owner = uid_owner(uid, self.uid2pkg)
            except (IndexError, ValueError):
                continue
            if state == "0A" and lip.upper() in ("0100007F", "0" * 24 + "01000000", "0" * 16 + "FFFF00000100007F"):
                continue   # only reachable from inside the phone itself
            if state == "0A":
                listen.append(f"{owner} on port {int(lport, 16)}")
            elif state == "01":
                remote.append(f"{owner} -> {hex_ip(rip)}:{int(rport, 16)}")
        return sorted(set(listen)), sorted(set(remote))


def hex_ip(h):
    try:
        if len(h) == 8:
            return ".".join(str(int(h[i:i + 2], 16)) for i in (6, 4, 2, 0))
        if h.startswith("0000000000000000FFFF0000"):
            return hex_ip(h[24:])
        return "ipv6:" + h
    except ValueError:
        return h


STALKER_WARNING = (
    "Before removing it, think about your safety: if someone you know installed it, removing it can alert "
    "them. Keep a copy of this report as evidence. Free, confidential help: stopstalkerware.org (lists "
    "support services by country).")


# ------------------------------------------------------------------ report --

ORDER = {"bad": 0, "warn": 1, "info": 2, "ok": 3, "skip": 4}
SYSTEM_TITLES = ("Rooting", "Verified boot", "Bootloader locked", "System protection (SELinux)",
                 "Official system build", "Samsung Knox tamper fuse")


def verdict(findings):
    known = [f for f in findings if f.status == "bad" and getattr(f, "known", False)]
    bad = [f for f in findings if f.status == "bad"]
    unread = any(getattr(f, "unread", False) for f in findings)
    partial = unread or any(getattr(f, "lists_missing", False) for f in findings)
    warn = [f for f in findings if f.status == "warn" and not getattr(f, "lists_missing", False)]
    if known:
        return "bad", "Known spyware or malware was FOUND on this phone. See the items marked !! below."
    if partial:
        # some lists are missing: never say plainly that no known spyware was found
        lead = ("Pegasaurus couldn't fully check for known spyware: not every spyware list could be downloaded. "
                "The lists it did have showed no match. Check the internet and run again.")
        if unread:
            lead = ("Pegasaurus couldn't fully check for known spyware: the phone didn't answer some of the checks. What it "
                    "did answer showed no match. Restart the phone and scan again.")
        if any(f.title in SYSTEM_TITLES and f.status == "bad" for f in bad):
            return "bad", (lead + " The phone's system has also been modified. That can't be checked from outside: "
                           "treat the phone as untrusted and consider a factory reset.")
        if bad:
            return "warn", lead + (f" Also, {len(bad)} serious problem(s) and {len(warn)} other thing(s) worth "
                                   "checking are listed below.")
        return "warn", lead + (f" {len(warn)} other thing(s) are worth a look." if warn else
                               " No other warning signs were seen.")
    if any(f.title in SYSTEM_TITLES and f.status == "bad" for f in bad):
        return "bad", ("No known spyware matched, but the phone's system has been modified. That can't be "
                       "checked from outside: treat the phone as untrusted and consider a factory reset.")
    if bad:
        return "warn", (f"No known spyware was found. {len(bad)} serious problem(s) and {len(warn)} thing(s) "
                        "worth checking are listed below.")
    if warn:
        return "ok", (f"No known spyware was found and nothing looks seriously wrong. {len(warn)} thing(s) "
                      "are worth a look.")
    return "ok", "No known spyware was found and no warning signs were seen."


def write_reports(scanner, outdir, meta):
    outdir.mkdir(parents=True, exist_ok=True)
    fs = scanner.findings
    v_status, v_text = verdict(fs)
    lines = [f"PEGASAURUS {VERSION} REPORT", "=" * 60]
    lines += [f"{k}: {val}" for k, val in meta.items()]
    lines += ["", "VERDICT: " + v_text, "",
              "Note: no tool can prove a phone is 100% clean. This checks for known spyware and the",
              "settings and permissions spyware needs. Brand-new spyware may not be on any list yet.", ""]
    for f in sorted(fs, key=lambda f: (ORDER[f.status], f.num)):
        lines.append(f"[{f.status.upper():4}] {f.num:2}. {f.title}")
        lines.append(f"        {f.plain}")
        for d in f.details:
            lines.append(f"          - {d}")
        lines.append("")
    (outdir / "report.txt").write_text("\n".join(lines), "utf-8")

    col = {"bad": "#c62828", "warn": "#ef6c00", "info": "#1565c0", "ok": "#2e7d32", "skip": "#757575"}
    lab = {"bad": "Problem", "warn": "Check", "info": "Info", "ok": "OK", "skip": "Skipped"}
    rows = []
    for f in sorted(fs, key=lambda f: (ORDER[f.status], f.num)):
        det = "".join(f"<li>{html.escape(d)}</li>" for d in f.details)
        rows.append(
            f"<div class='f'><span class='b' style='background:{col[f.status]}'>{lab[f.status]}</span>"
            f"<b>{f.num}. {html.escape(f.title)}</b><p>{html.escape(f.plain)}</p>"
            + (f"<details><summary>{len(f.details)} item(s)</summary><ul>{det}</ul></details>" if det else "")
            + "</div>")
    counts = " · ".join(f"{sum(1 for f in fs if f.status == s)} {lab[s]}" for s in ORDER)
    meta_html = "".join(f"<div><span>{html.escape(k)}</span> {html.escape(str(val))}</div>" for k, val in meta.items())
    page = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Pegasaurus report</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:820px;margin:2em auto;padding:0 1em;color:#222}}
.v{{padding:1em 1.2em;border-radius:10px;color:#fff;font-size:1.15em;background:{col[v_status]}}}
.m{{color:#555;font-size:.9em;margin:1em 0}} .m span{{color:#999;display:inline-block;min-width:11em}}
.f{{border-bottom:1px solid #eee;padding:.8em 0}} .f p{{margin:.3em 0}}
.b{{color:#fff;border-radius:4px;padding:1px 8px;font-size:.8em;margin-right:.6em}}
ul{{font:13px/1.5 ui-monospace,monospace;color:#444}} summary{{cursor:pointer;color:#555;font-size:.9em}}</style>
</head><body><h1>Pegasaurus report</h1><div class="v">{html.escape(v_text)}</div>
<div class="m">{meta_html}<div><span>Results</span> {counts}</div></div>
<p style="color:#666;font-size:.9em">No tool can prove a phone is 100% clean. Pegasaurus checks for known
spyware and for the settings and permissions spyware needs. Brand-new spyware may not be on any list yet.</p>
{''.join(rows)}</body></html>"""
    (outdir / "report.html").write_text(page, "utf-8")
    with open(outdir / "raw-adb-output.txt", "w", encoding="utf-8") as fh:
        for cmd, out in scanner.adb.log:
            fh.write(f"\n### adb {cmd}\n{out}")
    return v_status, v_text


PC_ACTION = "com.okie.pegasaurus.PC_RESULT"
PC_RECEIVER = "com.okie.pegasaurus/.PcImport"
CHUNK = 24000          # characters of base64 per broadcast (Windows refuses command lines over 32,767 characters)
MAX_FINDINGS = 150


def push_results_to_phone(scanner, outdir, v_status, v_text):
    """Hand a short summary to the Pegasaurus app ("Phone + PC" mode). It's sent straight to the app with a
    broadcast that only adb or the system can send (the app's receiver needs the DUMP permission), and the app keeps
    it in its own private storage. Nothing goes to shared storage, where other apps could read or fake it."""
    import base64
    data = {"at": dt.datetime.now().strftime("%Y-%m-%d %H:%M"), "status": v_status, "verdict": v_text,
            "findings": [{"title": f.title, "status": f.status, "plain": f.plain[:1500]}
                         for f in scanner.findings if f.status in ("bad", "warn")][:MAX_FINDINGS]}
    text = json.dumps(data, indent=1)
    (outdir / "pc-scan.json").write_text(text, "utf-8")
    adb = scanner.adb
    if APP_PKG not in adb.sh(f"pm list packages --user 0 {APP_PKG}"):
        say("The Pegasaurus app isn't on the phone, so the results stay on this computer only.")
        return False
    b64 = base64.b64encode(text.encode("utf-8")).decode("ascii")
    parts = [b64[i:i + CHUNK] for i in range(0, len(b64), CHUNK)] or [""]
    sid = dt.datetime.now().strftime("%Y%m%d%H%M%S")
    for n, part in enumerate(parts):
        # -f 0x20: also deliver if the app hasn't been opened since it was installed
        out, err, rc = adb.sh_full(f"am broadcast -f 0x20 -a {PC_ACTION} -n {PC_RECEIVER} --es id {sid} "
                                   f"--ei part {n} --ei total {len(parts)} --es data '{part}'", timeout=60)
        if failed(out, err, rc) or "result=-1" not in out:
            say(c("Couldn't hand the results to the Pegasaurus app (" + ((out or err).strip().splitlines() or
                  ["no answer"])[-1] + "). Update the app, then scan again. The results are in the report folder.",
                  "33"))
            return False
    say("Results sent to the Pegasaurus app. It shows them in \"Phone + PC\" mode.")
    # An old shared copy that earlier versions left in Download/Pegasaurus/pc-scan.json is NOT touched from here: a
    # scan never deletes anything on the phone. The phone app reads that file once and deletes it itself (PcResult).
    return True


# ------------------------------------------------------------- deep scan --

DEEP_TOKEN = re.compile(rb"[A-Za-z0-9][A-Za-z0-9_\-.]{2,252}")
DEEP_PATH = re.compile(rb"/[A-Za-z0-9_\-./]{3,300}")
# A line that is just a long comma-separated list of app names is a settings list, not a trace: Google sends every
# phone lists like "SmartNotification__excluded_packages" naming hundreds of apps (mSpy and Eyezy included), and app
# manifests list apps they look for. Matching names inside such lists gave a false "spyware found" on a clean phone.
DEEP_LIST_ITEM = re.compile(rb"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\s*,")


def strip_name_lists(data):
    if data.count(b",") < 8:
        return data
    return b"\n".join(l for l in data.split(b"\n")
                      if l.count(b",") < 8 or len(DEEP_LIST_ITEM.findall(l)) < 8)


def deep_scan(scanner, outdir):
    """The forensic method used to catch Pegasus (same idea as Amnesty's MVT): pull Android's own full system
    report over USB (crash logs, process history, network and app history, system events) and match every
    name, domain, file and fingerprint in it against the known spyware traces. Nothing is broken into."""
    adb = scanner.adb
    outdir.mkdir(parents=True, exist_ok=True)
    say(c("\nDeep scan: asking Android for its full system report. This takes 2-10 minutes; leave the phone plugged in.", "1"))
    br = outdir / "bugreport.zip"
    adb.run("bugreport", str(br), timeout=1200)
    blobs, lost = [], 0
    try:
        if br.exists() and zipfile.is_zipfile(br):
            with zipfile.ZipFile(br) as z:
                for info in z.infolist():
                    if not info.file_size:
                        continue
                    try:
                        if info.file_size >= 400 * 1024 * 1024:
                            raise ValueError("too big")
                        blobs.append((info.filename, z.read(info)))
                    except Exception:   # damaged, too big or locked: the logs below cover for it
                        lost += 1
    except Exception:   # a damaged zip can fail in many ways: use the logs below instead
        blobs = []
    if blobs and not any("bugreport" in n.lower() and n.lower().endswith(".txt") for n, _ in blobs):
        lost += 1   # the main part isn't there at all
    if blobs and not lost:
        source = f"Android system report ({br.stat().st_size >> 20} MB, {len(blobs)} files)"
    else:
        say("  Part of the report couldn't be read; collecting the main system logs too..." if blobs else
            "  The full report didn't come through; collecting the main system logs instead...")
        logs = []
        for cmd in ("logcat -d -b all", "dumpsys", "dumpsys package", "dumpsys activity", "dumpsys netstats detail",
                    "dumpsys dbinfo", "ps -A -o PID,PPID,USER,NAME,ARGS", "getprop", "ls -laR /data/local/tmp",
                    "cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp"):
            logs.append((cmd, adb.sh(cmd, timeout=300).encode("utf-8", "replace")))
        source = ("readable part of the Android system report, plus the system logs and service dumps" if blobs else
                  "system logs and service dumps")
        lost = lost and not any(d.strip() for _, d in logs)   # nothing covered for the unreadable part
        blobs += logs
    tokens, names = set(), set()
    for _, data in blobs:
        data = strip_name_lists(data)
        for t in DEEP_TOKEN.findall(data):
            tokens.add(t.decode("ascii", "ignore").lower().strip("."))
        for pth in DEEP_PATH.findall(data):
            names.add(pth.rsplit(b"/", 1)[-1].decode("ascii", "ignore"))
    io = scanner.iocs
    hits, sites, mixed = [], set(), False
    for t in tokens:
        if t in io["app:id"] and len(t) > 7 and t not in {k.lower() for k in getattr(scanner, "factory_apps", ())}:   # a very short name (x.cpe) can be anything in free text
            hits.append(("app", t, io["app:id"][t]))
        if len(t) == 64 and t in io["file:hashes.sha256"]:
            hits.append(("file fingerprint", t, io["file:hashes.sha256"][t]))
        if len(t) == 64 and t in io.get("app:cert.sha256", {}):
            hits.append(("signing certificate", t, io["app:cert.sha256"][t]))
        if len(t) == 40 and t in io.get("app:cert.sha1", {}):
            hits.append(("signing certificate", t, io["app:cert.sha1"][t]))
        if "." in t:
            parts = t.split(".")
            for i in range(len(parts) - 1):
                d = ".".join(parts[i:])
                if d in io["domain-name:value"]:
                    hits.append(("server", t, io["domain-name:value"][d]))
                    if d in getattr(io, "sites", ()):
                        sites.add(hits[-1])
                        mixed = mixed or d in getattr(io, "mixed", ())
                    break
    for n in names:
        if n and n in io["file:name"]:
            hits.append(("file", n, io["file:name"][n]))
    # Process names are matched only against the real list of running programs (ps -A), never against free text:
    # words like "payload" appear in every system report.
    procs = getattr(scanner, "procs", None)
    if procs is None:
        procs = [l.split()[-1] for l in adb.sh("ps -A -o USER,PID,NAME").splitlines()[1:] if l.split()]
    for pn in set(procs):
        k = pn.lower()
        if k in io["process:name"] and k not in ANDROID_PROCESSES:
            hits.append(("running program", pn, io["process:name"][k]))
    hits = sorted(set(hits))
    pegasus = [h for h in hits if "pegasus" in str(h[2]).lower() or "nso" in str(h[2]).lower()]
    if hits and set(hits) <= sites:
        # the public lists mix a spy app maker's ordinary website with its servers, and looking one up is not an infection
        f = scanner.add("Deep scan of Android's own records", "warn",
                    ("Part of the phone's system report couldn't be read, so the deep scan isn't complete: keep the phone unlocked "
                     "and plugged in, and scan again. " if lost else "") +
                    f"Searched the {source}. The phone's records mention the website of a company that sells spy apps. "
                    "This can just mean someone looked it up in the browser. If nobody did, someone may have downloaded a spy app "
                    "from it: check the list of apps carefully. " +
                    ("The spy app itself can use this address too, so don't rule it out. " if mixed else "") + STALKER_WARNING,
                    [f"{kind}: {val}  ->  {fam}" for kind, val, fam in hits[:200]])
        if lost:
            f.unread = True
    elif hits:
        scanner.add("Deep scan of Android's own records", "bad",
                    ("PEGASUS / NSO TRACES FOUND. " if pegasus else "") +
                    f"Searched the {source} and found traces of known spyware. Keep the bugreport.zip in the report "
                    "folder as evidence and get expert help (Amnesty Security Lab: securitylab.amnesty.org, or "
                    "Access Now's free helpline: accessnow.org/help). " + STALKER_WARNING,
                    [f"{kind}: {val}  ->  {fam}" for kind, val, fam in hits[:200]], known=True)
    elif not tokens:
        scanner.add("Deep scan of Android's own records", "warn",
                    "The phone didn't hand over its system report, so the deep scan couldn't be done. Keep the phone "
                    "unlocked and plugged in, and scan again.")
    elif lost:
        f = scanner.add("Deep scan of Android's own records", "warn",
                        "Part of the phone's system report couldn't be read, so the deep scan isn't complete. What could be read "
                        "showed no match. Keep the phone unlocked and plugged in, and scan again.")
        f.unread = True
    elif not have_lists(io):
        scanner.add("Deep scan of Android's own records", "skip", "No spyware trace lists could be loaded (no internet?).")
    elif not full_lists(io):
        f = scanner.add("Deep scan of Android's own records", "warn",
                        f"Searched {len(tokens):,} names, servers and files in the {source}. No match, but "
                        f"{PARTIAL_LISTS}. The full report is saved in the report folder.")
        f.lists_missing = True
    else:
        scanner.add("Deep scan of Android's own records", "ok",
                    f"Searched {len(tokens):,} names, servers and files in the {source} against "
                    f"{sum(len(v) for k, v in io.items() if k != WATCH):,} known spyware traces. No match. "
                    "The full report is saved in the report folder if an expert ever wants to look.")
    return hits


# --------------------------------------------------------------------- fix --

def save_app_evidence(adb, pkg, outdir):
    """Before an app is switched off or removed, copy its installer file(s) and its details to the report folder.
    Spyware files are evidence; this keeps a copy on the computer. Returns the saved installer files (base.apk first),
    or [] when not every part of the app could be copied (then it is never uninstalled, only switched off)."""
    dest = outdir / "evidence" / re.sub(r"[^A-Za-z0-9_.]+", "_", pkg)
    try:
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "app-details.txt").write_text(adb.sh(f"dumpsys package {pkg}", timeout=120), "utf-8")
    except OSError as e:   # full disk, blocked folder, antivirus lock: no copy, so nothing gets uninstalled
        say(c(f"  couldn't save a copy of {pkg} ({e}).", "33"))
        return []
    paths = [l[8:].strip() for l in adb.sh(f"pm path {pkg}").splitlines() if l.startswith("package:")]
    saved = []
    for i, src in enumerate(paths):
        name = Path(src).name if Path(src).name not in {Path(x).name for x in paths[:i]} else f"{i}_{Path(src).name}"
        out, err, rc = adb.run_full("pull", src, str(dest / name), timeout=600)
        if not failed(out, err, rc) and (dest / name).exists():
            saved.append(dest / name)
    if saved and len(saved) == len(paths):
        say(f"  saved a copy of {pkg} as evidence: {dest}")
        return sorted(saved, key=lambda x: x.name != "base.apk")
    if saved:
        say(c(f"  saved only {len(saved)} of the {len(paths)} parts of {pkg} in {dest}.", "33"))
    else:
        say(c(f"  couldn't save a copy of {pkg} ({len(paths)} file(s) found).", "33"))
    return []


def apply_fixes(scanner, outdir, assume_safe=True, auto_remove=False, everything=False, uninstall=False):
    adb = scanner.adb
    undo = []
    if auto_remove:
        say(c("\nAuto-remove is ON: known spyware/stalkerware apps are switched off without asking. A copy of each "
              "is saved in the report folder first, as evidence.", "33;1"))
    pending = [(f, x) for f in scanner.findings for x in f.fixes]
    if not pending:
        say("\nNothing to fix automatically.")
    else:
        say(c("\n=== Fixing ===", "1"))
        say("Safe settings are changed on their own. Anything that affects an app asks you first.\n")
    over_wifi = getattr(adb, "wireless", False)
    try:
        _apply_pending(adb, pending, outdir, undo, over_wifi, assume_safe, auto_remove, everything, uninstall)
    finally:
        if undo:   # whatever happened, every change that was made can still be undone
            _keep_undo(outdir, undo, adb)
        else:   # planned lines only: nothing was changed, so there's nothing to undo
            try:
                (outdir / "undo-commands.txt").unlink()
            except OSError:
                pass
    _after_fixes(scanner, outdir, undo, everything, over_wifi)


def _apply_pending(adb, pending, outdir, undo, over_wifi, assume_safe, auto_remove, everything, uninstall):
    for f, fx in pending:
        if over_wifi and any("adb_wifi_enabled" in cmd or "adb_enabled" in cmd for cmd in fx.commands):
            say(f"  skipped (you're connected through it): {fx.label}")
            continue
        if auto_remove and fx.pkg:
            # Known spyware: switch it off without asking (it can be switched back on). Fully removing it only
            # happens with --uninstall, and only after a copy has been saved.
            if uninstall:
                fx.label = f"Uninstall known spyware {fx.pkg}"
                fx.commands = [f"pm uninstall -k --user 0 {fx.pkg}"]   # -k keeps its data (evidence)
                fx.undo = []   # filled in below with the exact install line, once the copy is saved
            else:
                fx.label = f"Switch off (disable) known spyware {fx.pkg}"
                fx.commands = [f"pm disable-user --user 0 {fx.pkg}"]
                fx.undo = [f"pm enable {fx.pkg}"]
            ok = True
        elif fx.warning:
            if everything:
                say(f"  skipped (needs your decision; run again with --fix to choose): {fx.label}")
                continue
            say(c(f"\n  {f.title}: {fx.label}", "33"))
            say("  " + fx.warning)
            ok = ask("  Do it anyway?")
        elif fx.safe and assume_safe:
            ok = True
        elif everything:
            ok = False  # --everything never touches non-spyware apps without asking; it skips them
        else:
            ok = ask(f"  {f.title}: {fx.label}?")
        if not ok:
            say(f"  skipped: {fx.label}")
            continue
        if fx.app:
            copies = save_app_evidence(adb, fx.app, outdir)
            if any("pm uninstall" in cmd for cmd in fx.commands):
                if not copies:
                    say(c(f"  not uninstalled (no full copy could be saved, and it's evidence): {fx.label}. Switching "
                          "it off instead.", "33"))
                    fx.commands = [f"pm disable-user --user 0 {fx.app}"]
                    fx.undo = [f"pm enable {fx.app}"]
                else:   # split apps (several .apk parts) go back with install-multiple
                    fx.undo = [("install", str(copies[0].resolve())) if len(copies) == 1 else
                               ("install-multiple",) + tuple(str(x.resolve()) for x in copies)]
        if fx.prepare:
            try:
                ready = fx.prepare(adb)
            except PhoneLost as e:
                say(c(f"  FAILED, nothing was changed by this step: {fx.label} ({e})", "31"))
                continue
            if ready is None:
                say(f"  already done, nothing to change: {fx.label}")
                fx.result = "done"
                continue
            fx.commands, fx.undo = ready
        # on disk before the change: closing the app or a power cut right after it can't lose the way back
        try:
            _write_undo(outdir, undo + list(fx.undo), adb, quiet=True)
            if fx.app and any("pm uninstall" in x for x in fx.commands) and not all(
                    Path(p).is_file() and Path(p).stat().st_size for u in fx.undo if isinstance(u, tuple) for p in u[1:]):
                say(c(f"  the saved copy of {fx.app} disappeared (antivirus?), so it's switched off instead of uninstalled.", "33"))
                fx.commands, fx.undo = [f"pm disable-user --user 0 {fx.app}"], [f"pm enable {fx.app}"]
                fx.label = f"Switch off (disable) {fx.app}"
                _write_undo(outdir, undo + list(fx.undo), adb, quiet=True)
        except OSError as e:
            say(c(f"  FAILED, nothing was changed by this step: {fx.label} (couldn't save the undo file: {flat(e)[:120]})", "31"))
            continue
        adb.lost = False   # an earlier short dropout says nothing about this step
        try:
            for i, cmd in enumerate(fx.commands):
                out, err, rc = adb.sh_full(cmd)
                if failed(out, err, rc):
                    msg = (out or err or ("no answer" if rc is None else f"exit code {rc}")).splitlines()[0]
                    if i == 0 and "pm uninstall" in cmd and fx.app and rc is not None and not getattr(adb, "lost", False):
                        # e.g. spyware that is a device admin can't be uninstalled; switch it off so it stops running
                        out2, err2, rc2 = adb.sh_full(f"pm disable-user --user 0 {fx.app}")
                        if not failed(out2, err2, rc2):
                            say(c(f"  couldn't uninstall it ({msg}), so it was switched off instead: {fx.app}", "33"))
                            undo.append(f"pm enable {fx.app}")
                        elif rc2 is None or adb.lost:
                            say(c(f"  FAILED: {fx.label} ({msg}). The phone stopped answering, so the app may or may not have "
                                  "been switched off. The undo file can put it back.", "31"))
                            undo.append(f"pm enable {fx.app}")
                        else:
                            say(c(f"  FAILED, nothing was changed: {fx.label} ({msg}). Remove its device-admin rights in "
                                  "Settings > Security > Device admin apps, then run this again.", "31"))
                    elif rc is None or getattr(adb, "lost", False):   # the phone may have done it before it went quiet
                        say(c(f"  FAILED: {fx.label} ({msg}). The phone stopped answering, so it may or may not have been "
                              "changed. The undo file can put it back.", "31"))
                        undo += fx.undo
                    elif i == 0:
                        say(c(f"  FAILED, nothing was changed by this step: {fx.label} ({msg})", "31"))
                    else:   # earlier commands did change the phone: keep their undo lines (they put back the exact old values)
                        say(c(f"  PARTLY done, then failed: {fx.label} ({msg}). The undo file can put it back.", "33"))
                        undo += fx.undo
                    break
            else:
                say(c(f"  done: {fx.label}", "32"))
                fx.result = "done"
                undo += fx.undo
        except BaseException:   # stopped halfway (Ctrl+C): the change may have gone through, so keep its way back
            undo += [x for x in fx.undo if x not in undo]
            raise


def _after_fixes(scanner, outdir, undo, everything, over_wifi):
    adb = scanner.adb
    # findings whose every fix went through, for the Windows app's result screen (report.txt was written before fixing)
    try:
        import json
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "fixed.json").write_text(json.dumps(
            [f.title for f in scanner.findings if f.fixes and all(getattr(x, "result", "") == "done" for x in f.fixes)]),
            "utf-8")
    except OSError:
        pass
    manual = [f for f in scanner.findings if f.status in ("bad", "warn") and not f.fixes]
    if manual:
        say(c("\nThese need you to do something on the phone (they can't be changed over USB):", "1"))
        for f in manual:
            say(f"  - {f.title}: {f.plain}")

    say("")
    if everything or over_wifi:
        _keep_undo(outdir, undo, adb)
        if over_wifi:
            say("Wireless debugging was left on because you're using it. Turn it off in Developer options when "
                "you're done.")
        else:
            say("USB debugging was left on so you can scan again. Turn it off in Developer options when you're done.")
        return
    if ask("Last step: turn off USB debugging now? (You'll need to turn it back on to scan again.)"):
        undo.append("(turn USB debugging back on in Settings > Developer options)")
        _keep_undo(outdir, undo, adb)
        adb.sh("settings put global development_settings_enabled 0")
        adb.sh("settings put global adb_enabled 0")
        say("USB debugging and developer options are now off.")
        return
    _keep_undo(outdir, undo, adb)


def adb_line(adb, *args):
    """A command line that runs adb from where this scan found it, on this phone (-s serial), ready to paste."""
    path = getattr(adb, "path", None) or "adb"
    # a Wi-Fi serial (ip:port) changes every time wireless debugging is turned on, so it would make the line go stale
    serial = None if getattr(adb, "wireless", False) else getattr(adb, "serial", None)
    rest = (["-s", serial] if serial else []) + list(args)
    if os.name == "nt":
        return '"' + path + '" ' + subprocess.list2cmdline(rest)
    return "'" + path.replace("'", "'\\''") + "' " + " ".join(shlex.quote(x) for x in rest)


def _undo_line(adb, x):
    return (x if isinstance(x, str) and x.startswith("(") else
            adb_line(adb, *x) if isinstance(x, tuple) else adb_line(adb, "shell", x))


def write_retry(p, text):
    """OneDrive or antivirus can hold a file for a moment on Windows: try again for a few seconds, then give up."""
    for i in range(6):
        try:
            return p.write_text(text, "utf-8")
        except OSError:
            if i == 5:
                raise
            time.sleep(0.5)


def _keep_undo(outdir, undo, adb):
    """The final undo file; if the PC won't let it be saved, the lines go on the screen instead. Never stops the run."""
    try:
        _write_undo(outdir, undo, adb)
    except OSError as e:
        say(c(f"Couldn't save the undo file ({flat(e)[:120]}). To undo, run these with the phone plugged in:", "31"))
        for x in undo:
            say("  " + _undo_line(adb, x))


def _write_undo(outdir, undo, adb=None, quiet=False):
    if undo:
        outdir.mkdir(parents=True, exist_ok=True)
        p = outdir / "undo-commands.txt"
        lines = [_undo_line(adb, x) for x in undo]
        write_retry(p, "To undo a change, copy its line into a terminal and run it, with the phone plugged in.\n"
                     "On Windows use Command Prompt (not PowerShell: it changes parts of these lines before adb sees them).\n"
                     "If more than one phone is connected, add -s and the phone's serial after adb.\n"
                     "Lines in brackets are steps you do by hand.\n\n" + "\n".join(lines) + "\n")
        if not quiet:
            say(f"How to undo each change that worked: {p}")


# ------------------------------------------------------------ phone setup --

APP_PKG = "com.okie.pegasaurus"


def setup_phone_app(args):
    """Install Pegasaurus 2.0 on the phone and grant the one permission 'Fix it for me' needs."""
    apk = Path(args.setup)
    adb_path = find_adb(args.adb)
    run_tool([adb_path, "start-server"])
    adb = ADB(adb_path, wait_for_device(adb_path, args.serial))
    if apk.exists():
        say(f"Installing {apk.name}...")
        def install(*a):
            o, e, rc = adb.run_full("install", *a, str(apk), timeout=300)
            return (o + "\n" + e).strip()   # adb prints install errors on stderr: read both
        out = install("-r")
        if "INSTALL_FAILED_UPDATE_INCOMPATIBLE" in out:
            say("The Pegasaurus already on this phone is an older version (1.0) made with a different signing key, so "
                "Android won't update it. It has to be uninstalled first. This is your own Pegasaurus app, not "
                "spyware. Its trusted-app list and checklist ticks will be reset.")
            if not getattr(args, "replace_old", False) and not ask("Uninstall the old Pegasaurus now, then install the new one?"):
                say("Nothing was changed. To do it yourself: uninstall Pegasaurus on the phone, then run this again.")
                return
            o, e, rc = adb.run_full("uninstall", APP_PKG, timeout=120)
            if failed(o, e, rc) or "Success" not in o + e:
                say(c("Couldn't uninstall the old Pegasaurus: " + ((o + e).strip().splitlines() or ["no answer"])[-1],
                      "31"))
                say("Uninstall it on the phone (hold its icon > Uninstall), then run this again.")
                return
            out = install()
        if "Success" not in out:
            say(c("Install failed: " + out.strip().splitlines()[-1] if out.strip() else "Install failed.", "31"))
            say("On the phone, allow 'Install via USB' if asked (Developer options), then try again.")
            return
        say(c("Installed.", "32"))
    elif APP_PKG not in adb.sh(f"pm list packages --user 0 {APP_PKG}"):
        say(f"{apk} not found and the app isn't on the phone. Pass the APK path: --setup path/to/Pegasaurus-2.0.apk")
        return
    out, err, rc = adb.sh_full(f"pm grant {APP_PKG} android.permission.WRITE_SECURE_SETTINGS")
    if failed(out, err, rc) or out or err:
        why = (out or err or ("no answer" if rc is None else f"exit code {rc}")).splitlines()[0]
        say(c("Couldn't turn on Fix it for me: " + why, "31"))
        return
    say(c("Fix it for me is ON. Pegasaurus can now change security settings on the phone by itself.", "32"))
    adb.sh(f"monkey -p {APP_PKG} -c android.intent.category.LAUNCHER 1")
    say("Pegasaurus is opening on the phone. When you're done, tap 'Fix it for me' on 'USB debugging is on'.")


# --------------------------------------------------------------- helpers --
# "Do it for me": helpers open and read the phone's own settings pages, then every problem becomes ONE card with
# buttons (review.json). The Windows app shows the cards; each button runs  --do CARD:BUTTON --report FOLDER.
# Every action: record what's there now -> change it -> read it back to prove it worked -> log it, with an undo.

TRUSTED = HERE / "trusted.json"
PKG_OK = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+")
PAGE_WAIT = 2.5
PAGES = {   # tried in order: the exact page first, then the nearest one every phone has
    "play_protect": ["-n com.google.android.gms/.security.settings.VerifyAppsSettingsActivity"],
    "update": ["-a android.settings.SYSTEM_UPDATE_SETTINGS", "-a android.settings.DEVICE_INFO_SETTINGS"],
    "sim": ["-a android.settings.MANAGE_ALL_SIM_PROFILES_SETTINGS", "-a android.settings.WIRELESS_SETTINGS"],
    "accounts": ["-a android.settings.SYNC_SETTINGS", "-a android.settings.SETTINGS"],
    "admins": ["-n com.android.settings/.DeviceAdminSettings", "-a android.settings.SECURITY_SETTINGS"],
    "lock": ["-a android.app.action.SET_NEW_PASSWORD", "-a android.settings.SECURITY_SETTINGS"],
    "vpn": ["-a android.settings.VPN_SETTINGS", "-a android.settings.WIRELESS_SETTINGS"],
    "users": ["-a android.settings.USER_SETTINGS", "-a android.settings.SETTINGS"],
    "linked": ["-a android.settings.BLUETOOTH_SETTINGS"],
    "forwarding": ["-a android.intent.action.DIAL -d tel:%23%2321%23"],
    "app": ["-a android.settings.APPLICATION_DETAILS_SETTINGS -d package:{}"],
    "store": ["-a android.intent.action.VIEW -d 'market://details?id={}' -p com.android.vending",
              "-a android.settings.APPLICATION_DETAILS_SETTINGS -d package:{}"],
}
# findings that only list apps: their apps are judged together, one card per app
APP_TITLES = {
    "Apps from outside the official stores", "Device administrator apps", "Apps that can read your screen",
    "Apps that read your notifications", "Apps allowed to install other apps", "Apps that track which apps you use",
    "Apps with suspicious names", "Riskiest apps overall", "Apps that let someone view or control the screen",
    "Monitoring apps (family locators, parental controls)",
} | {f"Apps allowed to use {x}" for x in ("your text messages", "your call history", "your location in the background")}
CARD_WEIGHTS = {"KNOWN": 100, "monitoring app": 10, "accessibility": 5, "device administrator": 5, "no icon": 4,
                "system app": 5, "remote control": 5, "outside the official": 3, "notifications": 3, "suspicious name": 3,
                "install other apps": 2, "text messages": 2, "call history": 2, "which apps": 2, "microphone": 1,
                "location": 1, "draw over": 1}


def open_page(adb, page, arg=""):
    """Open one of the phone's own settings pages. Opening changes nothing."""
    for how in PAGES[page]:
        out, err, rc = adb.sh_full("am start " + how.format(arg), timeout=30)
        if not failed(out, err, rc):
            return True
    return False


def screen_text(adb):
    """Every text on the phone's screen, plus the raw layout. ([], "") when it can't be read."""
    f = "/sdcard/pegasaurus-screen.xml"
    adb.sh(f"rm -f {f}; uiautomator dump {f}", timeout=40)
    xml = adb.sh(f"cat {f}; rm -f {f}", timeout=30)
    if "<hierarchy" not in xml:
        return [], ""
    seen = []
    for t in re.findall(r'(?:text|content-desc)="([^"]+)"', xml):
        t = flat(html.unescape(t))
        if t and t not in seen:
            seen.append(t)
    return seen, xml


def visit(adb, outdir, name, page, arg="", scroll=0):
    """Go to a settings page, save a screenshot and its text as evidence, and return (texts, layout)."""
    if not open_page(adb, page, arg):
        return [], ""
    time.sleep(PAGE_WAIT)
    folder = outdir / "evidence" / "settings-pages"
    texts, first = [], ""
    for i in range(scroll + 1):
        cur, xml = screen_text(adb)
        first = first or xml
        new = [t for t in cur if t not in texts]
        if i and not new:
            break
        texts += new
        try:
            folder.mkdir(parents=True, exist_ok=True)
            png = adb.raw("exec-out", "screencap", "-p")
            if png[:4] == b"\x89PNG":
                (folder / f"{name}{'-' + str(i + 1) if i else ''}.png").write_bytes(png)
        except OSError:
            pass
        if i < scroll:
            if 'package="com.android.settings"' not in xml:   # only ever scroll inside Settings itself
                break
            adb.sh("input swipe 500 1300 500 600 500")
            time.sleep(1)
    try:
        (folder / f"{name}.txt").write_text("\n".join(texts) + "\n", "utf-8")
    except OSError:
        pass
    return texts, first


def sim_records(isub):
    """[(name, slot, is_esim)] from 'dumpsys isub'. Slot -1 = a line that isn't in the phone now, only remembered."""
    parts = re.split(r"(?<![A-Za-z])id=(\d+)", isub)
    out = {}
    for sid, body in zip(parts[1::2], parts[2::2]):
        slot = re.search(r"simSlotIndex=(-?\d+)", body)
        if not slot or sid in out:
            continue
        val = lambda k: (re.search(rf"\b{k}=(.*?)(?=,?\s+\w+=|[\]}}\n]|$)", body) or [None, ""])[1].strip()
        name = val("carrierName") or val("displayName")
        out[sid] = (flat(name) if name not in ("", "null") else "", int(slot.group(1)),
                    re.search(r"isEmbedded=(?:true|1)\b", body) is not None)
    return list(out.values())


def phone_locked(adb):
    return re.search(r"KeyguardShowing=true", adb.sh("dumpsys activity activities", timeout=60)) is not None


def run_helpers(scanner, outdir, cards):
    """Read-only. Looks up by itself what the report used to ask the person to look up. Returns [(status, text)]."""
    adb, notes = scanner.adb, []
    say("\nHelpers: checking the phone's settings pages for you. Don't touch the phone for a minute...")
    # installer files in storage: the scan already compared each with the spyware fingerprints
    read, known, apks = getattr(scanner, "installers", None) or (0, [], [])
    if apks:
        if known:
            cards.append(card("files", "BAD", KNOWN_FILES, known,
                              [btn("save_files", "Save copies as evidence", "/sdcard")]))
        elif not full_lists(scanner.iocs):
            notes.append(("skip", f"{read} app installer file(s) in your storage: couldn't fully check them, the "
                                  "spyware lists weren't downloaded."))
        elif read < len(apks):
            notes.append(("skip", f"Could only read {read} of {len(apks)} app installer file(s) in your storage. No known "
                                  "spyware in those; the rest are unchecked."))
        else:
            notes.append(("ok", f"Checked all {read} app installer file(s) in your storage: no known spyware."))
    # SIMs
    sims = sim_records(adb.sh("dumpsys isub"))
    live = [s for s in sims if s[1] >= 0]
    old = len(sims) - len(live)
    if live:
        names = [f"{n or 'A line with no name'} ({'eSIM' if e else 'SIM card'}, in use now)" for n, _, e in live]
        if len(live) > 1:
            cards.append(card("sims", "WARN", "More than one phone line is active", names,
                              [btn("open", "Show me on the phone", "sim")], trust="sims:" + "|".join(sorted(names)),
                              keep="Yes, all mine"))
        else:
            notes.append(("ok", f"One phone line is active: {names[0]}."))
        if old:
            notes.append(("ok", f"{old} old SIM record(s) are remembered by the phone but not in use. That's normal "
                                "after changing SIMs."))
    adb.sh("input keyevent KEYCODE_WAKEUP")
    if phone_locked(adb):
        say("  The phone is locked, so the settings pages were skipped. Unlock it and scan again for those.")
        notes.append(("skip", "The phone was locked, so its settings pages couldn't be opened. Unlock it and scan again."))
        return notes
    say("  Play Protect...")
    _, xml = visit(adb, outdir, "play-protect", "play_protect")
    # only text that really comes from Google's own page counts, not whatever else is on the screen
    nodes = [x for x in re.findall(r"<node [^>]*>", xml)
             if re.search(r'package="com\.(?:google\.android\.gms|android\.vending)"', x)]
    texts = [flat(html.unescape(m)) for x in nodes for m in re.findall(r'(?:\btext|content-desc)="([^"]+)"', x)]
    t = " ".join(texts).lower()
    if re.search(r"play protect is (?:turned )?off|scanning is (?:turned )?off|turn on play protect", t):
        cards.append(card("play_protect", "WARN", "Play Protect is switched off",
                          ["Google's own app scanner isn't checking your apps."],
                          [btn("open", "Open it so I can turn it on", "play_protect")]))
    elif "no harmful apps found" in t:
        notes.append(("ok", "Opened Play Protect: it says no harmful apps found."))
    elif re.search(r"(?<!no )harmful apps? (?:was |were )?(?:found|detected|blocked)|\b[1-9]\d* harmful app", t):
        cards.append(card("play_protect", "BAD", "Play Protect may have found a harmful app", texts[:8],
                          [btn("open", "Show me on the phone", "play_protect")]))
    else:
        notes.append(("skip", "Couldn't read Play Protect's page."))
    if live:
        say("  SIM manager...")
        visit(adb, outdir, "sim-manager", "sim", scroll=1)
    for cd in [x for x in cards if x["kind"] == "app"][:20]:
        say(f"  App page: {cd['pkg']}")
        _, xml = visit(adb, outdir, "app-" + cd["pkg"], "app", cd["pkg"])
        for node in re.findall(r"<node [^>]*>", xml):
            if "id/entity_header_title" in node:
                m = re.search(r'\btext="([^"]+)"', node)
                if m:
                    cd["title"] = flat(html.unescape(m.group(1)))[:60]
    adb.sh("input keyevent KEYCODE_HOME")
    say("  Helpers finished.")
    return notes


def btn(act, label, arg="", confirm=""):
    return {"act": act, "label": label, "arg": arg, "confirm": confirm}


def card(cid, level, title, reasons, buttons, trust=None, keep="It's mine, keep it", kind="other", pkg=""):
    return {"id": cid, "level": level, "title": flat(title), "reasons": [flat(r) for r in reasons],
            "buttons": buttons, "trust": trust, "keep": keep, "kind": kind, "pkg": pkg, "safety": False}


def load_json(path, default):
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except (OSError, ValueError):
        return default


def phone_id(adb):
    import hashlib
    return hashlib.sha256(("peg" + (adb.sh("getprop ro.serialno").strip() or str(adb.serial))).encode()).hexdigest()[:16]


def build_cards(scanner, own_sha=None):
    """One card per app or problem that needs a person's OK, worst first. Returns (cards, covered finding titles)."""
    s, adb, cards = scanner, scanner.adb, []
    off = set(re.findall(r"package:(\S+)", adb.sh("pm list packages -d --user 0")))
    flags = {k: set(v) for k, v in s.app_flags.items()}
    for k in s.REMOTE_APPS:
        if k in s.all_pkgs:
            flags.setdefault(k, set()).add("is a remote control / screen sharing app")
    ranked = []
    for pkg, why in flags.items():
        if pkg in off or not PKG_OK.fullmatch(pkg):
            continue
        # the Pegasaurus this program just installed (same file, byte for byte)
        if pkg == APP_PKG and own_sha and (s.pkginfo.get(pkg) or {}).get("sha256") == own_sha:
            continue
        score = sum(w for k, w in CARD_WEIGHTS.items() if any(k in r for r in why))
        from_store = s.third.get(pkg, {}).get("installer") in OFFICIAL_STORES
        if score >= (5 if from_store else 3):
            ranked.append((score, pkg, why))
    for score, pkg, why in sorted(ranked, key=lambda x: (-x[0], x[1])):
        known = any("KNOWN" in r for r in why)
        watch = any("monitoring app" in r for r in why)
        bs = [btn("restrict", "Take away its powers", pkg), btn("disable", "Switch it off", pkg)]
        if any("device administrator" in r for r in why):
            bs.append(btn("open", "Open device admins", "admins"))
        bs.append(btn("open", "Show me on the phone", "app:" + pkg))
        first = (s.pkginfo.get(pkg) or {}).get("first", "")
        lasting = sorted(r for r in why if "30 days" not in r)   # a new power later on asks again
        c_ = card("app-" + pkg, "BAD" if known or (score >= 10 and not watch) else "WARN", pkg, sorted(why), bs,
                  trust=None if known else f"app:{pkg}|{first}|" + "|".join(lasting), kind="app", pkg=pkg)
        # someone may have planted it: always give the safety warning, and never include it in "all apps"
        c_["safety"] = known or watch or c_["level"] == "BAD" or any("remote control" in r for r in why)
        cards.append(c_)
    n = {f.title: f for f in s.findings if f.status in ("bad", "warn")}

    def other(title, buttons, trust=False, keep="It's mine, keep it", reasons=None):
        f = n.get(title)
        if f:
            cards.append(card(re.sub(r"\W+", "-", title.lower()), f.status.upper(), title,
                              reasons or ([f.plain] + f.details[:8]), buttons,
                              # the key holds what was found, so a DIFFERENT proxy or account asks again
                              trust=(title + ":" + f.plain + "|" + "|".join(f.details)) if trust and not f.known
                              else None, keep=keep))
    other("Security updates", [btn("open", "Open the update page", "update")])
    other("Apps with a bug used in real attacks",
          [btn("open", f"Open the update page for {name}", f"store:{pkg}") for pkg, name in getattr(s, "old_apps", [])])
    other("Screen lock", [btn("open", "Open screen lock setup", "lock")])
    other("Internet proxy", [btn("proxy_off", "Remove the proxy")], trust=True, keep="My work set this up")
    vpn = n.get("VPN")
    other("VPN", [btn("open", "Show me on the phone", "vpn")], keep="It's my VPN",
          trust=bool(vpn) and not any(d.endswith("VPN app: None") for d in vpn.details))
    other("Security apps switched off", [btn("enable_security", "Switch them back on")])
    other("Call forwarding", [btn("open", "Open the phone app with the off code (##21#), I'll press call", "forwarding")])
    other("Accounts signed in on this phone", [btn("open", "One isn't mine: open accounts", "accounts")], trust=True,
          keep="Yes, all mine")
    other("Extra user accounts or work profiles", [btn("open", "Show me on the phone", "users")], trust=True)
    other("Texts and calls copied to another device", [btn("open", "Show me on the phone", "linked")], trust=True,
          keep="They're my devices")
    other("Hidden temporary folder", [btn("save_files", "Save copies as evidence", "/data/local/tmp")])
    other("Malware files in the hidden temp folder", [btn("save_files", "Save copies as evidence", "/data/local/tmp")])
    wd = n.get("Wireless debugging")
    if wd and any(re.search(r"tcp port=[1-9]", d) for d in wd.details):
        other("Wireless debugging", [btn("reboot", "Restart the phone for me",
                                         confirm="This restarts the phone now. Continue?")])
    # an app list is only folded away when every app on it was judged above
    judged = all(PKG_OK.fullmatch(k) for k in flags)
    covered = [f.title for f in s.findings if not f.known and f.status in ("bad", "warn") and
               ((f.title in APP_TITLES and judged) or f.title == "App installer files in your storage")]
    return cards, covered


def write_review(scanner, outdir, args):
    own = None
    try:
        import hashlib
        if args.setup and Path(args.setup).exists():
            own = hashlib.sha256(Path(args.setup).read_bytes()).hexdigest()
    except OSError:
        pass
    cards, covered = build_cards(scanner, own)
    pid = getattr(scanner, "phone", None) or phone_id(scanner.adb)
    mine = set(load_json(TRUSTED, {}).get(pid, []))
    kept = [x for x in cards if x["trust"] and x["trust"] in mine]
    cards = [x for x in cards if x not in kept]
    # settings that were just fixed need no card. Never judged by an app's own name: apps choose their names. An open
    # network port stays until the phone restarts, even after its switch was fixed.
    fixed = set(load_json(outdir / "fixed.json", []))
    cards = [x for x in cards if x["kind"] == "app" or x["title"] not in fixed
             or any(b["act"] == "reboot" for b in x["buttons"])]
    notes = run_helpers(scanner, outdir, cards)
    cards = [x for x in cards if not (x["trust"] and x["trust"] in mine)]
    cards.sort(key=lambda x: x["level"] != "BAD")
    known = any(f.known and f.status == "bad" for f in scanner.findings)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "review.json").write_text(json.dumps(
        {"phone": pid, "serial": scanner.adb.serial, "cards": cards, "covered": covered, "known": known,
         "carded": [x["title"] for x in cards if x["kind"] == "other"],
         "kept": [x["title"] for x in kept], "kept_titles": [x["title"] for x in kept if x["kind"] == "other"], "notes": notes, "done": {}}, indent=1), "utf-8")
    if cards:
        say(f"\n{len(cards)} thing(s) need your OK. The Windows app shows a button for each one.")


def evidence_log(outdir, lines):
    outdir.mkdir(parents=True, exist_ok=True)
    text = (f"[{dt.datetime.now().astimezone().isoformat(timespec='seconds')}]\n" +
            "".join(f"  {flat(x)}\n" for x in lines) + "\n")
    for i in range(6):   # OneDrive or antivirus can hold the file for a moment
        try:
            with open(outdir / "evidence-log.txt", "a", encoding="utf-8") as f:
                f.write(text)
            return
        except OSError:
            if i == 5:
                raise
            time.sleep(0.5)


def soft_log(outdir, lines):
    """After a change: a locked log file must not hide the result."""
    try:
        evidence_log(outdir, lines)
    except OSError as e:
        say(f"Couldn't write evidence-log.txt ({flat(e)[:120]}).")


def fingerprint(folder):
    """sha256 of every evidence file, so anyone can prove later that a copy wasn't changed."""
    import hashlib
    out = []
    for p in sorted(Path(folder).rglob("*")) if Path(folder).exists() else []:
        if p.is_file():
            h = hashlib.sha256()
            try:
                with open(p, "rb") as f:
                    for b in iter(lambda: f.read(1 << 20), b""):
                        h.update(b)
            except OSError as e:   # antivirus on the PC often locks or removes a saved spyware file
                out.append(f"couldn't read {p.name} (your antivirus may have locked or removed it): {flat(e)[:120]}")
                continue
            out.append(f"saved {p.name}  sha256 {h.hexdigest()}")
    return out


def granted_by_user(dump):
    """{user number: {granted permissions}} from 'dumpsys package'. Profiles (work, Secure Folder) have their own
    numbers; apps that share an id list theirs again under "Shared users:"."""
    out, user = {}, 0
    for line in dump.splitlines():
        m = re.match(r"\s*User (\d+):", line)
        if m:
            user = int(m.group(1))
        elif re.match(r"\S|\s*(?:SharedUser|Package) \[", line):
            user = 0
        m = re.match(r"\s*(android\.permission\.[A-Z_]+): granted=true", line)
        if m:
            out.setdefault(user, set()).add(m.group(1))
    return out


def app_powers(adb, pkg):
    """What this app can do right now for the phone's main user. Raises PhoneLost when the phone doesn't answer."""
    dump = adb.read(f"dumpsys package {pkg}")
    if f"Package [{pkg}]" not in dump:
        raise PhoneLost("the app's details couldn't be read")
    by = granted_by_user(dump)
    every = [p for ps in DANGEROUS.values() for p in ps]
    ops = parse_appops(adb.read(f"appops get {pkg}"))

    def comps(key):
        v = adb.read(f"settings get secure {key}")
        return [x for x in v.split(":") if x.split("/")[0] == pkg and "/" in x]
    return {"perms": [p for p in every if p in by.get(0, ())],
            "ops": [o for o in ("REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW", "GET_USAGE_STATS")
                    if ops.get(o) == "allow"],
            "acc": comps("enabled_accessibility_services"), "nls": comps("enabled_notification_listeners"),
            "modes": ops, "elsewhere": any(p in v for u, v in by.items() if u for p in every),
            "copies": bool(re.search(r"^\s*User [1-9]\d*:.*installed=true", dump, re.M)),
            "admin": bool(re.search(rf"(?:^\s+|ComponentInfo\{{){re.escape(pkg)}/", adb.read("dumpsys device_policy"),
                                    re.M))}


def powers_left(p):
    return ([x.split(".")[-1] for x in p["perms"]] + p["ops"] + ["screen reading"] * len(p["acc"])
            + ["notifications"] * len(p["nls"]))


def save_details(adb, pkg, outdir):
    d = outdir / "evidence" / pkg
    d.mkdir(parents=True, exist_ok=True)
    (d / "app-details.txt").write_text(adb.sh(f"dumpsys package {pkg}"), "utf-8")
    (d / "app-powers.txt").write_text(adb.sh(f"appops get {pkg}"), "utf-8")
    return d


def do_action(adb, outdir, b):
    """Run one button. Returns (ok, plain message, undo commands)."""
    act, arg = b["act"], b["arg"]
    if act in ("restrict", "disable") and not PKG_OK.fullmatch(arg):
        return False, "That app name doesn't look right, so nothing was done.", []
    if act == "open":
        page, _, pkg = arg.partition(":")
        if page not in PAGES or (pkg and not PKG_OK.fullmatch(pkg)):
            return False, "Unknown page.", []
        if open_page(adb, page, pkg):
            return True, "It's open on your phone now.", []
        return False, "The phone wouldn't open that page.", []
    if act == "restrict":
        save_details(adb, arg, outdir)
        now = app_powers(adb, arg)
        steps, undo = [], []
        if now["acc"]:
            ready = acc_remover(arg)(adb)
            if ready:
                steps.append((ready[0][0], ready[1]))
        for x in now["nls"]:
            steps.append((f"cmd notification disallow_listener {shlex.quote(x)}",
                          [f"cmd notification allow_listener {shlex.quote(x)}"]))
        for o in now["ops"]:
            ready = appop_fix("", arg, o, now["modes"]).prepare(adb)
            if ready:
                steps.append((ready[0][0], ready[1]))
        for p in now["perms"]:
            steps.append((f"pm revoke --user 0 {arg} {p}", [f"pm grant --user 0 {arg} {p}"]))
        # written down before the first change, so even a crash or a pulled cable can't lose the way back
        evidence_log(outdir, [f"before: {arg} can use: " + (", ".join(powers_left(now)) or "nothing special")] +
                     [f"accessibility: {x}" for x in now["acc"]] + [f"notifications: {x}" for x in now["nls"]] +
                     [f"way back: {x}" for _, back in steps for x in back])
        for cmd, back in steps:
            res = adb.sh_full(cmd)
            if not failed(*res) or res[2] is None or adb.lost:   # no answer: it may have gone through, so keep the way back
                undo.extend(back)
        n = len(powers_left(now))
        try:
            for i in range(3):   # Android saves some of these a moment later
                after = app_powers(adb, arg)
                left = powers_left(after)
                if not left:
                    break
                time.sleep(1)
        except PhoneLost:
            return False, ("The phone stopped answering, so this couldn't be checked. Plug it in, unlock it and press the "
                           "button again."), undo
        more = ""
        if after["admin"]:
            more += " It's still a device admin: press \"Open device admins\" and turn it off there."
        if after["elsewhere"]:
            more += (" A copy in another profile (work profile or Secure Folder) still has powers. Remove it there.")
        elif after["copies"]:
            more += " There's also a copy in another profile (work profile or Secure Folder) that wasn't checked."
        if left:
            return False, (f"Took away {max(n - len(left), 0)} of {n}. Android wouldn't let go of: " + ", ".join(left)
                           + ". You can switch the app off instead." + more), undo
        if more:
            return False, (f"Took away {n} power(s)." if n else "Nothing else to take away here.") + more, undo
        if not n:
            return False, "Nothing to take away, but the app is still on. Press \"Switch it off\" to stop it.", []
        return True, f"Took away {n} power(s) and checked they're gone.", undo
    off_now = lambda: re.findall(r"package:(\S+)", adb.read("pm list packages -d --user 0"))
    lost = "The phone stopped answering, so this couldn't be checked. Plug it in, unlock it and try again."
    if act == "disable":
        now = app_powers(adb, arg)
        copies = save_app_evidence(adb, arg, outdir)
        save_details(adb, arg, outdir)
        evidence_log(outdir, [f"way back: pm enable --user 0 {arg}"])
        out, err, rc = adb.sh_full(f"pm disable-user --user 0 {arg}")
        undo = [f"pm enable --user 0 {arg}"]
        try:
            gone = arg in off_now()
        except PhoneLost:
            return False, lost, undo
        if not gone:
            return False, (f"The phone refused to switch it off ({flat(out or err or 'no answer')[:150]})."
                           + (" It's a device admin: press \"Open device admins\" and turn that off first."
                              if now["admin"] else "") + (" There's a copy in another profile (work profile or Secure "
                              "Folder): remove it there." if now["copies"] else "")), []
        return True, ("Switched off and checked. " + ("A full copy was saved as evidence." if copies else
                      "Its details were saved, but the app file itself couldn't be copied.") +
                      (" There's also a copy in another profile (work profile or Secure Folder) that is still on: "
                       "remove it there." if now["copies"] else "")), undo
    if act == "enable_security":
        want = [x for x in ("com.google.android.gms", "com.android.vending", "com.samsung.android.sm.devicesecurity")
                if x in off_now()]
        for x in want:
            adb.sh(f"pm enable --user 0 {x}")
        try:
            left = [x for x in want if x in off_now()]
        except PhoneLost:
            return False, lost, []
        return not left, ("Couldn't switch on: " + ", ".join(left)) if left else "Switched back on and checked.", []
    if act == "proxy_off":
        keys = ("http_proxy", "global_http_proxy_host", "global_http_proxy_port", "global_http_proxy_exclusion_list",
                "global_proxy_pac_url")

        def values():
            v = {k: adb.read(f"settings get global {k}") for k in keys}
            return {k: None if x in ("", "null") else x for k, x in v.items()}
        old = values()
        undo = [f"settings put global {k} {sh_quote(v)}" if v is not None else f"settings delete global {k}"
                for k, v in old.items()]
        evidence_log(outdir, ["proxy before: " + json.dumps(old)] + [f"way back: {x}" for x in undo])
        adb.sh("settings delete global http_proxy")
        adb.sh("settings put global http_proxy :0")
        for k in keys[1:]:
            if old[k] is not None:
                adb.sh(f"settings delete global {k}")
        try:
            left = [k for k, v in values().items() if v not in (None, ":0")]
        except PhoneLost:
            return False, lost, undo
        return not left, "The phone put the proxy back." if left else "Proxy removed and checked.", undo
    if act == "save_files":
        if arg == "/sdcard":
            paths = adb.sh("find /sdcard/ -maxdepth 4 -iname '*.apk' 2>/dev/null").splitlines()[:300]
        elif arg == "/data/local/tmp":
            paths = adb.sh("find /data/local/tmp -maxdepth 2 -type f 2>/dev/null").splitlines()[:300]
        else:
            return False, "Unknown folder.", []
        d = outdir / "evidence" / "files"
        d.mkdir(parents=True, exist_ok=True)
        got = 0
        for i, x in enumerate(paths):
            dest = d / f"{i + 1}_{re.sub(r'[^A-Za-z0-9_.-]+', '_', x.split('/')[-1])}.saved"   # can't be run by accident
            out, err, rc = adb.run_full("pull", x, str(dest), timeout=600)
            got += rc == 0 and dest.exists()
        return bool(got) and got == len(paths), (f"Saved {got} of {len(paths)} file(s). Nothing was deleted: they're "
                                                 "evidence."), []
    if act == "reboot":
        out, err, rc = adb.run_full("reboot", timeout=30)
        return not failed(out, err, rc), "The phone is restarting. Unlock it, then scan again.", []
    return False, "Unknown action.", []


def find_card(review, cid):
    return next((x for x in review.get("cards", []) if x["id"] == cid), None)


def run_do(args):
    """--do CARD:N | keep:CARD | undo:CARD  with --report FOLDER. Prints one line: RESULT: {json}"""
    outdir = Path(args.report or "")
    path = outdir / "review.json"
    review = load_json(path, None)

    def result(ok, msg, **k):
        say("RESULT: " + json.dumps(dict(ok=ok, msg=msg, **k)))
    if not args.report or not review:
        return result(False, "That scan's results couldn't be found. Scan again.")
    verb, _, rest = args.do.partition(":")
    cd = find_card(review, rest if verb in ("keep", "undo") else args.do.rpartition(":")[0])
    if not cd:
        return result(False, "That item is gone. Scan again.")
    if verb == "keep":
        if not cd["trust"]:
            return result(False, "This one can't be marked as trusted.")
        try:
            try:
                db = json.loads(TRUSTED.read_text("utf-8"))
            except (FileNotFoundError, ValueError):   # none yet, or damaged. A locked one stops here: its choices must survive
                db = {}
            db = db if isinstance(db, dict) else {}
            db[review["phone"]] = sorted(set(db.get(review["phone"], [])) | {cd["trust"]})
            write_retry(TRUSTED, json.dumps(db, indent=1))
        except OSError as e:
            return result(False, f"Your choice couldn't be saved: another program is holding the file ({flat(e)[:100]}). "
                                 "Wait a moment and try again.")
        soft_log(outdir, [f"{cd['title']} ({cd['id']}): you said it's yours. Kept."])
        return result(True, "Kept. Pegasaurus won't ask again unless it changes.")
    adb_path = find_adb(args.adb)
    run_tool([adb_path, "start-server"])
    ready = [l.split()[0] for l in run_tool([adb_path, "devices"]).splitlines()[1:] if l.split()[1:2] == ["device"]]
    ready.sort(key=lambda x: x != review["serial"])
    adb = next((a for a in (ADB(adb_path, x) for x in ready) if phone_id(a) == review["phone"]), None)
    if not adb:
        return result(False, "The phone isn't connected. Plug it in, unlock it and try again.")
    if verb == "undo":
        cmds = review["done"].get(cd["id"], [])
        bad = [x for x in cmds if failed(*adb.sh_full(x))]
        soft_log(outdir, [f"{cd['title']} ({cd['id']}): put back."] + [f"undo: {x}" for x in cmds] +
                     [f"FAILED: {x}" for x in bad])
        if not bad:
            review["done"].pop(cd["id"], None)
            try:
                write_retry(path, json.dumps(review, indent=1))
            except OSError:
                pass   # the button stays; putting it back twice does no harm
        return result(not bad, "Put back the way it was." if not bad else f"{len(bad)} part(s) couldn't be put back.",
                      undo=bool(bad))
    try:
        b = cd["buttons"][int(args.do.rpartition(":")[2])]
    except (ValueError, IndexError):
        return result(False, "Unknown button.")
    try:
        evidence_log(outdir, [f"{cd['title']} ({cd['id']}): you pressed \"{b['label']}\"."] +
                     [f"found: {r}" for r in cd["reasons"]])
        ok, msg, undo = do_action(adb, outdir, b)
    except PhoneLost as e:   # before anything was changed
        ok, msg, undo = False, f"The phone didn't answer ({flat(e)[:120]}), so nothing was changed. Try again.", []
    except OSError as e:     # full disk or blocked folder: no evidence, so no change
        ok, msg, undo = False, f"Couldn't save the evidence ({flat(e)[:120]}), so nothing was changed.", []
    if undo:   # newest change is undone first
        review["done"][cd["id"]] = undo + review["done"].get(cd["id"], [])
        try:
            write_retry(path, json.dumps(review, indent=1))
        except OSError:   # the change was made: never hide that behind a locked file
            msg += (" The undo button couldn't be saved (another program is holding the file). The way back is in "
                    "evidence-log.txt in the report folder.")
            review["done"].pop(cd["id"], None)
    where = outdir / "evidence" / ("files" if b["act"] == "save_files" else cd["pkg"] or "none")
    soft_log(outdir, [f"result: {'OK' if ok else 'NOT DONE'}: {msg}"] + [f"undo: {x}" for x in undo] +
                 (fingerprint(where) if b["act"] in ("restrict", "disable", "save_files") else []))
    result(ok, msg, undo=bool(review["done"].get(cd["id"])), opened=b["act"] == "open")


# -------------------------------------------------------------------- main --

def stop_if_lost(scanner):
    """A phone that dropped out answers nothing, and nothing looks clean. Never give a verdict on that. Known spyware
    that was already found is still reported."""
    if scanner.adb.answered():
        title = "Questions the phone didn't answer"
        if scanner.adb.unread and not any(f.title == title for f in scanner.findings):
            f = scanner.add(title, "warn", "The phone was too slow to answer some checks, so they can't be trusted. Restart "
                            "the phone and scan again.", sorted(set(scanner.adb.unread)))
            f.unread = True
        return
    if not any(f.known for f in scanner.findings):
        say("\nThe phone stopped answering during the scan, so there's no result. Keep it unlocked and plugged in, and "
            "scan again.")
        sys.exit(2)
    if any(f.title == "The phone disconnected during the scan" for f in scanner.findings):
        return
    for f in scanner.findings:
        if f.status == "ok":
            f.status, f.plain = "skip", "The phone disconnected during the scan, so this can't be trusted. Scan again."
    scanner.add("The phone disconnected during the scan", "bad",
                "What was found before that is real, but the rest wasn't checked. Plug the phone in and scan again.")


def main():
    ap = argparse.ArgumentParser(description="Pegasaurus: Android spyware and security check over USB.")
    ap.add_argument("--fix", action="store_true", help="after the scan, fix what can be fixed")
    ap.add_argument("--auto-remove", action="store_true",
                    help="with --fix, remove KNOWN spyware/stalkerware apps without asking (only if you're not worried "
                         "about whoever installed it noticing)")
    ap.add_argument("--uninstall", action="store_true",
                    help="with --auto-remove, uninstall known spyware (its data stays on the phone as evidence) instead of switching it off (a copy is "
                         "saved as evidence first; without a copy it is only switched off)")
    ap.add_argument("--everything", action="store_true",
                    help="one shot: --setup (if the APK is here), scan, deep scan, fix every safe setting, no questions. "
                         "Add --auto-remove to also remove known spyware")
    ap.add_argument("--deep", action="store_true",
                    help="also pull Android's full system report and search it for spyware traces "
                         "(the method used to catch Pegasus; takes several minutes)")
    ap.add_argument("--wireless", action="store_true",
                    help="connect over Wi-Fi instead of a cable (Android 11+: Developer options > Wireless debugging)")
    ap.add_argument("--ask-all", action="store_true", help="with --fix, ask before every change, even safe ones")
    ap.add_argument("--serial", help="phone serial if more than one is connected")
    ap.add_argument("--adb", help="path to adb (downloaded automatically if missing)")
    ap.add_argument("--offline", action="store_true", help="don't download indicators, use the saved ones")
    ap.add_argument("--no-hash", action="store_true", help="skip fingerprinting app files (faster)")
    ap.add_argument("--setup", nargs="?", const=str(HERE / "Pegasaurus-2.0.apk"), metavar="APK",
                    help="install the Pegasaurus phone app and turn on its 'Fix it for me' (one time)")
    ap.add_argument("--replace-old", action="store_true", help="with --setup, replace a Pegasaurus 1.0 without asking")
    ap.add_argument("--do", metavar="CARD:N", help="press a result card's button (used by the Windows app)")
    ap.add_argument("--report", metavar="FOLDER", help="with --do, the report folder the card is from")
    args = ap.parse_args()
    if args.do:
        run_do(args)
        return

    if args.wireless:
        args.serial = wireless_connect(find_adb(args.adb))
    if args.everything:
        args.setup = args.setup or str(HERE / "Pegasaurus-2.0.apk")
        if Path(args.setup).exists():
            setup_phone_app(args)   # install the phone app + turn on "Fix it for me", then keep going
    elif args.setup:
        setup_phone_app(args)
        return

    say(c(f"\nPEGASAURUS {VERSION}  -  phone spyware & security check\n", "1"))
    say("Updating spyware indicator lists...")
    iocs, nfiles, total = update_indicators(args.offline)
    if nfiles:
        say(f"  {total} indicators loaded from {nfiles} lists.\n")
        if iocs.missing:
            say(c(f"  {len(iocs.missing)} list(s) couldn't be downloaded and have no saved copy, so the result can't rule "
                  f"out known spyware: {', '.join(iocs.missing)}. Check the internet and run again.\n", "33"))
    else:
        say(c(f"  The full spyware lists couldn't be downloaded and there's no saved copy, so only the small built-in "
              f"list ({total} indicators) can be checked. The result can't rule out known spyware: check the internet "
              "and run again.\n", "33"))

    adb_path = find_adb(args.adb)
    run_tool([adb_path, "start-server"])
    serial = wait_for_device(adb_path, args.serial)
    adb = ADB(adb_path, serial)

    scanner = Scanner(adb, iocs, hash_apks=not args.no_hash)
    scanner.collect()
    say("Running 58 checks...\n")
    scanner.run_checks()
    scanner.run_watch_checks()
    stop_if_lost(scanner)

    p = scanner.props
    meta = {"Phone": f"{p.get('ro.product.manufacturer', '')} {p.get('ro.product.model', '')} "
                     f"({p.get('ro.product.device', '')})",
            "Android": f"{p.get('ro.build.version.release', '')}, patch {p.get('ro.build.version.security_patch', '')}",
            "Scanned": dt.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "Downloaded apps": str(len(scanner.third)),
            "Indicators": (f"{total} from {nfiles} lists (MVT + stalkerware)" if nfiles else
                           f"only the small built-in list ({total}): the full lists couldn't be downloaded")}
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = REPORTS / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', p.get('ro.product.model') or 'phone')}_{stamp}"

    if args.deep or args.everything:
        deep_scan(scanner, outdir)
        stop_if_lost(scanner)

    for f in scanner.findings:
        say(f"{ICON[f.status]} {f.num:2}. {f.title}")
        if f.status in ("bad", "warn"):
            say(f"         {f.plain}")
            for d in f.details[:8]:
                say(c(f"           - {d}", "90"))
            if len(f.details) > 8:
                say(c(f"           ... and {len(f.details) - 8} more (see report)", "90"))
    v_status, v_text = write_reports(scanner, outdir, meta)
    push_results_to_phone(scanner, outdir, v_status, v_text)
    say("\n" + "=" * 70)
    say(c("VERDICT: " + v_text, {"bad": "31;1", "warn": "33;1", "ok": "32;1"}[v_status]))
    say("=" * 70)
    say(f"Full report: {outdir / 'report.html'}")

    if args.fix or args.everything:
        apply_fixes(scanner, outdir, assume_safe=not args.ask_all, auto_remove=args.auto_remove,
                    everything=args.everything, uninstall=args.uninstall)
        if args.everything:
            try:
                write_review(scanner, outdir, args)
            except Exception as e:   # the scan and its fixes are already done and saved: never lose them over this
                say(c(f"FAILED: the helpers stopped early ({flat(e)}). The report is complete.", "33"))
    elif any(f.fixes for f in scanner.findings):
        say("\nRun again with --fix to let Pegasaurus fix what it can.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        say("\nStopped.")
