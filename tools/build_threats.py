#!/usr/bin/env python3
"""Build app/assets/threats.json: the threat list bundled into the app so it
works offline on first run. The app refreshes the same data itself weekly
(ThreatUpdater.java follows the same logic).

Sources:
  * Echap stalkerware-indicators: ioc.yaml (stalkerware), watchware.yaml
    (monitoring apps), stalkerware.stix2 (APK SHA-256 fingerprints)
  * MVT indicators index: Pegasus, Predator and other government spyware
"""
import json, re, sys, time, urllib.request
from pathlib import Path

ECHAP = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
MVT_INDEX = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
OUT = Path(__file__).resolve().parent.parent / "app" / "assets" / "threats.json"


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "pegasaurus-build"})
    return urllib.request.urlopen(req, timeout=120).read().decode("utf-8", "replace")


def parse_echap(text, default_type):
    """Tiny parser for the Echap YAML layout."""
    out, cur, key, sub = [], None, None, None
    for raw in text.splitlines():
        line = raw.split(" #")[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        ind = len(line) - len(line.lstrip())
        s = line.strip()
        if ind == 0 and s.startswith("- name:"):
            cur = {"name": s[7:].strip().strip("'\""), "type": default_type, "names": [], "packages": [],
                   "certificates": [], "domains": []}
            out.append(cur); key = sub = None
        elif cur is None:
            continue
        elif ind == 2 and s.endswith(":"):
            key, sub = s[:-1], None
        elif ind == 2 and ":" in s:
            k, v = s.split(":", 1)
            if k == "type":
                cur["type"] = v.strip()
            key = None
        elif ind == 4 and s.endswith(":"):
            sub = s[:-1]
        elif s.startswith("- "):
            v = s[2:].strip().strip("'\"")
            if key in ("names", "packages", "certificates"):
                cur[key].append(v)
            elif key == "c2" and sub == "domains":
                cur["domains"].append(v)
    return out


def stix_items(text):
    d = json.loads(text)
    objs = d.get("objects", [])
    mal = {o["id"]: o.get("name", "") for o in objs if o.get("type") == "malware"}
    rel = {o["source_ref"]: mal[o["target_ref"]] for o in objs
           if o.get("type") == "relationship" and o.get("target_ref") in mal}
    for o in objs:
        if o.get("type") == "indicator":
            for k, v in re.findall(r"\[\s*([a-z0-9:._-]+)\s*=\s*'([^']+)'\s*\]", o.get("pattern", "")):
                yield k, v, rel.get(o["id"], "")


def main():
    fam, idx = [], {}

    def family(name, typ, aliases=()):
        key = name.lower()
        if key not in idx:
            idx[key] = len(fam)
            fam.append([name, typ, ", ".join(a for a in aliases if a.lower() != key)])
        return idx[key]

    pkg, cert, sha, dom, sources = {}, {}, {}, {}, []
    for fname, typ in (("ioc.yaml", "stalkerware"), ("watchware.yaml", "watchware")):
        for e in parse_echap(get(ECHAP + fname), typ):
            i = family(e["name"], e["type"], e["names"])
            for p in e["packages"]: pkg.setdefault(p, i)
            for c in e["certificates"]: cert.setdefault(re.sub(r"[^0-9A-F]", "", c.upper()), i)
            for d in e["domains"]: dom.setdefault(d.lower(), i)
        sources.append("Echap " + fname)
    for k, v, m in stix_items(get(ECHAP + "generated/stalkerware.stix2")):
        if k == "file:hashes.sha256" and m:
            sha.setdefault(v.lower(), family(m, "stalkerware"))
    sources.append("Echap APK fingerprints")

    index = get(MVT_INDEX)
    for block in re.split(r"\n\s*-\s*\n", index):
        n = re.search(r"name:\s*(.+)", block)
        g = [re.search(rf"{k}:\s*(\S+)", block) for k in ("owner", "repo", "branch", "path")]
        if not n or not all(g):
            continue
        name = n.group(1).strip()
        url = "https://raw.githubusercontent.com/{}/{}/{}/{}".format(*(x.group(1) for x in g))
        if "stalkerware" in url.lower():
            continue  # same data as Echap
        try:
            items = list(stix_items(get(url)))
        except Exception as e:
            print("skip", name, e, file=sys.stderr)
            continue
        label = re.sub(r"\s*Indicators of Compromise\s*$", "", name, flags=re.I)
        i = family(label, "malware" if label == "BTMOB" else "spyware")   # a criminal trojan, not a government's
        for k, v, _ in items:
            if k == "app:id": pkg.setdefault(v, i)
            elif k == "domain-name:value": dom.setdefault(v.lower(), i)
            elif k == "file:hashes.sha256": sha.setdefault(v.lower(), i)
            elif k == "app:cert.sha1": cert.setdefault(v.upper(), i)
        sources.append(label)

    data = {"updated": int(time.time() * 1000), "sources": sources, "fam": fam,
            "pkg": pkg, "cert": cert, "sha256": sha, "dom": dom}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, separators=(",", ":")), "utf-8")
    print(f"{OUT}: {len(fam)} families, {len(pkg)} apps, {len(cert)} certs, {len(sha)} fingerprints, "
          f"{len(dom)} domains, {len(sources)} sources, {OUT.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
