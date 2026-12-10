#!/usr/bin/env python3
"""
ABM Overzicht - eigen ingang voor Apple Business Manager
=========================================================

Haalt via de Apple Business API alle apparaten op en maakt:
  - overzicht.html     : interactief dashboard (per reseller, MDM-server, bestelling, zoeken/filteren)
  - apparaten.csv      : alle apparaten met alle velden
  - per_reseller.csv   : totalen per inkoopbron (Apple / reseller / handmatig)
  - per_bestelling.csv : totalen per ordernummer
  - ruwe_data.json     : ruwe export, om later zonder API opnieuw een rapport te maken

Installatie (eenmalig):
    pip install requests pyjwt cryptography

Gebruik:
    python abm_overzicht.py               # eerste keer: vraagt client-ID, key-ID en pad naar .pem
    python abm_overzicht.py --applecare   # ook AppleCare-dekking per apparaat ophalen (trager)
    python abm_overzicht.py --from-json abm_export_xxx/ruwe_data.json   # rapport opnieuw maken, offline
    python abm_overzicht.py --demo        # proefdraaien met verzonnen data

Reseller-namen: de API geeft alleen nummers. Na de eerste run staat er een resellers.csv
naast het script; vul daar de namen in en draai opnieuw (of gebruik --from-json).

Optioneel: zet een wapen.png naast het script, dan komt die in de kop van het dashboard.

De .pem-sleutel blijft op je eigen pc: het script leest hem alleen lokaal om in te loggen.
"""

import argparse
import base64
import csv
import datetime as dt
import json
import random
import sys
import time
import uuid
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

API = "https://api-business.apple.com/v1"
TOKEN_URL = "https://account.apple.com/auth/oauth2/token"
AUDIENCE = "https://account.apple.com/auth/oauth2/v2/token"
SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_FILE = SCRIPT_DIR / "abm_config.json"
RESELLER_FILE = SCRIPT_DIR / "resellers.csv"
WAPEN_FILE = SCRIPT_DIR / "wapen.png"

def log(msg):
    """Voortgangsmeldingen; de server vervangt deze functie."""
    print(msg, flush=True)


SOURCE_LABEL = {"APPLE": "Apple (direct)", "RESELLER": "Reseller", "MANUALLY_ADDED": "Handmatig toegevoegd"}


# --------------------------------------------------------------------------- config

def resolve_pem(path_str):
    """Accepteert een pad naar het .pem-bestand of naar de map waarin het staat."""
    p = Path(path_str.strip().strip('"'))
    if p.is_dir():
        pems = sorted(p.glob("*.pem"))
        if len(pems) == 1:
            return str(pems[0])
        if not pems:
            sys.exit(f"Geen .pem-bestand gevonden in de map {p}.\n"
                     f"Zet je sleutel daar neer of zet het volledige pad naar het bestand in {CONFIG_FILE.name}.")
        sys.exit(f"Meerdere .pem-bestanden in {p}: {', '.join(x.name for x in pems)}.\n"
                 f"Zet het volledige pad naar de juiste in {CONFIG_FILE.name} bij \"pem_path\".")
    if not p.is_file():
        sys.exit(f"Kan het .pem-bestand niet vinden: {p}\nPas \"pem_path\" aan in {CONFIG_FILE.name}.")
    return str(p)


def load_config():
    if CONFIG_FILE.exists():
        cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        fixed = resolve_pem(cfg.get("pem_path", ""))
        if fixed != cfg.get("pem_path"):
            cfg["pem_path"] = fixed
            CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
            print(f"Sleutel gevonden: {Path(fixed).name} (pad bijgewerkt in {CONFIG_FILE.name})")
        return cfg
    print("Eerste keer instellen. Deze gegevens vind je in ABM bij je API-account.")
    print("(Alleen de ID's en het pad worden opgeslagen, niet de sleutel zelf.)\n")
    cfg = {
        "client_id": input("Client ID (begint met BUSINESSAPI.): ").strip(),
        "key_id": input("Key ID: ").strip(),
        "pem_path": input("Pad naar je .pem-bestand (of de map waarin het staat): "),
    }
    cfg["pem_path"] = resolve_pem(cfg["pem_path"])
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    print(f"Opgeslagen in {CONFIG_FILE.name}\n")
    return cfg


def load_reseller_names():
    names = {}
    if RESELLER_FILE.exists():
        with RESELLER_FILE.open(encoding="utf-8-sig", newline="") as f:
            for row in csv.reader(f, delimiter=";"):
                if len(row) >= 2 and row[0] and row[0] != "purchaseSourceId":
                    names[row[0].strip()] = row[1].strip()
    return names


def update_reseller_file(devices, names):
    """Zet nieuwe inkoopbron-ID's in resellers.csv zodat je er een naam bij kunt zetten."""
    found = {}
    for d in devices:
        sid = d.get("purchaseSourceId") or ""
        if sid:
            found[sid] = d.get("purchaseSourceType") or ""
    new = [s for s in found if s not in names]
    if not new and RESELLER_FILE.exists():
        return 0
    rows = [(s, names.get(s, ""), found.get(s, "")) for s in sorted(set(found) | set(names))]
    with RESELLER_FILE.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["purchaseSourceId", "naam", "type"])
        w.writerows(rows)
    return len(new)


# --------------------------------------------------------------------------- API

class ABMClient:
    def __init__(self, cfg):
        try:
            import requests  # noqa
            import jwt  # noqa
        except ImportError:
            sys.exit("Ontbrekende modules. Draai eerst:  pip install requests pyjwt cryptography")
        import requests
        self.requests = requests
        self.s = requests.Session()
        self.cfg = cfg
        self.token = None
        self.token_until = 0

    def _assertion(self):
        import jwt
        key = Path(self.cfg["pem_path"]).read_bytes()
        now = int(time.time())
        payload = {
            "sub": self.cfg["client_id"],
            "iss": self.cfg["client_id"],
            "aud": AUDIENCE,
            "iat": now,
            "exp": now + 3600,
            "jti": str(uuid.uuid4()),
        }
        return jwt.encode(payload, key, algorithm="ES256", headers={"kid": self.cfg["key_id"]})

    def _refresh_token(self):
        params = {
            "grant_type": "client_credentials",
            "client_id": self.cfg["client_id"],
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": self._assertion(),
            "scope": "business.api",
        }
        r = self.s.post(TOKEN_URL, data=params,
                        headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=30)
        if r.status_code != 200:
            sys.exit(f"Inloggen mislukt ({r.status_code}): {r.text[:500]}\n"
                     "Controleer client-ID, key-ID en het .pem-bestand in abm_config.json.")
        j = r.json()
        self.token = j["access_token"]
        self.token_until = time.time() + int(j.get("expires_in", 3600)) - 120

    def get(self, url, params=None):
        if not url.startswith("http"):
            url = API + url
        for attempt in range(6):
            if not self.token or time.time() > self.token_until:
                self._refresh_token()
            try:
                r = self.s.get(url, params=params, timeout=60,
                               headers={"Authorization": f"Bearer {self.token}"})
            except self.requests.RequestException as e:
                wait = 2 ** attempt
                print(f"  netwerkfout ({e.__class__.__name__}), opnieuw over {wait}s")
                time.sleep(wait)
                continue
            if r.status_code == 401:
                self.token = None
                continue
            if r.status_code == 429 or r.status_code >= 500:
                wait = int(r.headers.get("Retry-After", 2 ** attempt))
                print(f"  API zegt {r.status_code}, wacht {wait}s")
                time.sleep(wait)
                continue
            return r
        return r

    def paginate(self, path, params=None):
        r = self.get(path, params)
        if r.status_code == 400 and params and params.get("limit", 0) > 100:
            params = dict(params, limit=100)  # API accepteert kleinere pagina's
            r = self.get(path, params)
        while True:
            if r.status_code != 200:
                raise RuntimeError(f"{path}: {r.status_code} {r.text[:300]}")
            j = r.json()
            yield from j.get("data", [])
            nxt = (j.get("links") or {}).get("next")
            if not nxt:
                break
            r = self.get(nxt)


def fetch_all(client, with_applecare=False):
    log("Apparaten ophalen...")
    devices = []
    limit = 1000
    for i, item in enumerate(client.paginate("/orgDevices", {"limit": limit}), 1):
        a = dict(item.get("attributes") or {})
        a["id"] = item.get("id")
        devices.append(a)
        if i % 500 == 0:
            log(f"  {i} apparaten...")
    log(f"  {len(devices)} apparaten gevonden")

    log("MDM-servers ophalen...")
    servers = []
    device_server = {}
    for item in client.paginate("/mdmServers", {"limit": 100}):
        a = item.get("attributes") or {}
        srv = {
            "id": item.get("id"),
            "name": a.get("serverName") or item.get("id"),
            "type": a.get("serverType", ""),
            "created": a.get("createdDateTime", ""),
            "updated": a.get("updatedDateTime", ""),
        }
        servers.append(srv)
        n = 0
        for link in client.paginate(f"/mdmServers/{srv['id']}/relationships/devices", {"limit": limit}):
            device_server[link.get("id")] = srv["name"]
            n += 1
        srv["count"] = n
        log(f"  {srv['name']}: {n} apparaten")
    for d in devices:
        d["mdmServer"] = device_server.get(d["id"], "")

    if with_applecare:
        log(f"AppleCare ophalen voor {len(devices)} apparaten (dit duurt even)...")

        def one(d):
            try:
                r = client.get(f"/orgDevices/{d['id']}/appleCareCoverage")
                if r.status_code != 200:
                    return d["id"], []
                return d["id"], [c.get("attributes") or {} for c in r.json().get("data", [])]
            except Exception:
                return d["id"], []

        cov = {}
        with ThreadPoolExecutor(max_workers=4) as ex:
            for i, (did, c) in enumerate(ex.map(one, devices), 1):
                cov[did] = c
                if i % 200 == 0:
                    log(f"  {i}/{len(devices)}")
        for d in devices:
            d["appleCare"] = cov.get(d["id"], [])

    return {"generated": now_iso(), "devices": devices, "servers": servers,
            "appleCareFetched": with_applecare}


# --------------------------------------------------------------------------- demo data

def demo_data():
    rnd = random.Random(42)
    sources = [("RESELLER", "1A2B3C4", 120), ("RESELLER", "9Z8Y7X6", 70), ("RESELLER", "5K5K5K5", 25),
               ("APPLE", "12345678", 30), ("MANUALLY_ADDED", "", 12)]
    models = [("iPhone", "iPhone 16", "iPhone17,3", "128GB"), ("iPhone", "iPhone 15 Pro", "iPhone16,1", "256GB"),
              ("iPad", "iPad Air 11-inch (M2)", "iPad14,8", "128GB"), ("Mac", "MacBook Air 13-inch (M3)", "Mac15,12", "512GB"),
              ("Mac", "MacBook Pro 14-inch (M4)", "Mac16,1", "1TB"), ("AppleTV", "Apple TV 4K", "AppleTV14,1", "64GB")]
    servers = [{"id": "SRV1", "name": "Intune Productie", "type": "MDM"},
               {"id": "SRV2", "name": "Jamf Pro", "type": "MDM"}]
    devices = []
    base = dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)
    for stype, sid, n in sources:
        orders = [str(rnd.randint(10**9, 10**10)) for _ in range(max(1, n // 15))]
        for _ in range(n):
            fam, model, ptype, cap = rnd.choice(models)
            od = base + dt.timedelta(days=rnd.randint(0, 700))
            ad = od + dt.timedelta(days=rnd.randint(1, 10))
            assigned = rnd.random() < 0.72
            released = None if rnd.random() > 0.05 else (ad + dt.timedelta(days=200)).isoformat()
            serial = "".join(rnd.choice("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(10))
            d = {"id": serial, "serialNumber": serial, "deviceModel": model, "productFamily": fam,
                 "productType": ptype, "deviceCapacity": cap, "partNumber": "MX" + serial[:3] + "N/A",
                 "orderNumber": rnd.choice(orders) if stype != "MANUALLY_ADDED" else "",
                 "color": rnd.choice(["BLACK", "SILVER", "BLUE", ""]),
                 "status": "ASSIGNED" if assigned else "UNASSIGNED",
                 "orderDateTime": od.isoformat(), "addedToOrgDateTime": ad.isoformat(),
                 "updatedDateTime": ad.isoformat(), "releasedFromOrgDateTime": released,
                 "imei": [str(rnd.randint(10**14, 10**15))] if fam == "iPhone" else [],
                 "eid": "", "purchaseSourceId": sid, "purchaseSourceType": stype,
                 "mdmServer": rnd.choice(servers)["name"] if assigned else ""}
            end = ad + dt.timedelta(days=rnd.choice([365, 730, 1095]))
            d["appleCare"] = [{"description": "AppleCare+ for Business", "status": "ACTIVE" if end > dt.datetime.now(dt.timezone.utc) else "INACTIVE",
                               "startDateTime": ad.isoformat(), "endDateTime": end.isoformat(),
                               "paymentType": "PAID_UP_FRONT"}] if rnd.random() < 0.5 else []
            devices.append(d)
    for s in servers:
        s["count"] = sum(1 for d in devices if d["mdmServer"] == s["name"])
    return {"generated": now_iso(), "devices": devices, "servers": servers, "appleCareFetched": True, "demo": True}


# --------------------------------------------------------------------------- verwerken

def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def day(s):
    return (s or "")[:10]


def applecare_summary(covs):
    if not covs:
        return "", ""
    active = [c for c in covs if c.get("status") == "ACTIVE"]
    pick = max(active or covs, key=lambda c: c.get("endDateTime") or "")
    return (pick.get("description") or pick.get("status") or ""), day(pick.get("endDateTime"))


def enrich(raw, names):
    for d in raw["devices"]:
        sid = d.get("purchaseSourceId") or ""
        stype = d.get("purchaseSourceType") or ""
        label = SOURCE_LABEL.get(stype, stype or "Onbekend")
        d["bronNaam"] = names.get(sid) or (f"{label} {sid}".strip() if stype != "MANUALLY_ADDED" else label)
        d["bronType"] = label
        d["vrijgegeven"] = bool(d.get("releasedFromOrgDateTime"))
        if raw.get("appleCareFetched"):
            d["appleCareOmschrijving"], d["appleCareTot"] = applecare_summary(d.get("appleCare"))
    return raw


def per_source(devices):
    g = defaultdict(list)
    for d in devices:
        g[(d["bronNaam"], d["bronType"], d.get("purchaseSourceId") or "")].append(d)
    rows = []
    for (name, typ, sid), ds in g.items():
        fam = Counter(d.get("productFamily") or "?" for d in ds)
        active = [d for d in ds if not d["vrijgegeven"]]
        rows.append({
            "bron": name, "type": typ, "id": sid, "totaal": len(ds),
            "gekoppeld": sum(d.get("status") == "ASSIGNED" for d in active),
            "nietGekoppeld": sum(d.get("status") != "ASSIGNED" for d in active),
            "vrijgegeven": len(ds) - len(active),
            "bestellingen": len({d.get("orderNumber") for d in ds if d.get("orderNumber")}),
            "eersteToegevoegd": min((day(d.get("addedToOrgDateTime")) for d in ds), default=""),
            "laatsteToegevoegd": max((day(d.get("addedToOrgDateTime")) for d in ds), default=""),
            "productfamilies": ", ".join(f"{k} {v}" for k, v in fam.most_common()),
        })
    return sorted(rows, key=lambda r: -r["totaal"])


def per_order(devices):
    g = defaultdict(list)
    for d in devices:
        g[d.get("orderNumber") or "(geen)"].append(d)
    rows = []
    for o, ds in g.items():
        rows.append({
            "ordernummer": o, "bron": ds[0]["bronNaam"], "besteldatum": day(ds[0].get("orderDateTime")),
            "toegevoegd": min(day(d.get("addedToOrgDateTime")) for d in ds),
            "aantal": len(ds), "gekoppeld": sum(d.get("status") == "ASSIGNED" for d in ds),
            "modellen": ", ".join(f"{k} ×{v}" for k, v in Counter(d.get("deviceModel") or "?" for d in ds).most_common()),
        })
    return sorted(rows, key=lambda r: r["besteldatum"], reverse=True)


DEVICE_COLS = [
    ("serialNumber", "Serienummer"), ("deviceModel", "Model"), ("productFamily", "Familie"),
    ("productType", "Producttype"), ("deviceCapacity", "Opslag"), ("color", "Kleur"),
    ("partNumber", "Onderdeelnr"), ("status", "Status"), ("mdmServer", "MDM-server"),
    ("bronNaam", "Inkoopbron"), ("bronType", "Brontype"), ("purchaseSourceId", "Bron-ID"),
    ("orderNumber", "Ordernummer"), ("orderDateTime", "Besteldatum"),
    ("addedToOrgDateTime", "Toegevoegd"), ("updatedDateTime", "Bijgewerkt"),
    ("releasedFromOrgDateTime", "Vrijgegeven"), ("imei", "IMEI"), ("meid", "MEID"), ("eid", "EID"),
    ("appleCareOmschrijving", "AppleCare"), ("appleCareTot", "AppleCare tot"),
]


def cell(v):
    if isinstance(v, list):
        return " ".join(str(x) for x in v)
    return "" if v is None else str(v)


def write_csv(path, rows, cols):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow([c[1] for c in cols])
        for r in rows:
            w.writerow([cell(r.get(c[0])) for c in cols])


# --------------------------------------------------------------------------- HTML

def build_html(raw):
    wapen = ""
    if WAPEN_FILE.exists():
        wapen = "data:image/png;base64," + base64.b64encode(WAPEN_FILE.read_bytes()).decode()
    slim = []
    keep = [c[0] for c in DEVICE_COLS]
    for d in raw["devices"]:
        slim.append({k: cell(d.get(k)) for k in keep} | {"vrijgegeven": d["vrijgegeven"]})
    data = {"generated": raw["generated"], "devices": slim, "servers": raw.get("servers", []),
            "cols": DEVICE_COLS, "appleCare": bool(raw.get("appleCareFetched")), "demo": bool(raw.get("demo"))}
    js = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    return HTML.replace("__DATA__", js).replace("__WAPEN__", wapen)


HTML = r"""<!DOCTYPE html>
<html lang="nl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ABM Overzicht</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Rajdhani:wght@500;600;700&display=swap" rel="stylesheet">
<style>
:root{--bg:#040a17;--panel:rgba(10,26,52,.72);--line:rgba(64,160,255,.28);--glow:rgba(40,150,255,.35);--txt:#e8f1ff;--mut:#8fa8c8;
--blue:#3aa0ff;--teal:#2fe0c5;--red:#ff4d5e;--org:#ffa526;--ok:#2ee07a}
*{box-sizing:border-box}[hidden]{display:none!important}
body{margin:0;min-height:100vh;color:var(--txt);font:15px/1.4 Rajdhani,"Segoe UI",system-ui,sans-serif;letter-spacing:.01em;
background:radial-gradient(1200px 500px at 50% -120px,#0b3a78 0%,transparent 60%),radial-gradient(900px 600px at 100% 100%,#0a2350 0%,transparent 60%),var(--bg);background-attachment:fixed}
body:before{content:"";position:fixed;inset:0;pointer-events:none;background:repeating-linear-gradient(0deg,rgba(255,255,255,.012) 0 1px,transparent 1px 3px);z-index:0}
.frame{position:relative;z-index:1;padding-bottom:58px}
svg.i{width:1em;height:1em;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round;flex:none}
/* header */
header{position:relative;display:flex;align-items:center;gap:20px;padding:18px 28px 20px;border-bottom:1px solid var(--line);overflow:hidden;
background:linear-gradient(180deg,rgba(6,20,44,.9),rgba(4,12,28,.6))}
header:before,header:after{content:"";position:absolute;bottom:-1px;height:3px;width:220px;background:linear-gradient(90deg,var(--org),transparent)}
header:before{left:0}header:after{right:0;transform:scaleX(-1)}
.brand{display:flex;align-items:center;gap:18px;z-index:2}
.logo{display:grid;place-items:center;width:58px;height:58px;font-size:40px;color:#dfe9ff;border-right:1px solid var(--line);padding-right:16px}
#wapen{height:58px}
h1{font-size:34px;font-weight:700;margin:0;line-height:1;letter-spacing:.02em}
.sub{color:#c9d8ee;font-size:16px;margin-top:6px}
.globe{position:absolute;left:50%;top:-105px;width:300px;height:300px;transform:translateX(-50%);border-radius:50%;z-index:1;pointer-events:none;
background:radial-gradient(circle at 50% 62%,#4fb2ff 0%,#1868c9 32%,#0a2f6a 58%,transparent 71%);box-shadow:0 0 90px 20px rgba(40,140,255,.35)}
.globe:before,.globe:after{content:"";position:absolute;left:-90px;right:-90px;top:58%;height:70px;border:1.5px solid rgba(90,180,255,.5);border-radius:50%;transform:rotate(-6deg)}
.globe:after{left:-140px;right:-140px;height:110px;top:52%;border-color:rgba(90,180,255,.22);transform:rotate(4deg)}
.hbtns{margin-left:auto;display:flex;gap:12px;z-index:2;flex-wrap:wrap;justify-content:flex-end}
.hb{display:flex;align-items:center;gap:10px;background:rgba(10,30,60,.85);color:var(--txt);border:1px solid rgba(80,170,255,.55);border-radius:9px;
padding:10px 16px;font:600 16px Rajdhani,"Segoe UI",sans-serif;cursor:pointer;box-shadow:inset 0 0 14px rgba(40,140,255,.18),0 0 12px rgba(40,140,255,.15)}
.hb svg{font-size:22px;color:var(--blue)}.hb:hover{border-color:var(--blue);box-shadow:inset 0 0 18px rgba(40,140,255,.35),0 0 18px rgba(40,140,255,.35)}
.hb:disabled{opacity:.6;cursor:wait}
main{padding:20px 22px;max-width:1700px;margin:auto}
/* KPI */
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:22px}
.kpi{--c:var(--blue);display:flex;align-items:center;gap:18px;padding:16px 20px;border-radius:14px;cursor:pointer;position:relative;
background:linear-gradient(135deg,rgba(14,36,70,.92),rgba(6,18,40,.92));border:1px solid color-mix(in srgb,var(--c) 55%,transparent);
box-shadow:0 0 18px color-mix(in srgb,var(--c) 25%,transparent),inset 0 0 24px color-mix(in srgb,var(--c) 10%,transparent)}
.kpi:hover{box-shadow:0 0 26px color-mix(in srgb,var(--c) 50%,transparent),inset 0 0 24px color-mix(in srgb,var(--c) 18%,transparent)}
.kpi .ic{font-size:46px;color:var(--c);filter:drop-shadow(0 0 8px var(--c));position:relative}
.kpi .ic:after{content:"";position:absolute;left:4px;right:4px;bottom:-8px;height:2px;background:var(--c);box-shadow:0 0 8px var(--c)}
.kpi .v{font-size:38px;font-weight:700;line-height:1}.kpi .l{color:#d3e0f3;font-size:15px;margin-top:4px}
/* panels */
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(520px,1fr));gap:20px;margin-bottom:20px;align-items:start}
.col{display:flex;flex-direction:column;gap:20px;min-width:0}.grid>*{min-width:0}
.panel{position:relative;background:var(--panel);border:1px solid var(--line);border-radius:14px;overflow:hidden;
box-shadow:0 0 22px rgba(20,110,230,.18),inset 0 0 30px rgba(20,110,230,.08);backdrop-filter:blur(4px)}
.panel:before{content:"";position:absolute;top:-1px;left:16px;width:120px;height:3px;background:linear-gradient(90deg,var(--org),transparent);border-radius:2px}
.panel:after{content:"";position:absolute;bottom:-1px;left:30%;right:30%;height:2px;background:linear-gradient(90deg,transparent,var(--blue),transparent);opacity:.7}
.ph{display:flex;align-items:center;gap:14px;padding:14px 20px;cursor:pointer;user-select:none;border-bottom:1px solid var(--line)}
.ph svg.i{font-size:30px;color:var(--blue);filter:drop-shadow(0 0 6px var(--blue))}
.ph h2{margin:0;font-size:20px;font-weight:700;letter-spacing:.03em;text-transform:uppercase}
.ph .chev{margin-left:auto;font-size:22px;color:var(--blue);transition:transform .2s}
.panel.collapsed .chev{transform:rotate(-90deg)}.panel.collapsed .pb{display:none}.panel.collapsed .ph{border-bottom:0}
.pb{padding:4px 12px 12px;overflow:auto}.pb.scroll{max-height:380px}
table{border-collapse:collapse;width:100%;font-size:16px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid rgba(64,160,255,.12);white-space:nowrap}
th{color:#c4d6ee;font-weight:600;cursor:pointer;position:sticky;top:0;background:rgba(9,24,48,.98);z-index:1}
tbody tr:nth-child(odd) td{background:rgba(255,255,255,.015)}
tr.click{cursor:pointer}tr.click:hover td{background:rgba(58,160,255,.12)}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
.src{display:flex;align-items:center;gap:10px}.src svg{font-size:22px;color:#9cc8ff}
.bar{height:7px;background:rgba(255,255,255,.08);border-radius:4px;min-width:120px;overflow:hidden}
.bar i{display:block;height:100%;background:linear-gradient(90deg,#16c96a,var(--ok));box-shadow:0 0 8px var(--ok);border-radius:4px}
.empty{color:var(--mut);text-align:center;padding:22px;display:flex;gap:10px;justify-content:center;align-items:center}
/* filters */
.filters{display:flex;flex-wrap:wrap;gap:10px;margin:10px 0 12px;align-items:center}
input,select,.fb{background:rgba(4,14,32,.9);color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:8px 12px;font:500 15px Rajdhani,"Segoe UI",sans-serif}
input{min-width:280px}.fb{cursor:pointer}.fb:hover,input:focus,select:focus{border-color:var(--blue);outline:none;box-shadow:0 0 10px var(--glow)}
.pill{display:inline-block;padding:1px 10px;border-radius:10px;font-size:13px;font-weight:600}
.ASSIGNED{background:rgba(46,224,122,.15);color:var(--ok);border:1px solid rgba(46,224,122,.4)}
.UNASSIGNED{background:rgba(255,165,38,.12);color:var(--org);border:1px solid rgba(255,165,38,.4)}
.REL{background:rgba(255,77,94,.12);color:var(--red);border:1px solid rgba(255,77,94,.4)}
.count{color:var(--mut);margin-left:auto}
/* footer */
footer{position:fixed;left:0;right:0;bottom:0;z-index:5;display:flex;align-items:center;gap:16px;padding:10px 28px;font-size:16px;
background:linear-gradient(180deg,rgba(4,12,28,.85),rgba(3,9,20,.98));border-top:1px solid var(--line)}
footer:before{content:"";position:absolute;top:-1px;right:0;width:260px;height:3px;background:linear-gradient(270deg,var(--org),transparent)}
footer .pulse{font-size:30px;color:var(--blue)}.ok{color:var(--ok)}.bad{color:var(--red)}
footer .sep{width:1px;height:18px;background:var(--line)}footer .fi{display:flex;align-items:center;gap:8px}
footer .fi svg{font-size:22px}.eq{margin-left:auto;display:flex;gap:3px;align-items:flex-end;height:22px}
.eq i{width:5px;background:var(--blue);box-shadow:0 0 6px var(--blue);border-radius:1px}
.demo{position:relative;z-index:2;background:rgba(255,165,38,.15);color:var(--org);padding:5px 28px;font-size:14px;border-bottom:1px solid rgba(255,165,38,.3)}
@media(max-width:900px){.kpis{grid-template-columns:1fr 1fr;gap:10px}.kpi{padding:12px;gap:10px}.kpi .ic{font-size:30px}.kpi .v{font-size:28px}.kpi .l{font-size:13px}#ftUpd,footer .sep,.eq{display:none}footer{padding:8px 16px}header{padding:14px 16px}.logo{display:none!important}main{padding:14px 12px}.grid{grid-template-columns:1fr}.globe{display:none}h1{font-size:26px}.hb span{display:none}input{min-width:0;flex:1}}
</style></head><body>
<div class="frame">
<div id="demo" class="demo" hidden>Demomodus: dit zijn verzonnen gegevens.</div>
<header>
 <div class="brand"><img id="wapen" alt="" hidden><span class="logo" id="logo"></span>
  <div><h1>Apple Business Manager</h1><div class="sub" id="gen"></div></div></div>
 <div class="globe"></div>
 <div class="hbtns">
  <button class="hb srv-only" id="hdrRefresh" hidden></button>
  <button class="hb srv-only" id="hdrSettings" hidden></button>
  <button class="hb" id="hdrReport"></button>
 </div>
</header>
<main>
<div class="kpis" id="kpis"></div>
<div class="grid">
 <div class="col">
  <div class="panel" data-ic="cart" data-t="Per inkoopbron (reseller)"><div class="pb"><table id="tSrc"></table></div></div>
  <div class="panel" data-ic="cart" data-t="Per bestelling"><div class="pb scroll"><table id="tOrd"></table></div></div>
 </div>
 <div class="col">
  <div class="panel" data-ic="server" data-t="Per MDM-server"><div class="pb"><table id="tSrv"></table></div></div>
  <div class="panel" data-ic="tablet" data-t="Per productfamilie"><div class="pb"><table id="tFam"></table></div></div>
  <div class="panel" data-ic="phone" data-t="Per model"><div class="pb scroll"><table id="tMod"></table></div></div>
 </div>
</div>
<div class="panel" id="acSec" data-ic="shield" data-t="AppleCare" hidden style="margin-bottom:20px"><div class="pb"><div id="ac" style="padding-top:12px"></div></div></div>
<div class="panel" data-ic="list" data-t="Apparaten"><div class="pb">
 <div class="filters">
  <input id="q" placeholder="Zoek serienummer, model, order, IMEI…">
  <select id="fSrc"></select><select id="fStat"></select><select id="fFam"></select><select id="fSrv"></select>
  <button class="fb" id="reset">Wis filters</button><button class="fb" id="exp">Exporteer selectie (CSV)</button>
  <span class="count" id="cnt"></span>
 </div>
 <div style="max-height:70vh;overflow:auto"><table id="tDev"></table></div>
</div></div>
</main>
<footer>
 <span class="pulse" id="ftPulse"></span>
 <span class="fi" id="ftStat"></span><span class="sep"></span><span class="fi" id="ftUpd"></span>
 <span class="eq"><i style="height:6px"></i><i style="height:11px"></i><i style="height:8px"></i><i style="height:16px"></i><i style="height:22px"></i></span>
</footer>
</div>
<script>
const D=__DATA__, W="__WAPEN__";
const P={laptop:'<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>',
users:'<circle cx="9" cy="8" r="3.2"/><circle cx="17" cy="9" r="2.6"/><path d="M3 20c0-3.6 2.7-5.6 6-5.6s6 2 6 5.6M15 14.6c3 0 6 1.4 6 5.4"/>',
x:'<circle cx="12" cy="12" r="9"/><path d="M8.5 8.5l7 7M15.5 8.5l-7 7"/>',
warn:'<path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.4v.1"/>',
refresh:'<path d="M20 12a8 8 0 1 1-2.4-5.7"/><path d="M20.5 4v5h-5"/>',
trophy:'<path d="M7 4h10v5a5 5 0 0 1-10 0z"/><path d="M7 6H4a3 3 0 0 0 3.4 4M17 6h3a3 3 0 0 1-3.4 4M12 14v4M8 21h8M9.5 18h5"/>',
cart:'<path d="M2.5 4h2.5l2.4 11h11.1L21 7.5H6"/><circle cx="9" cy="19.2" r="1.5"/><circle cx="17" cy="19.2" r="1.5"/>',
server:'<rect x="4" y="3.5" width="16" height="7" rx="1.5"/><rect x="4" y="13.5" width="16" height="7" rx="1.5"/><path d="M8 7h.01M8 17h.01M12 7h5M12 17h5"/>',
phone:'<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
tablet:'<rect x="5" y="2.5" width="14" height="19" rx="2"/><path d="M11 18.5h2"/>',
shield:'<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M8.8 12l2.2 2.2 4.2-4.4"/>',
list:'<path d="M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>',
gear:'<circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/>',
chart:'<path d="M4 20V10M10 20V4M16 20v-7M21 20H3"/>',
store:'<path d="M4 9l1.5-5h13L20 9M4 9v11h16V9M4 9h16M9.5 20v-6h5v6"/>',
box:'<path d="M3.5 7.5L12 3.5l8.5 4v9L12 20.5l-8.5-4z"/><path d="M3.5 7.5L12 11.5l8.5-4M12 11.5v9"/>',
hand:'<path d="M3 12l4-3.5 3.5 2.2L15 8l6 4.5-6.5 5.5H9z"/><path d="M10.5 10.7l3 2.3"/>',
check:'<circle cx="12" cy="12" r="9"/><path d="M8 12.3l2.8 2.8L16.3 9.6"/>',
db:'<ellipse cx="12" cy="5.5" rx="7.5" ry="2.8"/><path d="M4.5 5.5v13c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-13M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/>',
pulse:'<path d="M2 13h5l2.5-6 4 11 2.5-5H22"/>',chev:'<path d="M6 9l6 6 6-6"/>'};
const I=n=>`<svg class="i" viewBox="0 0 24 24">${P[n]||""}</svg>`;
const $=id=>document.getElementById(id), esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const nl=n=>n.toLocaleString("nl-NL"), day=s=>(s||"").slice(0,10);
const when=D.generated?new Date(D.generated).toLocaleString("nl-NL"):"";
if(W){$("wapen").src=W;$("wapen").hidden=false;$("logo").hidden=true}else $("logo").innerHTML=I("laptop");
if(D.demo)$("demo").hidden=false;
$("gen").textContent=D.generated?`Gegevens opgehaald: ${when} · ${nl(D.devices.length)} apparaten`:"Nog geen gegevens opgehaald";
$("hdrRefresh").innerHTML=I("refresh")+"<span>Vernieuwen</span>";$("hdrSettings").innerHTML=I("gear")+"<span>Instellingen</span>";$("hdrReport").innerHTML=I("chart")+"<span>Rapportage</span>";
$("ftPulse").innerHTML=I("pulse");
window.abmStatus=(ok,text)=>{$("ftStat").innerHTML=`<span class="${ok?"ok":"bad"}">${I(ok?"check":"x")}</span>${esc(text)}`};
abmStatus(!!D.generated,D.generated?"Synchronisatie: OK":"Nog niet gesynchroniseerd");
$("ftUpd").innerHTML=`<span style="color:#9cc8ff">${I("db")}</span>Laatste update: ${when||"–"}`;
document.querySelectorAll(".panel").forEach(p=>{const h=document.createElement("div");h.className="ph";
 h.innerHTML=I(p.dataset.ic)+`<h2>${esc(p.dataset.t)}</h2><span class="chev">${I("chev")}</span>`;h.onclick=()=>p.classList.toggle("collapsed");p.prepend(h)});

const devs=D.devices, act=devs.filter(d=>!d.vrijgegeven);
const isAss=d=>d.status==="ASSIGNED"&&!d.vrijgegeven;
const state={q:"",bronNaam:"",status:"",productFamily:"",mdmServer:"",ac:"",sort:"addedToOrgDateTime",dir:-1};
const EMPTY=c=>`<tr><td colspan="${c}"><div class="empty">${I("db")}Geen gegevens beschikbaar</div></td></tr>`;
function group(key){const m=new Map();for(const d of devs){const k=d[key]||"(geen)";if(!m.has(k))m.set(k,[]);m.get(k).push(d)}return m}
function bar(a,t){const p=t?Math.round(a/t*100):0;return `<div class="bar" title="${p}% gekoppeld"><i style="width:${p}%"></i></div>`}
function kpi(v,l,f,ic,c){return `<div class="kpi" style="--c:var(--${c})" data-f='${JSON.stringify(f)}'><span class="ic">${I(ic)}</span><div><div class="v">${nl(v)}</div><div class="l">${l}</div></div></div>`}
const srcIcon=t=>I(t==="Reseller"?"store":t==="Apple (direct)"?"box":"hand");

function renderKpis(){
 const ass=act.filter(isAss).length, srcs=new Set(devs.filter(d=>d.bronType==="Reseller").map(d=>d.bronNaam)).size;
 $("kpis").innerHTML=kpi(devs.length,"Apparaten totaal",{},"laptop","blue")+kpi(ass,"Gekoppeld aan MDM",{status:"ASSIGNED"},"users","teal")+
  kpi(act.length-ass,"Nog niet gekoppeld",{status:"UNASSIGNED"},"x","red")+kpi(devs.length-act.length,"Vrijgegeven",{status:"REL"},"warn","org")+
  kpi(srcs,"Resellers",{},"refresh","blue")+kpi(new Set(devs.map(d=>d.orderNumber).filter(Boolean)).size,"Bestellingen",{},"trophy","org");
 $("kpis").querySelectorAll(".kpi").forEach(e=>e.onclick=()=>applyF(JSON.parse(e.dataset.f)));
}
function renderSrc(){
 const rows=[...group("bronNaam")].map(([k,ds])=>{const a=ds.filter(d=>!d.vrijgegeven);return{k,t:ds[0].bronType,id:ds[0].purchaseSourceId,n:ds.length,ass:a.filter(isAss).length,un:a.filter(d=>!isAss(d)).length,rel:ds.length-a.length,o:new Set(ds.map(d=>d.orderNumber).filter(Boolean)).size}}).sort((a,b)=>b.n-a.n);
 $("tSrc").innerHTML="<thead><tr><th>Bron</th><th>ID</th><th class=n>Totaal</th><th class=n>Gekoppeld</th><th class=n>Niet</th><th class=n>Vrijgeg.</th></tr></thead><tbody>"+
  (rows.length?rows.map(r=>`<tr class="click" data-v="${esc(r.k)}"><td><span class="src" title="${esc(r.t)}">${srcIcon(r.t)}${esc(r.k)}</span></td><td>${esc(r.id)}</td><td class="n">${nl(r.n)}</td><td class="n">${nl(r.ass)}</td><td class="n">${nl(r.un)}</td><td class="n">${nl(r.rel)}</td></tr>`).join(""):EMPTY(6))+"</tbody>";
 $("tSrc").querySelectorAll("tr.click").forEach(e=>e.onclick=()=>applyF({bronNaam:e.dataset.v}));
}
function simple(id,key,label){
 const rows=[...group(key)].map(([k,ds])=>({k,n:ds.length,ass:ds.filter(isAss).length})).sort((a,b)=>b.n-a.n);
 $(id).innerHTML=`<thead><tr><th>${label}</th><th class=n>Aantal</th><th class=n>Gekoppeld</th><th></th></tr></thead><tbody>`+(rows.length?rows.map(r=>`<tr class="click" data-v="${esc(r.k)}"><td>${esc(r.k)}</td><td class="n">${nl(r.n)}</td><td class="n">${nl(r.ass)}</td><td style="width:40%">${bar(r.ass,r.n)}</td></tr>`).join(""):EMPTY(4))+"</tbody>";
 if(key!=="deviceModel")$(id).querySelectorAll("tr.click").forEach(e=>e.onclick=()=>applyF({[key]:e.dataset.v==="(geen)"?"":e.dataset.v}));
 else $(id).querySelectorAll("tr.click").forEach(e=>e.onclick=()=>search(e.dataset.v));
}
function renderOrd(){
 const rows=[...group("orderNumber")].map(([k,ds])=>({k,b:ds[0].bronNaam,d:day(ds[0].orderDateTime),n:ds.length,ass:ds.filter(isAss).length})).sort((a,b)=>b.d.localeCompare(a.d));
 $("tOrd").innerHTML="<thead><tr><th>Order</th><th>Bron</th><th>Besteld</th><th class=n>Aantal</th><th class=n>Gekoppeld</th></tr></thead><tbody>"+(rows.length?rows.map(r=>`<tr class="click" data-v="${esc(r.k)}"><td>${esc(r.k)}</td><td>${esc(r.b)}</td><td>${r.d}</td><td class="n">${r.n}</td><td class="n">${r.ass}</td></tr>`).join(""):EMPTY(5))+"</tbody>";
 $("tOrd").querySelectorAll("tr.click").forEach(e=>e.onclick=()=>search(e.dataset.v==="(geen)"?"":e.dataset.v));
}
function renderAC(){
 if(!D.appleCare)return;$("acSec").hidden=false;
 const now=new Date().toISOString().slice(0,10), soon=new Date(Date.now()+90*864e5).toISOString().slice(0,10);
 const w=act.filter(d=>d.appleCareTot), on=w.filter(d=>d.appleCareTot>=now), exp=on.filter(d=>d.appleCareTot<=soon);
 $("ac").innerHTML=`<div class="kpis" style="margin:0">${kpi(on.length,"Lopende dekking",{},"shield","teal")}${kpi(exp.length,"Verloopt binnen 90 dagen",{},"warn","org")}${kpi(w.length-on.length,"Verlopen",{},"x","red")}${kpi(act.length-w.length,"Geen AppleCare-gegevens",{},"db","blue")}</div>`;
 $("ac").querySelectorAll(".kpi")[1].onclick=()=>{applyF({});state.ac="soon";renderDev()};
}
function opts(sel,key,label){const vals=[...new Set(devs.map(d=>d[key]).filter(Boolean))].sort();$(sel).innerHTML=`<option value="">${label}: alle</option>`+vals.map(v=>`<option>${esc(v)}</option>`).join("")}
function search(v){applyF({});$("q").value=v;state.q=v.toLowerCase();renderDev()}
function applyF(f){Object.assign(state,{q:"",bronNaam:"",status:"",productFamily:"",mdmServer:"",ac:""},f);$("q").value="";$("fSrc").value=state.bronNaam;$("fStat").value=state.status;$("fFam").value=state.productFamily;$("fSrv").value=state.mdmServer;renderDev();$("tDev").closest(".panel").classList.remove("collapsed");$("tDev").scrollIntoView({behavior:"smooth"})}
function filtered(){
 const now=new Date().toISOString().slice(0,10), soon=new Date(Date.now()+90*864e5).toISOString().slice(0,10);
 return devs.filter(d=>(!state.bronNaam||d.bronNaam===state.bronNaam)&&(!state.productFamily||d.productFamily===state.productFamily)&&(!state.mdmServer||d.mdmServer===state.mdmServer)&&
  (!state.status||(state.status==="REL"?d.vrijgegeven:(!d.vrijgegeven&&d.status===state.status)))&&(state.ac!=="soon"||(!d.vrijgegeven&&d.appleCareTot>=now&&d.appleCareTot<=soon))&&
  (!state.q||Object.values(d).some(v=>String(v).toLowerCase().includes(state.q))))
  .sort((a,b)=>String(a[state.sort]).localeCompare(String(b[state.sort]),"nl",{numeric:true})*state.dir);
}
const cols=D.cols.filter(c=>D.appleCare||!c[0].startsWith("appleCare"));
function renderDev(){
 const rows=filtered();$("cnt").textContent=nl(rows.length)+" van "+nl(devs.length);
 const head="<thead><tr>"+cols.map(c=>`<th data-k="${c[0]}">${c[1]}${state.sort===c[0]?(state.dir>0?" ▲":" ▼"):""}</th>`).join("")+"</tr></thead>";
 const body=rows.slice(0,2000).map(d=>"<tr>"+cols.map(([k])=>{let v=d[k];if(k==="status")return `<td><span class="pill ${d.vrijgegeven?"REL":v}">${d.vrijgegeven?"vrijgegeven":v==="ASSIGNED"?"gekoppeld":"niet gekoppeld"}</span></td>`;if(/DateTime$/.test(k))v=day(v);return `<td>${esc(v)}</td>`}).join("")+"</tr>").join("");
 $("tDev").innerHTML=head+"<tbody>"+(rows.length?body:EMPTY(cols.length))+(rows.length>2000?`<tr><td colspan="${cols.length}">… ${nl(rows.length-2000)} meer, verfijn je filter of exporteer.</td></tr>`:"")+"</tbody>";
 $("tDev").querySelectorAll("th").forEach(th=>th.onclick=()=>{const k=th.dataset.k;state.dir=state.sort===k?-state.dir:1;state.sort=k;renderDev()});
}
function exportCsv(all){
 const rows=all?devs:filtered(), q=v=>`"${String(v??"").replace(/"/g,'""')}"`;
 const csv="﻿"+[cols.map(c=>q(c[1])).join(";"),...rows.map(d=>cols.map(([k])=>q(d[k])).join(";"))].join("\r\n");
 const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([csv],{type:"text/csv"}));a.download=all?"abm_alle_apparaten.csv":"abm_selectie.csv";a.click();
}
opts("fSrc","bronNaam","Bron");opts("fFam","productFamily","Familie");opts("fSrv","mdmServer","MDM-server");
$("fStat").innerHTML='<option value="">Status: alle</option><option value="ASSIGNED">Gekoppeld</option><option value="UNASSIGNED">Niet gekoppeld</option><option value="REL">Vrijgegeven</option>';
$("fSrc").onchange=e=>{state.bronNaam=e.target.value;renderDev()};$("fFam").onchange=e=>{state.productFamily=e.target.value;renderDev()};
$("fSrv").onchange=e=>{state.mdmServer=e.target.value;renderDev()};$("fStat").onchange=e=>{state.status=e.target.value;renderDev()};
$("q").oninput=e=>{state.q=e.target.value.trim().toLowerCase();renderDev()};$("reset").onclick=()=>applyF({});
$("exp").onclick=()=>exportCsv(false);$("hdrReport").onclick=()=>exportCsv(true);$("hdrReport").title="Alle apparaten exporteren als CSV";
renderKpis();renderSrc();simple("tSrv","mdmServer","MDM-server");simple("tFam","productFamily","Familie");simple("tMod","deviceModel","Model");renderOrd();renderAC();renderDev();
</script></body></html>"""


# --------------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description="Eigen overzicht van je Apple Business Manager-apparaten")
    ap.add_argument("--applecare", action="store_true", help="ook AppleCare-dekking per apparaat ophalen (trager)")
    ap.add_argument("--from-json", metavar="BESTAND", help="rapport maken uit een eerdere ruwe_data.json, zonder API")
    ap.add_argument("--demo", action="store_true", help="proefdraaien met verzonnen data")
    ap.add_argument("--out", metavar="MAP", help="uitvoermap (standaard abm_export_<datum>)")
    args = ap.parse_args()

    if args.demo:
        raw = demo_data()
    elif args.from_json:
        raw = json.loads(Path(args.from_json).read_text(encoding="utf-8"))
    else:
        raw = fetch_all(ABMClient(load_config()), with_applecare=args.applecare)

    out = Path(args.out) if args.out else SCRIPT_DIR / ("abm_export_" + dt.datetime.now().strftime("%Y%m%d_%H%M"))
    out.mkdir(parents=True, exist_ok=True)

    if not args.from_json:
        (out / "ruwe_data.json").write_text(json.dumps(raw, ensure_ascii=False, indent=1), encoding="utf-8")

    names = load_reseller_names()
    new_ids = 0 if args.demo else update_reseller_file(raw["devices"], names)
    enrich(raw, names)
    devices = raw["devices"]

    write_csv(out / "apparaten.csv", devices, [c for c in DEVICE_COLS if raw.get("appleCareFetched") or not c[0].startswith("appleCare")])
    src = per_source(devices)
    write_csv(out / "per_reseller.csv", src, [("bron", "Bron"), ("type", "Type"), ("id", "ID"), ("totaal", "Totaal"),
              ("gekoppeld", "Gekoppeld"), ("nietGekoppeld", "Niet gekoppeld"), ("vrijgegeven", "Vrijgegeven"),
              ("bestellingen", "Bestellingen"), ("eersteToegevoegd", "Eerste toegevoegd"),
              ("laatsteToegevoegd", "Laatste toegevoegd"), ("productfamilies", "Productfamilies")])
    write_csv(out / "per_bestelling.csv", per_order(devices), [("ordernummer", "Ordernummer"), ("bron", "Bron"),
              ("besteldatum", "Besteldatum"), ("toegevoegd", "Toegevoegd"), ("aantal", "Aantal"),
              ("gekoppeld", "Gekoppeld"), ("modellen", "Modellen")])
    (out / "overzicht.html").write_text(build_html(raw), encoding="utf-8")

    # samenvatting in de console
    act = [d for d in devices if not d["vrijgegeven"]]
    ass = sum(d.get("status") == "ASSIGNED" for d in act)
    print("\n================ SAMENVATTING ================")
    print(f"Apparaten totaal   : {len(devices)}")
    print(f"Gekoppeld aan MDM  : {ass}")
    print(f"Niet gekoppeld     : {len(act) - ass}")
    print(f"Vrijgegeven        : {len(devices) - len(act)}")
    print("\nPer inkoopbron:")
    w = max((len(r["bron"]) for r in src), default=10)
    for r in src:
        print(f"  {r['bron']:<{w}}  {r['totaal']:>6} apparaten  {r['gekoppeld']:>6} gekoppeld  {r['nietGekoppeld']:>6} niet")
    print(f"\nUitvoer in: {out}")
    print(f"Open {out / 'overzicht.html'} in je browser.")
    if new_ids:
        print(f"\n{new_ids} nieuwe bron-ID's in {RESELLER_FILE.name} gezet: vul daar de reseller-namen in en draai\n"
              f"  python {Path(__file__).name} --from-json \"{out / 'ruwe_data.json'}\"")


if __name__ == "__main__":
    main()
