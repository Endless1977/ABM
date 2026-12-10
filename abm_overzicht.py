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
<style>
:root{--bg:#0f1218;--panel:#171c25;--line:#262d3a;--txt:#e6e9ef;--mut:#8c96a8;--acc:#4ea1ff;--ok:#3ecf8e;--warn:#f5a524;--bad:#f2555a}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--txt)}
header{display:flex;align-items:center;gap:14px;padding:18px 24px;border-bottom:1px solid var(--line)}
header img{height:46px}header h1{font-size:20px;margin:0}header .sub{color:var(--mut);font-size:12px}
main{padding:20px 24px;max-width:1600px;margin:auto}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px;cursor:pointer}
.kpi:hover{border-color:var(--acc)}.kpi .v{font-size:26px;font-weight:650}.kpi .l{color:var(--mut);font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:16px;margin-bottom:20px}
section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px;overflow:auto}
section h2{font-size:14px;margin:0 0 10px;color:var(--mut);font-weight:600;text-transform:uppercase;letter-spacing:.04em}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--mut);font-weight:600;cursor:pointer;position:sticky;top:0;background:var(--panel)}
tr.click{cursor:pointer}tr.click:hover td{background:#1e2531}
td.n{text-align:right;font-variant-numeric:tabular-nums}
.bar{height:6px;background:var(--line);border-radius:3px;min-width:80px;overflow:hidden}.bar i{display:block;height:100%;background:var(--ok)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;align-items:center}
input,select,button{background:#0f1218;color:var(--txt);border:1px solid var(--line);border-radius:7px;padding:7px 10px;font:inherit}
input{min-width:260px}button{cursor:pointer}button:hover{border-color:var(--acc)}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px}
.ASSIGNED{background:#123a2a;color:var(--ok)}.UNASSIGNED{background:#3a2c10;color:var(--warn)}.REL{background:#3a1416;color:var(--bad)}
.count{color:var(--mut);margin-left:auto}#devwrap{max-height:70vh;overflow:auto}
.demo{background:#3a2c10;color:var(--warn);padding:6px 24px;font-size:13px}
</style></head><body>
<div id="demo" class="demo" hidden>Demomodus: dit zijn verzonnen gegevens.</div>
<header><img id="wapen" alt="" hidden><div><h1>Apple Business Manager – overzicht</h1><div class="sub" id="gen"></div></div></header>
<main>
<div class="kpis" id="kpis"></div>
<div class="grid">
 <section><h2>Per inkoopbron (reseller)</h2><table id="tSrc"></table></section>
 <section><h2>Per MDM-server</h2><table id="tSrv"></table><h2 style="margin-top:16px">Per productfamilie</h2><table id="tFam"></table></section>
</div>
<div class="grid">
 <section><h2>Per bestelling</h2><div style="max-height:360px;overflow:auto"><table id="tOrd"></table></div></section>
 <section><h2>Per model</h2><div style="max-height:360px;overflow:auto"><table id="tMod"></table></div></section>
</div>
<section id="acSec" hidden><h2>AppleCare</h2><div id="ac"></div></section>
<section style="margin-top:20px"><h2>Apparaten</h2>
 <div class="filters">
  <input id="q" placeholder="Zoek serienummer, model, order, IMEI…">
  <select id="fSrc"></select><select id="fStat"></select><select id="fFam"></select><select id="fSrv"></select>
  <button id="reset">Wis filters</button><button id="exp">Exporteer selectie (CSV)</button>
  <span class="count" id="cnt"></span>
 </div>
 <div id="devwrap"><table id="tDev"></table></div>
</section>
</main>
<script>
const D=__DATA__, W="__WAPEN__";
const $=id=>document.getElementById(id), esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const nl=n=>n.toLocaleString("nl-NL"), day=s=>(s||"").slice(0,10);
if(W){$("wapen").src=W;$("wapen").hidden=false}
if(D.demo)$("demo").hidden=false;
$("gen").textContent="Gegevens opgehaald: "+new Date(D.generated).toLocaleString("nl-NL")+" · "+nl(D.devices.length)+" apparaten";
const devs=D.devices, act=devs.filter(d=>!d.vrijgegeven);
const isAss=d=>d.status==="ASSIGNED"&&!d.vrijgegeven;
const state={q:"",bronNaam:"",status:"",productFamily:"",mdmServer:"",sort:"addedToOrgDateTime",dir:-1};

function group(key){const m=new Map();for(const d of devs){const k=d[key]||"(geen)";if(!m.has(k))m.set(k,[]);m.get(k).push(d)}return m}
function bar(a,t){const p=t?Math.round(a/t*100):0;return `<div class="bar" title="${p}% gekoppeld"><i style="width:${p}%"></i></div>`}
function kpi(v,l,f){return `<div class="kpi" data-f='${JSON.stringify(f)}'><div class="v">${nl(v)}</div><div class="l">${l}</div></div>`}

function renderKpis(){
 const ass=act.filter(isAss).length, srcs=new Set(devs.filter(d=>d.bronType==="Reseller").map(d=>d.bronNaam)).size;
 $("kpis").innerHTML=kpi(devs.length,"Apparaten totaal",{})+kpi(ass,"Gekoppeld aan MDM",{status:"ASSIGNED"})+
  kpi(act.length-ass,"Nog niet gekoppeld",{status:"UNASSIGNED"})+kpi(devs.length-act.length,"Vrijgegeven",{status:"REL"})+
  kpi(srcs,"Resellers",{})+kpi(new Set(devs.map(d=>d.orderNumber).filter(Boolean)).size,"Bestellingen",{});
 document.querySelectorAll(".kpi").forEach(e=>e.onclick=()=>applyF(JSON.parse(e.dataset.f)));
}
function renderSrc(){
 const rows=[...group("bronNaam")].map(([k,ds])=>{const a=ds.filter(d=>!d.vrijgegeven);return{k,t:ds[0].bronType,id:ds[0].purchaseSourceId,n:ds.length,ass:a.filter(isAss).length,un:a.filter(d=>!isAss(d)).length,rel:ds.length-a.length,o:new Set(ds.map(d=>d.orderNumber).filter(Boolean)).size,last:ds.map(d=>day(d.addedToOrgDateTime)).sort().pop()}}).sort((a,b)=>b.n-a.n);
 $("tSrc").innerHTML="<tr><th>Bron</th><th>Type</th><th>ID</th><th>Totaal</th><th>Gekoppeld</th><th>Niet</th><th>Vrijgeg.</th><th>Orders</th><th>Laatst toegevoegd</th><th></th></tr>"+
  rows.map(r=>`<tr class="click" data-v="${esc(r.k)}"><td>${esc(r.k)}</td><td>${esc(r.t)}</td><td>${esc(r.id)}</td><td class="n">${nl(r.n)}</td><td class="n">${nl(r.ass)}</td><td class="n">${nl(r.un)}</td><td class="n">${nl(r.rel)}</td><td class="n">${nl(r.o)}</td><td>${r.last}</td><td>${bar(r.ass,r.n-r.rel)}</td></tr>`).join("");
 $("tSrc").querySelectorAll("tr.click").forEach(e=>e.onclick=()=>applyF({bronNaam:e.dataset.v}));
}
function simple(id,key,label){
 const rows=[...group(key)].map(([k,ds])=>({k,n:ds.length,ass:ds.filter(isAss).length})).sort((a,b)=>b.n-a.n);
 $(id).innerHTML=`<tr><th>${label}</th><th>Aantal</th><th>Gekoppeld</th><th></th></tr>`+rows.map(r=>`<tr class="click" data-v="${esc(r.k)}"><td>${esc(r.k)}</td><td class="n">${nl(r.n)}</td><td class="n">${nl(r.ass)}</td><td>${bar(r.ass,r.n)}</td></tr>`).join("");
 if(key!=="deviceModel")$(id).querySelectorAll("tr.click").forEach(e=>e.onclick=()=>applyF({[key]:e.dataset.v==="(geen)"?"":e.dataset.v}));
 else $(id).querySelectorAll("tr.click").forEach(e=>e.onclick=()=>{applyF({});$("q").value=e.dataset.v;state.q=e.dataset.v.toLowerCase();renderDev()});
}
function renderOrd(){
 const rows=[...group("orderNumber")].map(([k,ds])=>({k,b:ds[0].bronNaam,d:day(ds[0].orderDateTime),n:ds.length,ass:ds.filter(isAss).length})).sort((a,b)=>b.d.localeCompare(a.d));
 $("tOrd").innerHTML="<tr><th>Order</th><th>Bron</th><th>Besteld</th><th>Aantal</th><th>Gekoppeld</th></tr>"+rows.map(r=>`<tr class="click" data-v="${esc(r.k)}"><td>${esc(r.k)}</td><td>${esc(r.b)}</td><td>${r.d}</td><td class="n">${r.n}</td><td class="n">${r.ass}</td></tr>`).join("");
 $("tOrd").querySelectorAll("tr.click").forEach(e=>e.onclick=()=>{applyF({});const v=e.dataset.v==="(geen)"?"":e.dataset.v;$("q").value=v;state.q=v.toLowerCase();renderDev()});
}
function renderAC(){
 if(!D.appleCare)return;$("acSec").hidden=false;$("acSec").style.marginBottom="20px";
 const now=new Date().toISOString().slice(0,10), soon=new Date(Date.now()+90*864e5).toISOString().slice(0,10);
 const w=act.filter(d=>d.appleCareTot), on=w.filter(d=>d.appleCareTot>=now), exp=on.filter(d=>d.appleCareTot<=soon);
 $("ac").innerHTML=`<div class="kpis" style="margin:0">${kpi(on.length,"Lopende dekking",{})}${kpi(exp.length,"Verloopt binnen 90 dagen",{})}${kpi(w.length-on.length,"Verlopen",{})}${kpi(act.length-w.length,"Geen AppleCare-gegevens",{})}</div>`;
 const ks=$("ac").querySelectorAll(".kpi");ks[1].onclick=()=>{applyF({});state.ac="soon";renderDev()};
}
function opts(sel,key,label){const vals=[...new Set(devs.map(d=>d[key]).filter(Boolean))].sort();$(sel).innerHTML=`<option value="">${label}: alle</option>`+vals.map(v=>`<option>${esc(v)}</option>`).join("")}
function applyF(f){Object.assign(state,{q:"",bronNaam:"",status:"",productFamily:"",mdmServer:"",ac:""},f);$("q").value="";$("fSrc").value=state.bronNaam;$("fStat").value=state.status;$("fFam").value=state.productFamily;$("fSrv").value=state.mdmServer;renderDev();$("tDev").scrollIntoView({behavior:"smooth"})}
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
 const head="<tr>"+cols.map(c=>`<th data-k="${c[0]}">${c[1]}${state.sort===c[0]?(state.dir>0?" ▲":" ▼"):""}</th>`).join("")+"</tr>";
 const body=rows.slice(0,2000).map(d=>"<tr>"+cols.map(([k])=>{let v=d[k];if(k==="status")return `<td><span class="pill ${d.vrijgegeven?"REL":v}">${d.vrijgegeven?"vrijgegeven":v==="ASSIGNED"?"gekoppeld":"niet gekoppeld"}</span></td>`;if(/DateTime$/.test(k))v=day(v);return `<td>${esc(v)}</td>`}).join("")+"</tr>").join("");
 $("tDev").innerHTML=head+body+(rows.length>2000?`<tr><td colspan="${cols.length}">… ${nl(rows.length-2000)} meer, verfijn je filter of exporteer.</td></tr>`:"");
 $("tDev").querySelectorAll("th").forEach(th=>th.onclick=()=>{const k=th.dataset.k;state.dir=state.sort===k?-state.dir:1;state.sort=k;renderDev()});
}
function exportCsv(){
 const rows=filtered(), q=v=>`"${String(v??"").replace(/"/g,'""')}"`;
 const csv="﻿"+[cols.map(c=>q(c[1])).join(";"),...rows.map(d=>cols.map(([k])=>q(d[k])).join(";"))].join("\r\n");
 const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([csv],{type:"text/csv"}));a.download="abm_selectie.csv";a.click();
}
opts("fSrc","bronNaam","Bron");opts("fFam","productFamily","Familie");opts("fSrv","mdmServer","MDM-server");
$("fStat").innerHTML='<option value="">Status: alle</option><option value="ASSIGNED">Gekoppeld</option><option value="UNASSIGNED">Niet gekoppeld</option><option value="REL">Vrijgegeven</option>';
$("fSrc").onchange=e=>{state.bronNaam=e.target.value;renderDev()};$("fFam").onchange=e=>{state.productFamily=e.target.value;renderDev()};
$("fSrv").onchange=e=>{state.mdmServer=e.target.value;renderDev()};$("fStat").onchange=e=>{state.status=e.target.value;renderDev()};
$("q").oninput=e=>{state.q=e.target.value.trim().toLowerCase();renderDev()};$("reset").onclick=()=>applyF({});$("exp").onclick=exportCsv;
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
