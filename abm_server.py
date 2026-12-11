#!/usr/bin/env python3
"""
ABM Overzicht - server
======================

Draait op je Raspberry Pi (of pc), houdt je ABM-sleutel lokaal en serveert het
dashboard in de browser, met inlogscherm, knop "Vernieuwen" en reseller-namen bewerken.

Alleen-lezen: deze server haalt gegevens op bij Apple, maar wijzigt niets in ABM.

Eerste keer:
    python3 abm_overzicht.py              # client-ID, key-ID en .pem instellen (maakt abm_config.json)
    python3 abm_server.py --set-password  # wachtwoord voor het dashboard instellen

Starten:
    python3 abm_server.py                 # http://<pi-adres>:8765
    python3 abm_server.py --demo          # proefdraaien met verzonnen gegevens

Zie README.md voor automatisch starten en veilige toegang van buitenaf.
"""

import argparse
import copy
import csv
import getpass
import hashlib
import hmac
import json
import secrets
import sys
import threading
import time
import traceback
from html import escape as html_escape
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import abm_overzicht as core

CACHE_FILE = core.SCRIPT_DIR / "cache" / "laatste.json"
SESSION_HOURS = 12
MAX_FAILS, BLOCK_MINUTES = 5, 15

state = {"running": False, "message": "", "started": 0, "lastOk": "", "lastError": ""}
lock = threading.Lock()
sessions = {}          # token -> verloopt-tijd
fails = {}             # ip -> (aantal, sinds)
DEMO = False


# --------------------------------------------------------------------------- config / wachtwoord

def read_cfg():
    if core.CONFIG_FILE.exists():
        return json.loads(core.CONFIG_FILE.read_text(encoding="utf-8"))
    return {}


def write_cfg(cfg):
    core.CONFIG_FILE.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 300_000).hex()
    return f"pbkdf2${salt}${h}"


def check_pw(pw, stored):
    try:
        _, salt, _h = stored.split("$")
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(hash_pw(pw, salt), stored)


def set_password():
    cfg = read_cfg()
    pw = getpass.getpass("Nieuw wachtwoord voor het dashboard (min. 12 tekens): ")
    if len(pw) < 12:
        sys.exit("Te kort. Gebruik minstens 12 tekens; het dashboard kan van buitenaf bereikbaar zijn.")
    if getpass.getpass("Nogmaals: ") != pw:
        sys.exit("Wachtwoorden komen niet overeen.")
    cfg["web_password_hash"] = hash_pw(pw)
    write_cfg(cfg)
    print("Wachtwoord opgeslagen (alleen als hash) in abm_config.json.")


# --------------------------------------------------------------------------- data

def load_cache():
    if DEMO:
        return core.demo_data()
    if CACHE_FILE.exists():
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    return None


def enriched():
    raw = load_cache()
    if raw is None:
        return None
    raw = copy.deepcopy(raw)
    return core.enrich(raw, core.load_reseller_names())


def refresh(with_applecare=False):
    with lock:
        if state["running"]:
            return False
        state.update(running=True, started=time.time(), message="Starten...", lastError="")

    def run():
        old_log = core.log
        core.log = lambda m: state.__setitem__("message", m.strip())
        try:
            if DEMO:
                time.sleep(2)
                raw = core.demo_data()
            else:
                raw = core.fetch_all(core.ABMClient(core.load_config()), with_applecare=with_applecare)
            CACHE_FILE.parent.mkdir(exist_ok=True)
            tmp = CACHE_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps(raw, ensure_ascii=False), encoding="utf-8")
            tmp.replace(CACHE_FILE)
            if not DEMO:
                core.update_reseller_file(raw["devices"], core.load_reseller_names())
            state.update(lastOk=core.now_iso(), message=f"Klaar: {len(raw['devices'])} apparaten")
        except SystemExit as e:
            state.update(lastError=str(e), message="Mislukt")
        except Exception as e:
            traceback.print_exc()
            state.update(lastError=f"{e.__class__.__name__}: {e}", message="Mislukt")
        finally:
            core.log = old_log
            state["running"] = False

    threading.Thread(target=run, daemon=True).start()
    return True


def save_reseller_names(new):
    names = core.load_reseller_names()
    types = {}
    raw = load_cache()
    if raw:
        for d in raw["devices"]:
            if d.get("purchaseSourceId"):
                types[d["purchaseSourceId"]] = d.get("purchaseSourceType", "")
    for k, v in new.items():
        k, v = str(k).strip(), str(v).strip()[:100]
        if k:
            names[k] = v
    with core.RESELLER_FILE.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["purchaseSourceId", "naam", "type"])
        for k in sorted(set(names) | set(types)):
            w.writerow([k, names.get(k, ""), types.get(k, "")])


def sources():
    raw = load_cache()
    if not raw:
        return []
    names = core.load_reseller_names()
    agg = {}
    for d in raw["devices"]:
        sid = d.get("purchaseSourceId") or ""
        if not sid:
            continue
        a = agg.setdefault(sid, {"id": sid, "type": core.SOURCE_LABEL.get(d.get("purchaseSourceType"), ""),
                                 "name": names.get(sid, ""), "count": 0})
        a["count"] += 1
    return sorted(agg.values(), key=lambda x: -x["count"])


def auto_refresh_loop(hours):
    while True:
        time.sleep(hours * 3600)
        refresh(read_cfg().get("auto_applecare", False))


# --------------------------------------------------------------------------- HTML-stukken

STYLE = """<style>
body{margin:0;font:16px Rajdhani,"Segoe UI",system-ui,sans-serif;color:#e8f1ff;background:radial-gradient(1000px 500px at 50% -100px,#0b3a78,transparent 60%),#040a17;min-height:100vh}
.box{max-width:380px;margin:14vh auto;background:rgba(10,26,52,.85);border:1px solid rgba(80,170,255,.5);border-radius:14px;padding:30px;box-shadow:0 0 40px rgba(40,140,255,.3)}
h1{font-size:26px;margin:0 0 20px;letter-spacing:.03em}input,button{width:100%;box-sizing:border-box;background:#0f1218;color:#e6e9ef;
border:1px solid #262d3a;border-radius:8px;padding:10px;font:inherit;margin-bottom:12px}button{cursor:pointer;background:#0d3a73;border-color:#3aa0ff;font-weight:600}
.err{color:#f2555a;margin-bottom:12px}.mut{color:#8c96a8}</style>"""

LOGIN = """<!DOCTYPE html><html lang="nl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ABM Overzicht - inloggen</title><link href="https://fonts.googleapis.com/css2?family=Rajdhani:wght@500;600;700&display=swap" rel="stylesheet">""" + STYLE + """</head><body><form class="box" method="post" action="/login">
<h1>ABM Overzicht</h1>__ERR__<input type="password" name="pw" placeholder="Wachtwoord" autofocus autocomplete="current-password">
<button>Inloggen</button></form></body></html>"""


BAR = r"""
<dialog id="setdlg" style="background:#071a36;color:#e8f1ff;border:1px solid rgba(80,170,255,.55);border-radius:14px;padding:22px;max-width:600px;width:92vw;box-shadow:0 0 40px rgba(40,140,255,.35);font:15px Rajdhani,'Segoe UI',sans-serif">
 <h2 style="margin:0 0 4px;font-size:22px;letter-spacing:.03em">INSTELLINGEN</h2>
 <label style="display:flex;gap:8px;align-items:center;margin:14px 0"><input type="checkbox" id="srvac" style="min-width:0;width:auto">AppleCare meenemen bij Vernieuwen (duurt langer)</label>
 <h3 style="margin:16px 0 4px;font-size:17px">Reseller-namen</h3><p style="color:#8fa8c8;margin:0 0 8px">De API geeft alleen nummers. Vul hier de namen in.</p>
 <div id="reslist" style="max-height:45vh;overflow:auto"></div>
 <div style="display:flex;gap:10px;justify-content:space-between;margin-top:16px;flex-wrap:wrap">
  <form method="post" action="/logout" style="margin:0"><button class="fb">Uitloggen</button></form>
  <div style="display:flex;gap:10px"><button id="setcancel" class="fb">Annuleren</button><button id="setsave" class="fb" style="border-color:#3aa0ff;background:#0d3a73">Opslaan</button></div>
 </div>
</dialog>
<style>#setdlg::backdrop{background:rgba(2,8,20,.7)}#reslist input{width:100%;min-width:0}#reslist td{padding:5px 6px}</style>
<script>
(()=>{const $=i=>document.getElementById(i),esc=s=>String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
document.querySelectorAll(".srv-only").forEach(e=>e.hidden=false);
let wasRunning=false;const btn=$("hdrRefresh"),lbl=btn.querySelector("span");
try{$("srvac").checked=localStorage.getItem("abm_ac")==="1"}catch(e){}
async function api(u,o){const r=await fetch(u,Object.assign({headers:{"Content-Type":"application/json"},credentials:"same-origin"},o||{}));if(r.status===401){location.href="/";throw 0}return r.json()}
async function poll(){try{const s=await api("/api/status");
 btn.disabled=s.running;lbl.textContent=s.running?"Bezig...":"Vernieuwen";
 if(s.running)abmStatus(true,s.message||"Synchroniseren...");else if(s.lastError)abmStatus(false,"Fout: "+s.lastError);
 if(wasRunning&&!s.running&&!s.lastError)location.reload();wasRunning=s.running;
 setTimeout(poll,s.running?1500:15000)}catch(e){setTimeout(poll,15000)}}
btn.onclick=async()=>{await api("/api/refresh",{method:"POST",body:JSON.stringify({applecare:$("srvac").checked})});wasRunning=true;poll()};
$("hdrSettings").onclick=async()=>{const l=await api("/api/sources");
 $("reslist").innerHTML=l.length?"<table style='width:100%;border-collapse:collapse'>"+l.map(x=>`<tr><td style="white-space:nowrap">${esc(x.id)}<br><small style="color:#8fa8c8">${esc(x.type)} · ${x.count} app.</small></td><td><input data-id="${esc(x.id)}" value="${esc(x.name)}" placeholder="naam"></td></tr>`).join("")+"</table>":"<p style='color:#8fa8c8'>Nog geen gegevens.</p>";
 $("setdlg").showModal()};
$("setcancel").onclick=()=>$("setdlg").close();
$("setsave").onclick=async()=>{try{localStorage.setItem("abm_ac",$("srvac").checked?"1":"0")}catch(e){}
 const m={};document.querySelectorAll("#reslist input").forEach(i=>m[i.dataset.id]=i.value);
 if(Object.keys(m).length)await api("/api/resellers",{method:"POST",body:JSON.stringify(m)});location.reload()};
poll();})();
</script>"""


# --------------------------------------------------------------------------- HTTP

class Handler(BaseHTTPRequestHandler):
    server_version = "ABMOverzicht"
    sys_version = ""

    # ---- hulpjes
    def ip(self):
        fwd = self.headers.get("CF-Connecting-IP") or self.headers.get("X-Forwarded-For", "")
        return fwd.split(",")[0].strip() or self.client_address[0]

    def send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def json(self, obj, code=200):
        self.send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def redirect(self, to, extra=None):
        self.send(303, "", extra={"Location": to, **(extra or {})})

    def token(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["abm_sess"].value if "abm_sess" in c else None

    def authed(self):
        if self.server.no_login:
            return True
        t = self.token()
        exp = sessions.get(t) if t else None
        if exp and exp > time.time():
            return True
        sessions.pop(t, None)
        return False

    def same_origin(self):
        origin = self.headers.get("Origin")
        if not origin:
            return True
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")
        return origin.split("://", 1)[-1] == host

    def body(self, limit=100_000):
        n = min(int(self.headers.get("Content-Length", 0) or 0), limit)
        return self.rfile.read(n) if n else b""

    def log_message(self, fmt, *args):
        sys.stderr.write(f"{self.ip()} - {fmt % args}\n")

    # ---- routes
    def do_GET(self):
        try:
            self._get()
        except Exception as e:
            self.fail(e)

    def do_POST(self):
        try:
            self._post()
        except Exception as e:
            self.fail(e)

    def fail(self, e):
        traceback.print_exc()
        msg = f"{e.__class__.__name__}: {e}"
        page = (LOGIN.replace("<input", "<input hidden").replace("<button>Inloggen</button>", "")
                .replace("__ERR__", '<div class="err">Er ging iets mis bij het opbouwen van het dashboard:</div>'
                         f'<pre style="white-space:pre-wrap;font-size:13px">{html_escape(msg)}</pre>'
                         '<p class="mut">Meer details: journalctl -u abm-overzicht -n 50 --no-pager</p>'))
        try:
            self.send(500, page)
        except Exception:
            pass

    def _get(self):
        path = self.path.split("?")[0]
        if not self.authed():
            if path.startswith("/api/"):
                return self.json({"error": "niet ingelogd"}, 401)
            return self.send(200, LOGIN.replace("__ERR__", ""))
        if path == "/":
            raw = enriched()
            if raw is None:
                raw = {"generated": "", "devices": [], "servers": [], "appleCareFetched": False}
            html = core.build_html(raw)
            return self.send(200, html.replace("</body>", BAR + "</body>", 1))
        if path == "/api/status":
            return self.json(state)
        if path == "/api/sources":
            return self.json(sources())
        if path == "/healthz":
            return self.send(200, "ok", "text/plain")
        self.send(404, "Niet gevonden", "text/plain")

    def _post(self):
        path = self.path.split("?")[0]
        if not self.same_origin():
            return self.send(403, "Verboden", "text/plain")
        if path == "/login":
            return self.login()
        if path == "/logout":
            sessions.pop(self.token(), None)
            return self.redirect("/", {"Set-Cookie": "abm_sess=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"})
        if not self.authed():
            return self.json({"error": "niet ingelogd"}, 401)
        try:
            data = json.loads(self.body() or b"{}")
        except json.JSONDecodeError:
            return self.json({"error": "ongeldige JSON"}, 400)
        if path == "/api/refresh":
            started = refresh(bool(data.get("applecare")))
            return self.json({"started": started})
        if path == "/api/resellers":
            if not isinstance(data, dict):
                return self.json({"error": "ongeldig"}, 400)
            save_reseller_names(data)
            return self.json({"ok": True})
        self.send(404, "Niet gevonden", "text/plain")

    def login(self):
        ip = self.ip()
        n, since = fails.get(ip, (0, time.time()))
        if time.time() - since >= BLOCK_MINUTES * 60:
            n, since = 0, time.time()
        if n >= MAX_FAILS:
            return self.send(429, LOGIN.replace("__ERR__", f'<div class="err">Te veel pogingen. Probeer het over {BLOCK_MINUTES} minuten opnieuw.</div>'))
        pw = parse_qs(self.body(4096).decode(errors="ignore")).get("pw", [""])[0]
        stored = read_cfg().get("web_password_hash", "")
        if stored and check_pw(pw, stored):
            fails.pop(ip, None)
            t = secrets.token_urlsafe(32)
            sessions[t] = time.time() + SESSION_HOURS * 3600
            secure = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
            return self.redirect("/", {"Set-Cookie": f"abm_sess={t}; Max-Age={SESSION_HOURS*3600}; Path=/; HttpOnly; SameSite=Strict{secure}"})
        fails[ip] = (n + 1, since)
        time.sleep(1)
        self.send(401, LOGIN.replace("__ERR__", '<div class="err">Onjuist wachtwoord.</div>'))


# --------------------------------------------------------------------------- main

def main():
    global DEMO
    ap = argparse.ArgumentParser(description="ABM Overzicht server")
    ap.add_argument("--host", default="0.0.0.0", help="adres om op te luisteren (standaard alle)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--set-password", action="store_true", help="wachtwoord voor het dashboard instellen")
    ap.add_argument("--demo", action="store_true", help="verzonnen gegevens, geen ABM-koppeling")
    ap.add_argument("--no-login", action="store_true", help="zonder wachtwoord; alleen toegestaan met --host 127.0.0.1")
    args = ap.parse_args()

    if args.set_password:
        return set_password()
    DEMO = args.demo
    cfg = read_cfg()

    if args.no_login and args.host not in ("127.0.0.1", "localhost"):
        sys.exit("--no-login mag alleen samen met --host 127.0.0.1.")
    if not args.no_login and not cfg.get("web_password_hash"):
        sys.exit("Nog geen wachtwoord ingesteld. Draai eerst:  python3 abm_server.py --set-password")
    if not DEMO and not cfg.get("client_id"):
        sys.exit("Nog geen ABM-gegevens. Draai eerst eenmalig:  python3 abm_overzicht.py")
    if not DEMO:
        core.resolve_pem(cfg["pem_path"])

    hours = float(cfg.get("auto_refresh_hours", 6))
    if hours > 0 and not DEMO:
        threading.Thread(target=auto_refresh_loop, args=(hours,), daemon=True).start()
        if not CACHE_FILE.exists():
            refresh(cfg.get("auto_applecare", False))

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.no_login = args.no_login
    print(f"ABM Overzicht draait op http://{args.host}:{args.port}  (Ctrl+C om te stoppen)")
    if hours > 0 and not DEMO:
        print(f"Automatisch vernieuwen elke {hours:g} uur.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
