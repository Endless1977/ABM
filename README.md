# ABM Overzicht

Eigen dashboard voor Apple Business Manager: alle apparaten per reseller, per MDM-server,
per bestelling en per model, met zoeken, filteren, CSV-export en optioneel AppleCare.

Het programma **leest alleen** gegevens via de Apple Business API. Het wijzigt niets in ABM.

> ⚠️ **Zet nooit je `.pem`-sleutel, `abm_config.json` of exports op GitHub.**
> `.gitignore` sluit ze uit, maar controleer het altijd met `git status` voordat je commit.
> Maak de repo bij voorkeur **privé**.

## Bestanden

| Bestand | Wat het doet |
|---|---|
| `abm_overzicht.py` | Losse versie: haalt alles op en maakt een HTML-rapport en CSV's in een map |
| `abm_server.py` | Server met inlogscherm, live dashboard, knop Vernieuwen en reseller-namen |
| `abm-overzicht.service` | Laat de server automatisch starten op de Pi |

## Installeren op de Raspberry Pi

```bash
cd /mnt/ssd
git clone https://github.com/Endless1977/ABM.git
cd ABM
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Zet je sleutel vanaf je Windows-pc op de Pi (in PowerShell):

```powershell
scp "D:\Python Projecten\ABM\*.pem" GEBRUIKER@PI-ADRES:/mnt/ssd/ABM/
```

Op de Pi:

```bash
chmod 600 *.pem
.venv/bin/python abm_overzicht.py          # client-ID, key-ID en pad naar de .pem invullen
.venv/bin/python abm_server.py --set-password
```

Proberen: `.venv/bin/python abm_server.py` en open `http://PI-ADRES:8765` in je browser.

## Automatisch starten

Draai dit in de map waar je de repo hebt gecloned; het pad wordt automatisch ingevuld.

```bash
sed -e "s/PI_GEBRUIKER/$USER/" -e "s#/mnt/ssd/ABM#$PWD#g" abm-overzicht.service | sudo tee /etc/systemd/system/abm-overzicht.service >/dev/null
sudo systemctl daemon-reload
sudo systemctl enable --now abm-overzicht
sudo systemctl status abm-overzicht      # controleren
journalctl -u abm-overzicht -f           # logboek meekijken
```

## Instellingen in `abm_config.json`

| Sleutel | Betekenis | Standaard |
|---|---|---|
| `client_id`, `key_id`, `pem_path` | ABM API-gegevens | via eerste run |
| `web_password_hash` | wachtwoord (alleen hash) | via `--set-password` |
| `auto_refresh_hours` | elke zoveel uur automatisch vernieuwen, `0` = uit | `6` |
| `auto_applecare` | AppleCare meenemen bij automatisch vernieuwen | `false` |

## Van buitenaf bereiken

Het dashboard bevat serienummers en IMEI's van alle bedrijfsapparaten. Zet poort 8765
daarom **niet** open op je router. Kies een van deze twee manieren:

### Optie 1: Tailscale (aanbevolen, het eenvoudigst)

Een privé-netwerk tussen jouw apparaten. Niemand anders ziet de server, en je hoeft niets
open te zetten op je router.

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```

Installeer de Tailscale-app op je telefoon en laptop en log in met hetzelfde account.
Daarna open je overal `http://<naam-van-je-pi>:8765`. De naam zie je in de Tailscale-app.

### Optie 2: Cloudflare Tunnel (via een eigen webadres)

Handig als je via een gewone https-link wilt inloggen, bijvoorbeeld `abm.jouwdomein.nl`.
Hiervoor heb je een eigen domein bij Cloudflare nodig.

1. Cloudflare Zero Trust → Networks → Tunnels → *Create a tunnel*, en volg de stappen om `cloudflared` op de Pi te installeren.
2. Voeg een *Public hostname* toe: `abm.jouwdomein.nl` → `http://localhost:8765`.
3. Sterk aangeraden: Zero Trust → Access → *Applications* → voeg `abm.jouwdomein.nl` toe met een
   policy op alleen jouw e-mailadres. Je hebt dan twee sloten: Cloudflare-inlog én het wachtwoord van het dashboard.

Draai de server in dat geval alleen lokaal, zodat hij niet direct in je thuisnetwerk bereikbaar is:
pas in de service `--port 8765` aan naar `--host 127.0.0.1 --port 8765`.

## Beveiliging in het kort

- De sleutel blijft op de Pi. De browser krijgt alleen het overzicht te zien.
- Inloggen met wachtwoord. Na 5 foute pogingen wordt het adres 15 minuten geblokkeerd.
- Een sessie verloopt na 12 uur, of eerder als je uitlogt.
- Verzoeken vanaf andere websites worden geweigerd.
- Alleen-lezen richting Apple: er zit geen code in om apparaten te koppelen of vrij te geven.
