# Installeren

Doe eerst [Enable Banking](enable-banking.md). Je hebt dan een Application ID en een `.pem`-bestand.

- [Op je eigen computer](#op-je-eigen-computer): het snelst, alleen bereikbaar op die computer.
- [Op een server](#op-een-server): altijd aan, ook vanaf je telefoon.

## Op je eigen computer

Nodig: Linux of macOS, Python 3.13, `git` en `openssl`. Gebruik Chrome of Edge: Safari weigert op `localhost` zonder HTTPS vaak de inlogcookie.

1. Haal de code op en installeer de pakketten:

   ```bash
   git clone https://github.com/rvartanov/banksynergy
   cd banksynergy
   python3 -m venv .venv
   .venv/bin/pip install --require-hashes --only-binary :all: -r requirements.lock
   ```

2. Zet de sleutel op zijn plek en vul je Application ID in:

   ```bash
   install -d -m 700 ~/.banksynergy
   install -m 600 ~/Downloads/<application-id>.pem ~/.banksynergy/sleutel.pem
   .venv/bin/python eb_sync.py setup --app-id <application-id> --key ~/.banksynergy/sleutel.pem
   ```

   Je ziet "Ingesteld en verbinding met Enable Banking werkt." Verwijder daarna het bestand uit je downloads.

3. Start BankSynergy en laat dit venster open:

   ```bash
   .venv/bin/python bank_mcp.py
   ```

4. Maak in een tweede venster een code:

   ```bash
   .venv/bin/python toegang.py passkey
   ```

5. Open `http://localhost:8768/passkey`, vul de code in en bewaar je passkey. Log daarna in.
6. Kies "Nieuwe bank toevoegen", log in bij je bank en plak de adresregel van de pagina die niet laadt.

Inlogcookies op `localhost` gaan ook naar andere programma's die op deze computer een webpagina aanbieden. Draai daar dus alleen wat je vertrouwt.

Stoppen doe je met Ctrl+C. Je koppelingen en passkey blijven bewaard.

## Op een server

Voor Debian 13. Nodig: een eigen adres met HTTPS dat alleen op je privénetwerk (bijvoorbeeld een VPN) bereikbaar is. In de voorbeelden is dat `bank.example.test`. Zet `https://bank.example.test/koppelen/terug` bij de Redirect URLs van je applicatie in Enable Banking.

1. Als root, de code en de pakketten:

   ```bash
   apt install sudo git openssl python3-venv
   git clone https://github.com/rvartanov/banksynergy /opt/banksynergy
   python3 -m venv /opt/banksynergy/.venv
   /opt/banksynergy/.venv/bin/pip install --require-hashes --only-binary :all: -r /opt/banksynergy/requirements.lock
   ```

2. Een eigen gebruiker, de instellingen en de versleutelde sleutel:

   ```bash
   useradd --system --home-dir /var/lib/banksynergy --shell /usr/sbin/nologin banksynergy
   install -d -m 700 -o banksynergy -g banksynergy /var/lib/banksynergy
   install -d -m 755 /etc/banksynergy
   printf 'EB_APP_ID=<application-id>\nBANK_WEB_URL=https://bank.example.test\n' > /etc/banksynergy/env
   chmod 600 /etc/banksynergy/env
   install -d -m 700 /etc/credstore.encrypted
   systemd-creds encrypt --name=eb-key <sleutel>.pem /etc/credstore.encrypted/banksynergy-eb-key
   ```

   Verwijder daarna het losse `.pem`-bestand.

3. De dienst:

   ```bash
   install -m 644 /opt/banksynergy/deploy/bank-mcp.service /etc/systemd/system/
   systemctl daemon-reload && systemctl enable --now bank-mcp
   ```

4. De proxy met HTTPS. De dienst luistert alleen op `127.0.0.1:8768`. Een voorbeeld voor Caddy staat in [`deploy/Caddyfile.voorbeeld`](../deploy/Caddyfile.voorbeeld). De proxy moet de oorspronkelijke Host-header doorgeven; Caddy doet dat vanzelf. Laat de proxy ook zelf `X-Forwarded-For` zetten en die van de bezoeker weggooien; zonder eigen instelling doet Caddy dat. De rem op mislukte pogingen en het logboek gebruiken dat adres.

5. Een code voor je passkey, als gebruiker van de dienst:

   ```bash
   sudo -u banksynergy env EB_STATE_DIR=/var/lib/banksynergy \
     /opt/banksynergy/.venv/bin/python /opt/banksynergy/toegang.py passkey
   ```

6. Open `https://bank.example.test/passkey`, vul de code in, bewaar je passkey, log in en koppel je bank.

Andere personen, apparaten en agents voeg je daarna in het scherm toe, op de pagina [Toegang](toegang.md).

## Instellingen

Allemaal omgevingsvariabelen; op een server staan ze in `/etc/banksynergy/env`. Herstart na een wijziging.

| Instelling | Standaard | Wat |
|---|---|---|
| `BANK_WEB_URL` | `http://localhost:<poort>` | adres van het scherm. Met `https://`, behalve op `localhost` |
| `BANK_MCP_PORT` | `8768` | poort op deze computer |
| `BANK_MCP_HOST` | leeg | extra naam waaronder een proxy `/mcp` aanbiedt |
| `BANK_LAND` | `NL` | land van de banken in de keuzelijst, zoals `BE` of `DE` |
| `BANK_APP_HOSTS` | leeg | extra adressen, met spaties ertussen, waar een app na OAuth naar terug mag |
| `EB_STATE_DIR` | `~/.banksynergy` | map met de koppelingen, wie erin mag en het logboek |
| `EB_APP_ID` | uit `eb_sync.py setup` | Application ID |
| `EB_PRIVATE_KEY_FILE` | uit `eb_sync.py setup` | pad naar de `.pem`; de meegeleverde dienst zet dit zelf |
| `EB_REDIRECT_URL` | `<BANK_WEB_URL>/koppelen/terug`, op `localhost` `https://localhost:8765/callback` | terugkeeradres, precies zoals bij Enable Banking |

Een passkey hoort bij één adres. Verander je `BANK_WEB_URL`, voeg dan een nieuwe passkey toe.

## Bijwerken

```bash
git -C /opt/banksynergy pull --ff-only
/opt/banksynergy/.venv/bin/pip install --require-hashes --only-binary :all: -r /opt/banksynergy/requirements.lock
systemctl restart bank-mcp
```

Lees eerst [CHANGELOG.md](../CHANGELOG.md). Terug kan met `git checkout <vorige commit>` en opnieuw starten.

## Back-up

Alles wat je nodig hebt staat in de map van `EB_STATE_DIR`, plus de `.pem`. Versleutel de back-up. Zonder back-up kun je ook opnieuw beginnen: nieuwe passkey, banken opnieuw koppelen.

## Bewaking

`GET /health` werkt zonder inlog en toont geen bankgegevens. Je krijgt 200 met `"status": "ok"`, of 503 met `"problem"` als er geen bank gekoppeld is of een toestemming binnen 14 dagen verloopt.

## Problemen

| Je ziet | Doe dit |
|---|---|
| "Onbekende host" | open het scherm op precies het adres van `BANK_WEB_URL` |
| "Dit verzoek is geweigerd" | idem, of geef in de proxy de Host-header door |
| "Inloggen is niet gelukt" | probeer opnieuw; op `localhost` met Chrome of Edge |
| "Te vaak geprobeerd" | wacht tien minuten |
| De bank geeft geen rekeningen door | voeg de rekening eerst toe [bij Enable Banking](enable-banking.md#3-je-rekeningen-koppelen-aan-de-applicatie) |
| "de bank staat nu geen nieuwe verzoeken toe" | de daglimiet van de bank is op, probeer het later |

## Verwijderen

Op een server: `systemctl disable --now bank-mcp` en verwijder `/opt/banksynergy`, `/etc/banksynergy`, `/etc/credstore.encrypted/banksynergy-eb-key`, `/etc/systemd/system/bank-mcp.service` en `/var/lib/banksynergy`. Op je computer: verwijder de map met de code en `~/.banksynergy`. Verwijder daarna de applicatie in het Control Panel van Enable Banking en trek de toestemming in bij je bank.
