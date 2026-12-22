# MCP-server (alleen lezen)

`bank_mcp.py` geeft een agent leestoegang tot de rekeningen die met `eb_sync.py` zijn gekoppeld. Betalen, wijzigen of koppelen kan er niet mee; koppelen doet de beheerder zelf met `eb_sync.py`.

| Tool | Wat |
| --- | --- |
| `rekeningen` | gekoppelde rekeningen en hoeveel dagen de toestemming nog geldt |
| `saldi` | saldo per rekening, eventueel voor één bank |
| `transacties` | transacties van een periode, met filter op bank en zoekwoord |

## Hoe vers zijn de gegevens

Veel banken staan zonder aanwezige gebruiker maar 4 keer per dag ophalen toe en geven dan vaak alleen de laatste 90 dagen ([FAQ Enable Banking](https://enablebanking.com/docs/faq/)). Daarom:

- een antwoord blijft 6 uur in het geheugen; `opgehaald_om` toont het tijdstip;
- met `vers: true` haalt de server opnieuw op als de stand ouder is dan 15 minuten; weigert de bank, dan komt de vorige stand terug met een melding;
- na een fout wacht de server 5 minuten, na een bereikte limiet een uur, voordat hij de bank opnieuw vraagt;
- de server doet nooit alsof er een gebruiker aanwezig is (geen `Psu-*`-headers).

## Veiligheid

- Elke agent heeft een eigen token. Op de server staat alleen een SHA-256-hash (`agents.json` in de state-map). Intrekken werkt direct.
- Bankgegevens staan alleen in het geheugen. Het log noemt alleen de agent en de tool.
- Rekeningnummers worden ingekort tot de laatste vier tekens, ook in omschrijvingen.
- De server luistert alleen op `127.0.0.1` en controleert de Host-header. Zet er een proxy met HTTPS voor die alleen op een privénetwerk bereikbaar is, niet op internet.

## Installeren (Debian 13, Python 3.13)

Als root, met de repo op een vaste commit in `/opt/banksynergy` (eigendom van root):

```bash
useradd --system --home-dir /var/lib/banksynergy --shell /usr/sbin/nologin banksynergy
install -d -m 700 -o banksynergy -g banksynergy /var/lib/banksynergy
python3 -m venv /opt/banksynergy/.venv
/opt/banksynergy/.venv/bin/pip install --require-hashes --only-binary :all: -r /opt/banksynergy/requirements.lock

install -d -m 755 /etc/banksynergy
printf 'EB_APP_ID=<application id>\nBANK_MCP_HOST=bank.example.test\n' > /etc/banksynergy/env
chmod 600 /etc/banksynergy/env
install -d -m 700 /etc/credstore.encrypted
systemd-creds encrypt --name=eb-key <sleutel>.pem /etc/credstore.encrypted/banksynergy-eb-key

# sessions.json van een bestaande koppeling, of opnieuw koppelen met eb_sync.py
install -m 600 -o banksynergy -g banksynergy <sessions.json> /var/lib/banksynergy/sessions.json

install -m 644 /opt/banksynergy/deploy/bank-mcp.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now bank-mcp
```

Verwijder daarna het losse .pem-bestand; bewaar een kopie in een kluis.

## Toegang per agent

```bash
cd /opt/banksynergy
sudo -u banksynergy EB_STATE_DIR=/var/lib/banksynergy .venv/bin/python bank_mcp.py agent toevoegen cfo
sudo -u banksynergy EB_STATE_DIR=/var/lib/banksynergy .venv/bin/python bank_mcp.py agent lijst
sudo -u banksynergy EB_STATE_DIR=/var/lib/banksynergy .venv/bin/python bank_mcp.py agent intrekken cfo
```

`toevoegen` toont het token één keer. De agent verbindt met `https://<naam>/mcp` en de header `Authorization: Bearer <token>`.

## Bewaking en terugdraaien

- `GET /health` (zonder token, zonder bankgegevens) geeft 200 met `"status": "ok"`, of 503 met `"problem"` als er geen koppeling is of een toestemming binnen 14 dagen verloopt.
- Terugdraaien: `systemctl disable --now bank-mcp`. Bij de bank verandert daardoor niets.
