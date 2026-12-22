# MCP-server (alleen lezen)

`bank_mcp.py` geeft een agent leestoegang tot de rekeningen die met `eb_sync.py` zijn gekoppeld. Betalen, wijzigen of koppelen kan er niet mee; koppelen doet de beheerder zelf met `eb_sync.py`.

| Tool | Wat |
| --- | --- |
| `rekeningen` | gekoppelde rekeningen en hoeveel dagen de toestemming nog geldt |
| `saldi` | saldo per rekening, eventueel voor één bank |
| `transacties` | transacties van een periode, met filter op bank en zoekwoord |

Elke transactie heeft een `kenmerk` dat gelijk blijft bij opnieuw ophalen en opnieuw koppelen. Het komt van het volgnummer van de bank (`entry_reference`); geeft de bank dat niet, dan van de inhoud. Een transactie die nog in behandeling is, kan een ander kenmerk krijgen zodra de bank haar definitief boekt; boek daarom alleen op `status` `BOOK`.

## Hoe vers zijn de gegevens

Veel banken staan zonder aanwezige gebruiker maar 4 keer per dag ophalen toe en geven dan vaak alleen de laatste 90 dagen ([FAQ Enable Banking](https://enablebanking.com/docs/faq/)). Daarom:

- een antwoord blijft 6 uur in het geheugen; `opgehaald_om` toont het tijdstip;
- met `vers: true` haalt de server opnieuw op als de stand ouder is dan 15 minuten; weigert de bank, dan komt de vorige stand terug met een melding;
- na een fout wacht de server 5 minuten, na een bereikte limiet een uur, voordat hij de bank opnieuw vraagt;
- de server doet nooit alsof er een gebruiker aanwezig is (geen `Psu-*`-headers).

## Veiligheid

- Een agent komt binnen met een bewijs van MVD voor `service:banksynergy`, 5 minuten geldig (MVD, ADR 0007). De server controleert handtekening, uitgever, doel en geldigheid met `mvd_verify.py`. Er staan geen wachtwoorden of tokens op de server.
- Wie erin mag staat op één plek: in MVD, het recht `core.service.use` op `service:banksynergy` bij een rol. Haal je dat weg, dan werkt een al uitgegeven bewijs nog hooguit 5 minuten.
- Bankgegevens staan alleen in het geheugen. Het log noemt alleen de agent en de tool.
- Rekeningnummers worden ingekort tot de laatste vier tekens, ook in omschrijvingen.
- De server luistert alleen op `127.0.0.1` en controleert de Host-header. Zet er een proxy met HTTPS voor die alleen op een privénetwerk bereikbaar is, of een ingang die alleen het MCP-pad doorgeeft.

## Installeren (Debian 13, Python 3.13)

Als root, met de repo op een vaste commit in `/opt/banksynergy` (eigendom van root):

```bash
useradd --system --home-dir /var/lib/banksynergy --shell /usr/sbin/nologin banksynergy
install -d -m 700 -o banksynergy -g banksynergy /var/lib/banksynergy
python3 -m venv /opt/banksynergy/.venv
/opt/banksynergy/.venv/bin/pip install --require-hashes --only-binary :all: -r /opt/banksynergy/requirements.lock

install -d -m 755 /etc/banksynergy
printf 'EB_APP_ID=<application id>\nBANK_MCP_HOST=bank.example.test\nMVD_ISSUER=https://mvd.example.test\n' > /etc/banksynergy/env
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

De beheerder registreert in MVD eenmalig de dienst `banksynergy` en geeft een rol het recht `core.service.use` op `service:banksynergy`. De agent ruilt daarna het eigen MVD-token voor een bewijs en gebruikt dat:

```bash
BEWIJS=$(curl -sSf https://mvd.example.test/oidc/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  --data-urlencode audience=service:banksynergy \
  --data-urlencode subject_token="$MVD_TOKEN" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

curl -sSf https://bank.example.test/mcp -H "Authorization: Bearer $BEWIJS" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"saldi","arguments":{}}}'
```

## Opnieuw koppelen

Na opnieuw koppelen met `eb_sync.py` moet de nieuwe `sessions.json` ook naar `/var/lib/banksynergy/` (zie Installeren). De server leest het bestand bij elk verzoek; herstarten hoeft niet.

## Bewaking en terugdraaien

- `GET /health` (zonder token, zonder bankgegevens) geeft 200 met `"status": "ok"`, of 503 met `"problem"` als er geen koppeling is of een toestemming binnen 14 dagen verloopt.
- Terugdraaien: `systemctl disable --now bank-mcp`. Bij de bank verandert daardoor niets.
