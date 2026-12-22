# coo-bank-sync

Haalt banktransacties en saldi op via [Enable Banking](https://enablebanking.com) (PSD2, alleen-lezen) en schrijft ze naar CSV en JSON. Bedoeld als invoer voor een persoonlijk huishoudboek dat door een Claude-sessie wordt bijgehouden.

- Eén bestand, `eb_sync.py`, alleen Python-standaardbibliotheek. Ondertekenen gaat via de `openssl`-opdracht.
- Optioneel: `bank_mcp.py`, een alleen-lezen MCP-server waarmee een agent saldi en transacties kan opvragen. Zie [docs/mcp.md](docs/mcp.md). Het beheerscherm staat in [docs/scherm.md](docs/scherm.md).
- Gebruikt Enable Banking in **restricted mode**: gratis, alleen voor eigen rekeningen die in het Control Panel aan de applicatie zijn gekoppeld, niet-commercieel gebruik.
- Kan geen betalingen doen: alleen de endpoints `/aspsps`, `/auth`, `/sessions`, `/accounts/{uid}/transactions` en `/accounts/{uid}/balances` worden gebruikt.

## Wat waar staat

| Wat | Waar | In deze repo? |
| --- | --- | --- |
| Code, tests, documentatie | deze repo | ja |
| Application ID | `EB_APP_ID` (cloud) of `~/.cfo-enablebanking/config.json` (lokaal) | nee |
| Privésleutel (.pem) | `EB_PRIVATE_KEY` (cloud, PEM-inhoud, regeleinden mogen als `\n`) of pad in `config.json` (lokaal) | **nooit** |
| Koppelingen (session_id, account-uid's, geldig tot) | `$EB_STATE_DIR/sessions.json` (standaard `~/.cfo-enablebanking`) | **nooit** |
| Opgehaalde transacties | map van `fetch --out` | **nooit** |

`.gitignore` sluit `*.pem`, `*.csv`, `*.json` en de state-map uit. Een session_id is alleen bruikbaar in combinatie met de privésleutel.

## Eenmalig: Enable Banking-applicatie

1. Account op enablebanking.com, Control Panel, API Applications, nieuwe applicatie, omgeving **Production**.
2. Redirect-URL: `https://localhost:8765/callback` (die pagina hoeft niet te bestaan; de code staat in de adresregel).
3. Het .pem-bestand dat de browser downloadt is de privésleutel. Noteer het Application ID.
4. "Activate by linking accounts": koppel de eigen rekeningen. De applicatie staat dan in restricted mode.

## Gebruik in de cloud (Claude-cloudomgeving)

Omgeving met netwerktoegang tot `api.enablebanking.com` en deze variabelen, door de beheerder zelf ingevuld in de omgevingsinstellingen:

- `EB_APP_ID`: Application ID
- `EB_PRIVATE_KEY`: inhoud van het .pem-bestand
- `EB_STATE_DIR`: een map die tussen sessies blijft bestaan (bijv. de gedeelde projectmap), want cloudcontainers zijn tijdelijk

Koppelen (per bank, elke ~180 dagen opnieuw):

```bash
python3 eb_sync.py banks                         # exacte banknamen (N26 eventueel met --country DE)
python3 eb_sync.py link-start --bank "ING"       # print de bank-URL
# de beheerder opent de URL, keurt goed in de bank-app, en geeft de terug-URL (localhost?code=...&state=...)
python3 eb_sync.py link-finish --url "<terug-URL>"
```

De code in de terug-URL is eenmalig, verloopt binnen minuten en werkt alleen met de privésleutel.

Ophalen:

```bash
python3 eb_sync.py status
python3 eb_sync.py fetch --from 2026-12-01 --out /pad/naar/uitvoer
```

Uitvoer per run: `bank-transacties-<datum>.csv` (bank, rekening, datum, bedrag, valuta, tegenpartij, tegenrekening, omschrijving, status, id), `bank-saldi-<datum>.csv` en `bank-ruw-<datum>.json` (ruwe API-antwoorden).

## Gebruik lokaal (eigen computer)

```bash
python3 eb_sync.py setup --app-id <APPLICATION_ID> --key ~/pad/naar/sleutel.pem
python3 eb_sync.py link --bank "ING"     # interactief: opent de browser en vraagt om de terug-URL
python3 eb_sync.py fetch
```

## Onderhoud

- Tests (offline, met een tijdelijke testsleutel): eerst `pip install --require-hashes -r requirements.lock` in een venv, dan `python3 -m unittest discover -s tests -v`. CI draait ze bij elke push en PR.
- `requirements.lock` bijwerken: `uv pip compile requirements.txt -o requirements.lock --generate-hashes --no-header --python-version 3.13 --exclude-newer <datum van een week geleden>`.
- Toestemming verloopt per bank (meestal 180 dagen; `status` toont de resterende dagen). Daarna opnieuw `link-start`/`link-finish`.
- Bekende beperkingen: creditcards van ABN AMRO (ICS) zitten niet in de PSD2-koppeling. Banken kunnen sessies eerder intrekken; `fetch` geeft dan een fout met de HTTP-status.
- API-documentatie: https://enablebanking.com/docs/api/reference/
- Wijzigingen via een branch en pull request.
