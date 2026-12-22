# Opdrachtregel

`eb_sync.py` werkt ook zonder scherm en zonder extra pakketten: alleen Python en `openssl`. Handig voor een script of een administratie.

```bash
python3 eb_sync.py setup --app-id <application-id> --key ~/.banksynergy/sleutel.pem   # eenmalig
python3 eb_sync.py banks                     # exacte banknamen; ander land met --country DE
python3 eb_sync.py link --bank "Voorbeeldbank"   # opent je bank en vraagt daarna om de adresregel
python3 eb_sync.py status                    # hoe lang elke koppeling nog geldt
python3 eb_sync.py fetch --from 2026-12-01 --out bank-uitvoer
```

`fetch` schrijft per keer drie bestanden: `bank-transacties-<datum>.csv`, `bank-saldi-<datum>.csv` en `bank-ruw-<datum>.json` met de antwoorden van de bank. Daar staan je volledige rekeningnummers in; bewaar ze dus privé. Zonder `--from` krijg je de laatste 89 dagen.

## Zonder eigen computer, bijvoorbeeld in een cloudomgeving

Zet `EB_APP_ID`, `EB_PRIVATE_KEY` (de inhoud van de `.pem`; regeleinden mogen als `\n`) en `EB_STATE_DIR` (een map die blijft bestaan) als omgevingsvariabelen. Koppelen gaat dan in twee stappen:

```bash
python3 eb_sync.py link-start --bank "Voorbeeldbank"    # toont het adres van de bank
python3 eb_sync.py link-finish --url "<adresregel na het inloggen>"
```

De code in die adresregel werkt één keer, verloopt snel en is alleen bruikbaar met de privésleutel.

De gebruikte onderdelen van de Enable Banking-API: `/application`, `/aspsps`, `/auth`, `/sessions`, `/accounts/{uid}/transactions` en `/accounts/{uid}/balances` ([documentatie](https://enablebanking.com/docs/api/reference/)).
