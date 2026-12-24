# BankSynergy

Zelfstandige app: banksaldi en transacties lezen via Enable Banking, met een scherm en een MCP-server. Zie README.md. Blootstelling: intern ([SECURITY.md](SECURITY.md)).

- Deze repo is **openbaar**. Nooit sleutels, session_id's, IBAN's, namen, bedragen of andere persoonlijke gegevens committen, ook niet in tests, issues of PR-teksten. Gebruik verzonnen voorbeelden en neutrale namen (`bank.example.test`, `boekhouder`), geen namen van mensen, agents of machines.
- `eb_sync.py`: alleen Python-standaardbibliotheek plus `openssl`. De rest gebruikt `mcp`, `cryptography`, `pyjwt` en `webauthn`, vastgezet in `requirements.lock`. Voeg geen andere afhankelijkheden toe zonder reden. `mvd_verify.py` is overgenomen uit MVD: niet hier aanpassen.
- De app werkt zonder MVD (`toegang.py`, `passkeys.py`, `mcp_oauth.py`, `toegang_web.py`). Inloggen via MVD is een keuze die moet blijven werken; dan is MVD de enige plek voor personen en rechten.
- `bank_web.py` (het scherm) heeft geen JavaScript, behalve `web/passkey.js` op de twee passkeypagina's. `web/ds/` is overgenomen uit het design system: niet hier aanpassen; `web/app.css` gebruikt alleen tokens daaruit. Teksten staan in `teksten.py`, in het Nederlands en Engels.
- Alleen-lezen houden: geen endpoints voor betalingen (`/payments`) toevoegen.
- Verandert gedrag, een instelling of een opdracht, werk dan in dezelfde PR de documentatie en `CHANGELOG.md` bij.
- Draai `python3 -m unittest discover -s tests -v` voor elke PR. Tests mogen geen netwerk gebruiken. Draai ook `uvx ruff@0.16.9 check`.
- Eén onderwerp per branch en pull request, vanaf een verse `origin/main`. Samenvoegen alleen als alle controles groen zijn; een lege lijst is niet groen. Lees `git status` voor elke commit.
- Een wijziging aan inloggen, toegang, sleutels of wat van buiten bereikbaar is, krijgt voor het samenvoegen een tweede beoordeling.
- Zet niets in de weg van post-quantumversleuteling: beperk de TLS-groepen niet; nieuwe versleuteling op schijf gebruikt sleutels van 256 bits.
- De gedeelde standaarden gelden ook hier: [docs/standards.md](docs/standards.md) zegt welke versie is toegepast en waar deze app afwijkt.
- Er is nog geen eigen beeldmerk. Teken er nooit zelf een: de beheerder kiest.
- Antwoord in het Nederlands.
