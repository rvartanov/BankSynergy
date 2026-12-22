# BankSynergy

Zelfstandige app: banksaldi en transacties lezen via Enable Banking, met een scherm en een MCP-server. Zie README.md.

- Deze repo is **openbaar**. Nooit sleutels, session_id's, IBAN's, namen, bedragen of andere persoonlijke gegevens committen, ook niet in tests, issues of PR-teksten. Gebruik verzonnen voorbeelden en neutrale namen (`bank.example.test`, `boekhouder`), geen namen van mensen, agents of machines.
- `eb_sync.py`: alleen Python-standaardbibliotheek plus `openssl`. De rest gebruikt `mcp`, `cryptography`, `pyjwt` en `webauthn`, vastgezet in `requirements.lock`. Voeg geen andere afhankelijkheden toe zonder reden. `mvd_verify.py` is overgenomen uit MVD: niet hier aanpassen.
- De app werkt zonder MVD (`toegang.py`, `passkeys.py`, `mcp_oauth.py`, `toegang_web.py`). Inloggen via MVD is een keuze die moet blijven werken; dan is MVD de enige plek voor personen en rechten.
- `bank_web.py` (het scherm) heeft geen JavaScript, behalve `web/passkey.js` op de twee passkeypagina's. `web/ds/` is overgenomen uit het design system: niet hier aanpassen; `web/app.css` gebruikt alleen tokens daaruit. Teksten staan in `teksten.py`, in het Nederlands en Engels.
- Alleen-lezen houden: geen endpoints voor betalingen (`/payments`) toevoegen.
- Verandert gedrag, een instelling of een opdracht, werk dan in dezelfde PR de documentatie en `CHANGELOG.md` bij.
- Draai `python3 -m unittest discover -s tests -v` voor elke PR. Tests mogen geen netwerk gebruiken.
- Antwoord in het Nederlands.
