# coo-bank-sync

Klein hulpmiddel dat banktransacties ophaalt via Enable Banking (alleen-lezen). Zie README.md.

- Deze repo is **openbaar**. Nooit sleutels, session_id's, IBAN's, namen, bedragen of andere persoonlijke gegevens committen, ook niet in tests, issues of PR-teksten. Gebruik verzonnen voorbeelden.
- `eb_sync.py`: alleen Python-standaardbibliotheek plus `openssl`. `bank_mcp.py` gebruikt daarnaast `mcp`, `cryptography` en `pyjwt`, vastgezet in `requirements.lock`. Voeg geen andere afhankelijkheden toe zonder reden. `mvd_verify.py` is overgenomen uit MVD: niet hier aanpassen.
- `bank_web.py` (beheerscherm) heeft geen JavaScript. `web/ds/` is overgenomen uit het design system: niet hier aanpassen; `web/app.css` gebruikt alleen tokens daaruit. Teksten staan in `TEKST`, in het Nederlands en Engels.
- Alleen-lezen houden: geen endpoints voor betalingen (`/payments`) toevoegen.
- Draai `python3 -m unittest discover -s tests -v` voor elke PR. Tests mogen geen netwerk gebruiken.
- Antwoord in het Nederlands.
