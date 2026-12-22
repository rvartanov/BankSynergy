# coo-bank-sync

Klein hulpmiddel dat banktransacties ophaalt via Enable Banking (alleen-lezen). Zie README.md.

- Deze repo is **openbaar**. Nooit sleutels, session_id's, IBAN's, namen, bedragen of andere persoonlijke gegevens committen, ook niet in tests, issues of PR-teksten. Gebruik verzonnen voorbeelden.
- `eb_sync.py`: alleen Python-standaardbibliotheek plus `openssl`. `bank_mcp.py` gebruikt daarnaast `mcp` en `cryptography`, vastgezet in `requirements.lock`. Voeg geen andere afhankelijkheden toe zonder reden. `mvd_verify.py` is overgenomen uit MVD: niet hier aanpassen.
- Alleen-lezen houden: geen endpoints voor betalingen (`/payments`) toevoegen.
- Draai `python3 -m unittest discover -s tests -v` voor elke PR. Tests mogen geen netwerk gebruiken.
- Antwoord in het Nederlands.
