# Wijzigingen

## Niet uitgebracht

- De repository volgt het gedeelde sjabloon: controles op geheimen, privégegevens, namen en onveilige pakketten, wekelijkse updates en een pagina met de toegepaste standaarden (`docs/standards.md`). De app zelf werkt hetzelfde.
- Nieuwe pagina Toegang: personen met een rol, hun passkeys en sessies, sleutels voor agents met rechten en een einddatum, en een logboek. Zie `docs/toegang.md`.
- Apps koppelen met OAuth: de beheerder kiest de rechten in de browser.
- Een sessie duurt hooguit 30 dagen en overleeft een herstart. Na 10 mislukte pogingen is inloggen 10 minuten dicht.
- Let op: `eigen_toegang.py` heet nu `toegang.py`, en een passkey voeg je toe op `/passkey`. Wie de vorige versie zonder MVD gebruikte, geeft het oude `toegang.json` een andere naam, maakt een code met `python3 toegang.py passkey` en maakt nieuwe sleutels voor de agents.
- BankSynergy is een zelfstandige app: inloggen met een eigen passkey en een sleutel per agent (`toegang.py`), zonder MVD. Inloggen via MVD blijft een keuze: `docs/mvd.md`.
- Handleiding van begin tot eind, met het aanmaken van een Enable Banking-applicatie.
- MIT-licentie.
- `BANK_LAND` kiest het land van de banken in het scherm.
- Let op: de standaardmap is nu `~/.banksynergy`. Hernoem een bestaande map, of zet `EB_STATE_DIR` op de oude. `eb_sync.py fetch` haalt standaard 89 dagen op en schrijft naar `bank-uitvoer`.
- Beheerscherm: "Nieuwe bank toevoegen" legt eerst de stap bij Enable Banking uit en toont daarna pas de lijst met banken.
- Beheerscherm: knop om de saldi te verbergen. De keuze blijft op het apparaat bewaard.
- Beheerscherm (`bank_web.py`): saldi en geldigheid per bank, en banken (opnieuw) koppelen in de browser. Inloggen gaat met de passkey van MVD. Staat uit tot `BANK_WEB_CLIENT` is gezet. Zie `docs/mvd.md`.
- Alleen-lezen MCP-server `bank_mcp.py` met de tools `rekeningen`, `saldi` en `transacties`, en toegang per agent met een bewijs van MVD. Zie `docs/mcp.md`.
- Elke transactie in de MCP-server heeft een vast `kenmerk`, om dubbele boekingen te herkennen.
- `eb_sync.py` kan de privésleutel lezen uit het bestand in `EB_PRIVATE_KEY_FILE`.
- `eb_sync.py` geeft ook bij een time-out of ontbrekende verbinding een korte foutmelding in plaats van een traceback.
