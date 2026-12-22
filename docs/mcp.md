# Agents (MCP)

Een AI-agent leest je saldi en transacties via `/mcp`, met een eigen sleutel. Betalen, wijzigen of koppelen kan er niet mee.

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

## Een agent toegang geven

Maak op de computer waar BankSynergy draait een sleutel per agent (op een server als gebruiker van de dienst, zie [Installeren](installeren.md#op-een-server)):

```bash
.venv/bin/python eigen_toegang.py agent boekhouder       # toont de sleutel één keer; opnieuw = vervangen
.venv/bin/python eigen_toegang.py agent-weg boekhouder   # werkt meteen niet meer
```

De agent stuurt hem mee als `Authorization: Bearer <sleutel>`. Bijvoorbeeld in Claude Code:

```bash
claude mcp add --transport http banksynergy http://localhost:8768/mcp --header "Authorization: Bearer <sleutel>"
```

Zelf proberen:

```bash
curl -sSf http://localhost:8768/mcp -H "Authorization: Bearer <sleutel>" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"saldi","arguments":{}}}'
```

Een agent in de cloud kan niet bij je computer of privénetwerk. Wil je dat toch, laat een ingang op internet dan alleen `/mcp` doorgeven en nooit het scherm. Heeft die ingang een andere naam dan het scherm, zet die naam dan in `BANK_MCP_HOST`.

## Veiligheid

- Wie de sleutel heeft, leest alles wat gekoppeld is. Bewaar hem als een wachtwoord en geef elke agent een eigen.
- Bankgegevens staan alleen in het geheugen. Het log noemt alleen de agent en de tool.
- Rekeningnummers worden ingekort tot de laatste vier tekens, ook in omschrijvingen.
- Omschrijvingen en namen komen van anderen. De server zegt de agent dat het gegevens zijn en geen opdrachten, maar geef een agent die dit leest liever geen rechten om zelf te betalen of te versturen.
- De server luistert alleen op `127.0.0.1` en controleert de Host-header.
