# BankSynergy

Je banksaldi en transacties op één plek, op je eigen computer of server. Alleen lezen: betalen kan er niet mee.

- **Scherm** in de browser: saldi per bank, hoe lang de toestemming nog geldt, banken koppelen en regelen wie erin mag. Inloggen gaat met een passkey. Met "Verberg saldo" zet je de bedragen uit beeld.
- **Voor AI-agents**: een MCP-server waarmee een agent met eigen rechten saldi en transacties leest, via OAuth of een sleutel.
- **Voor je administratie**: transacties naar CSV en JSON met één opdracht.

De banken bereik je via [Enable Banking](https://enablebanking.com), een vergunde dienst voor de Europese bankregels (PSD2). Je maakt daar een eigen account; er zit geen andere partij tussen.

## Beginnen

1. [Maak een Enable Banking-applicatie](docs/enable-banking.md) en koppel daar je rekeningen.
2. [Installeer BankSynergy](docs/installeren.md) op je eigen computer of op een server.
3. Open het scherm, voeg je passkey toe en koppel je bank.

Nodig: Linux of macOS, Python 3.13 en de opdracht `openssl`. Windows wordt niet ondersteund.

## Documentatie

| Pagina | Wat |
|---|---|
| [Enable Banking](docs/enable-banking.md) | account en applicatie maken, rekeningen koppelen, sleutel bewaren |
| [Installeren](docs/installeren.md) | op je computer of op een server, instellingen, bijwerken, back-up, verwijderen |
| [Het scherm](docs/scherm.md) | inloggen, banken koppelen, veiligheid |
| [Toegang](docs/toegang.md) | personen, passkeys, sessies, agents en het logboek |
| [Agents](docs/mcp.md) | een agent toegang geven, tools, hoe vers de gegevens zijn |
| [Opdrachtregel](docs/opdrachtregel.md) | koppelen en ophalen zonder scherm, naar CSV en JSON |
| [Inloggen via MVD](docs/mvd.md) | alleen als je al MegaVibe Dashboard gebruikt |

## Veiligheid in het kort

- Je bankwachtwoord geef je alleen bij je bank. BankSynergy krijgt het nooit te zien.
- Saldi en transacties staan alleen in het geheugen, niet op schijf en niet in het log. Alleen `eb_sync.py fetch` schrijft bestanden, omdat je daar zelf om vraagt.
- Op schijf staan je Enable Banking-sleutel, de koppelingen en wie erin mag. Houd die map privé en zet hem nooit in Git.
- Zet het scherm niet open op internet. Gebruik het op je eigen computer of op een privénetwerk, zoals een VPN.

Een beveiligingsprobleem gevonden? Open een issue zonder details en vraag om contact. Zet er nooit eigen gegevens in.

## Meewerken

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes --only-binary :all: -r requirements.lock
.venv/bin/python -m unittest discover -s tests -v
```

De tests gebruiken geen netwerk en alleen verzonnen gegevens. Wijzigingen gaan via een branch en een pull request. Pakketten bijwerken: `uv pip compile requirements.txt -o requirements.lock --upgrade --generate-hashes --no-header --python-version 3.13 --exclude-newer <datum van een week geleden>`.

## Licentie

[MIT](LICENSE). Overgenomen onderdelen staan in [LICENSES-THIRD-PARTY.md](LICENSES-THIRD-PARTY.md).
