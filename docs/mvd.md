# Inloggen via MVD (optioneel)

Gebruik je al [MegaVibe Dashboard](https://github.com/rvartanov/megavibe-dashboard) (MVD), dan kan dat bepalen wie erin mag, in plaats van eigen personen en sleutels. Zet daarvoor `MVD_ISSUER`. De eigen personen, passkeys, sleutels en OAuth van BankSynergy staan dan uit, zodat er één administratie blijft. De pagina Toegang toont welke agents er lazen en het logboek, met een link naar MVD. Stap 1 tot en met 4 van [Installeren op een server](installeren.md#op-een-server) blijven gelijk; de code en `/passkey` heb je niet nodig.

| Instelling | Wat |
|---|---|
| `MVD_ISSUER` | het adres waar agents bij MVD hun bewijs halen, zoals `https://mvd.example.test` |
| `MVD_AUDIENCE` | naam van de dienst, standaard `service:banksynergy` |
| `BANK_MCP_HOST` | de naam waaronder de proxy de server aanbiedt, zoals `bank.example.test` |
| `BANK_WEB_CLIENT` | de client-id van het scherm (zie hieronder); zonder deze staat het scherm uit |
| `BANK_WEB_URL` | het adres van het scherm; zelfde naam als `BANK_MCP_HOST` |
| `BANK_WEB_MVD` | het adres waar mensen bij MVD inloggen |
| `EB_REDIRECT_URL` | `https://bank.example.test/koppelen/terug`; zonder deze plak je de adresregel |

## Agents

Registreer in MVD de dienst `banksynergy` en geef een rol het recht `core.service.use` op `service:banksynergy`. De agent ruilt het eigen MVD-token voor een bewijs dat 5 minuten geldt en gebruikt dat als sleutel:

```bash
BEWIJS=$(curl -sSf https://mvd.example.test/oidc/token \
  --data-urlencode grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  --data-urlencode subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  --data-urlencode audience=service:banksynergy \
  --data-urlencode subject_token="$MVD_TOKEN" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
```

De server controleert handtekening, uitgever, doel en geldigheid met `mvd_verify.py`. Haal je het recht weg, dan werkt een al uitgegeven bewijs nog hooguit 5 minuten.

## Het scherm

Beheren is in MVD een eigen dienst. Een agent die saldi mag lezen, kan dus niet koppelen. Registreer hem zonder geheim en geef alleen de beheerder het recht `core.service.use` op `service:banksynergy-beheer`:

```bash
mvd operator service --data <map> --admin <naam> --name banksynergy-beheer \
  --redirect-uri https://bank.example.test/inloggen/klaar --no-secret
```

- Je logt in met je passkey bij MVD (OpenID Connect met PKCE). Een wachtwoord bij MVD is niet genoeg.
- Een sessie duurt 15 minuten en gaat daarna vanzelf opnieuw langs MVD. Zolang werkt het scherm nog na uitloggen bij MVD of na het weghalen van het recht.
- Geeft de proxy alleen vaste paden door, dan zijn dat `/`, `/mcp`, `/health`, `/vernieuwen`, `/saldo`, `/koppelen`, `/koppelen/*`, `/inloggen/klaar`, `/toegang` en `/web/*`.
- Uitzetten: haal `BANK_WEB_CLIENT` weg en herstart. De MCP-server blijft werken.
