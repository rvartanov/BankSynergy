# Beheerscherm

Een pagina voor de beheerder, in dezelfde dienst als de MCP-server (`bank_mcp.py`). Je ziet per bank hoe lang de toestemming nog geldt en wat de saldi zijn, en je koppelt een bank in de browser. Met "Verberg saldo" laat dit apparaat geen bedragen zien tot je ze weer aanzet. Alleen lezen: betalen kan niet.

## Veiligheid

- Inloggen gaat met een passkey bij MVD (OpenID Connect met PKCE). Een wachtwoord bij MVD is niet genoeg.
- Beheren is in MVD een eigen dienst, los van `service:banksynergy`. Een agent die saldi mag lezen, kan dus niet koppelen.
- Een sessie duurt 15 minuten en gaat daarna vanzelf opnieuw langs MVD. Zolang werkt het scherm nog na uitloggen bij MVD of na het weghalen van het recht. Koppelen vraagt een passkey van hooguit 10 minuten oud.
- Een koppeling hoort bij de persoon die hem begon, werkt één keer en vervalt na 30 minuten. De oude koppeling blijft staan tot de bank bij de nieuwe rekeningen geeft. De oude wordt bij de bank niet ingetrokken.
- Sessies en saldi staan alleen in het geheugen. Het log noemt geen bank, bedrag of rekening.
- Zet het scherm alleen op een privénetwerk. Een ingang op internet geeft alleen het MCP-pad door.

## Aanzetten

1. Registreer in MVD een dienst zonder geheim en geef alleen de beheerder het recht `core.service.use` op `service:banksynergy-beheer`:

   ```bash
   mvd operator service --data <map> --admin <naam> --name banksynergy-beheer \
     --redirect-uri https://bank.example.test/inloggen/klaar --no-secret
   ```

2. Zet in `/etc/banksynergy/env`:

   | Instelling | Wat |
   |---|---|
   | `BANK_WEB_CLIENT` | de client-id die MVD bij stap 1 geeft; zonder deze staat het scherm uit |
   | `BANK_WEB_URL` | het adres van het scherm, zoals `https://bank.example.test`; gelijk aan `BANK_MCP_HOST` |
   | `BANK_WEB_MVD` | het adres waar mensen bij MVD inloggen, zoals `https://mvd.example.test` |
   | `EB_REDIRECT_URL` | het terugkeeradres dat bij Enable Banking staat (zie hieronder) |

3. Laat de proxy ook `/`, `/vernieuwen`, `/saldo`, `/koppelen`, `/koppelen/*`, `/inloggen/klaar` en `/web/*` door. Herstart de dienst.

## Terugkeeradres bij Enable Banking

Zet in het Control Panel bij de applicatie het terugkeeradres `https://bank.example.test/koppelen/terug` erbij, en hetzelfde adres in `EB_REDIRECT_URL`. Na het inloggen bij de bank kom je dan vanzelf terug. Dat werkt ook op een privénetwerk, want alleen je eigen browser opent dat adres.

Zonder `EB_REDIRECT_URL` blijft `https://localhost:8765/callback` in gebruik. Het scherm vraagt dan om de adresregel te plakken.

Een nieuwe rekening voeg je in restricted mode altijd eerst zelf toe in het Control Panel. Anders geeft de bank geen rekeningen door.

## Uitzetten

Haal `BANK_WEB_CLIENT` weg en herstart de dienst. De MCP-server blijft werken.
