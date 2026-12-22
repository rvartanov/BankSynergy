# Het scherm

Je ziet per bank de saldi en hoe lang de toestemming nog geldt, en je koppelt een bank in de browser. Alleen lezen: betalen kan niet. Het scherm is er in het Nederlands en Engels en volgt de taal van je browser.

## Inloggen

Je logt in met een passkey: de vingerafdruk, het gezicht of de pincode van je apparaat. Er is geen wachtwoord.

Een passkey toevoegen, ook voor een tweede apparaat, begint op de computer waar BankSynergy draait:

```bash
python3 eigen_toegang.py passkey          # code, 30 minuten geldig, werkt één keer
python3 eigen_toegang.py lijst            # wie erin mag
python3 eigen_toegang.py passkey-weg 2    # passkey intrekken, meteen uitgelogd
```

Vul de code in op `/toegang`. Passkey kwijt? Maak op dezelfde manier een nieuwe en trek de oude in. Op een server draai je deze opdrachten als gebruiker van de dienst, zie [Installeren](installeren.md#op-een-server).

## Een bank koppelen

1. Staat de rekening nog niet bij je applicatie in Enable Banking? [Voeg hem daar eerst toe](enable-banking.md#3-je-rekeningen-koppelen-aan-de-applicatie).
2. Kies "Andere bank koppelen" of bij een bank "Opnieuw koppelen", en log in bij je bank.
3. Je komt vanzelf terug. Op `localhost` kom je op een pagina die niet laadt: kopieer de hele adresregel en plak hem in het scherm.

De oude koppeling blijft staan tot de nieuwe rekeningen geeft. De oude wordt bij de bank niet ingetrokken.

## Saldi

Een bank geeft vaak meer soorten saldo. Je ziet het geboekte saldo, of anders het beschikbare. "Vernieuwen" haalt nieuwe stand op als de vorige ouder is dan 15 minuten; banken staan dat vaak maar vier keer per dag toe.

Met "Verberg saldo" stuurt de server geen bedragen meer naar dit apparaat, tot je ze weer aanzet.

## Veiligheid

- Een sessie duurt hooguit 8 uur. Koppelen vraagt een passkey die hooguit 10 minuten geleden is gebruikt.
- Een koppeling hoort bij de passkey die hem begon, werkt één keer en vervalt na 30 minuten.
- Een agent met een sleutel kan het scherm niet openen en niets koppelen.
- Sessies en saldi staan alleen in het geheugen. Het log noemt geen bank, bedrag of rekening.
- Van codes en agentsleutels staat alleen een hash op schijf.
- Zet het scherm alleen op een privénetwerk.
