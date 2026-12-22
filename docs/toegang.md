# Toegang

Op de pagina **Toegang** in het scherm regel je wie erin mag: personen, hun passkeys en sessies, en agents en apps. De pagina vraagt eerst je passkey, als die langer dan 10 minuten geleden is gebruikt. Elke wijziging werkt meteen.

Log je in via MVD, dan regel je dit allemaal in MVD. De pagina toont dan alleen welke agents er lazen en het logboek. Zie [Inloggen via MVD](mvd.md).

## Personen

| Rol | Mag |
|---|---|
| Beheerder | saldi zien, banken koppelen, personen, agents en apps beheren |
| Lezer | saldi zien en vernieuwen, en de eigen passkeys en sessies beheren |

- **Persoon toevoegen**: kies een naam en rol. Je krijgt een code. Die vult deze persoon op het eigen apparaat in op `/passkey`. De code werkt één keer, 24 uur lang.
- **Tweede apparaat**: maak een "Code voor een nieuwe passkey" en doe hetzelfde. Een tweede passkey is ook je reserve.
- **Apparaat kwijt**: verwijder de passkey. Alle sessies daarmee stoppen meteen.
- **Persoon verwijderen** stopt ook de sessies van deze persoon de agents en apps die deze persoon toegang gaf, en de codes die deze persoon maakte. Hetzelfde geldt voor de agents, apps en codes van een beheerder die lezer wordt.
- Er blijft altijd een beheerder met een passkey over.

## Agents en apps

Een agent leest alleen. Per agent kies je "Alleen saldi" of "Saldi en transacties"; dat kun je later wijzigen zonder opnieuw te koppelen.

- **Een app die OAuth kent** geef je alleen het adres, zoals `https://bank.example.test/mcp`. De app opent dan een pagina waar jij de rechten kiest. Een ongebruikte app verliest na 90 dagen de toegang.
- **Voor de rest maak je een sleutel**, geldig voor 30 dagen, 90 dagen, 1 jaar of zonder einddatum. Je ziet hem één keer.

Bij elke agent staat wanneer die het laatst las. "Intrekken" werkt meteen. Hoe je een agent verbindt, staat in [Agents](mcp.md).

## Logboek

Onderaan staan de laatste 30 gebeurtenissen: inloggen, mislukte en geweigerde pogingen, en wijzigingen in de toegang met de rechten en einddatum. Alles staat in `logboek.jsonl` in de map van `EB_STATE_DIR`. Er staan geen codes, sleutels, saldi of rekeningnummers in, wel de naam van een gekoppelde bank en bij een mislukte poging het netwerkadres. Log je in via MVD, dan staat er "beheerder" in plaats van een naam.

## Op de computer zelf

Voor de eerste keer, en als je niet meer kunt inloggen:

```bash
python3 toegang.py passkey                 # code voor de eerste beheerder
python3 toegang.py passkey --naam Voorbeeld   # voor iemand die al in de lijst staat
python3 toegang.py agent agent-a --dagen 90 --alleen-saldi
python3 toegang.py agent-weg agent-a
python3 toegang.py lijst
```

Op een server draai je dit als gebruiker van de dienst, zie [Installeren](installeren.md#op-een-server). Wie dit mag draaien, is dus beheerder. Een sleutel die je hier maakt, hoort bij de eerste beheerder.

Meldt de opdracht dat het bestand beschadigd is, zet dan `toegang.json` terug uit je reservekopie. Heb je die niet, geef het bestand dan een andere naam en begin opnieuw met een code; je bankkoppelingen blijven werken.

## Veiligheid

- Van codes, sleutels, tokens en sessies staat alleen een hash op schijf.
- Een sessie duurt hooguit 30 dagen en overleeft een herstart. Banken koppelen en toegang wijzigen vragen altijd een verse passkey.
- Na 10 mislukte pogingen vanaf één adres is inloggen vanaf daar 10 minuten dicht.
- Een app-token geldt een uur en vernieuwt zichzelf. Duikt een oud token later weer op, dan stopt de koppeling en staat dat in het logboek.
- Apps mogen alleen terugsturen naar je eigen computer, en naar het vaste terugkeeradres van Claude en ChatGPT. Andere hosts zet je in `BANK_APP_HOSTS`.
