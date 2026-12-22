# Enable Banking aanmaken en koppelen

BankSynergy praat niet zelf met je bank, maar via [Enable Banking](https://enablebanking.com). Je maakt daar een eigen applicatie en koppelt je eigen rekeningen. Dat heet "restricted mode": bedoeld om te proberen en voor eigen, niet-commercieel gebruik, zonder contract. Je kunt dan alleen de rekeningen lezen die je zelf hebt gekoppeld ([uitleg van Enable Banking](https://enablebanking.com/docs/api/linked-accounts/)).

Deze stappen volgen de documentatie van Enable Banking van december 2026. Knoppen kunnen veranderen.

## 1. Account maken

1. Ga naar [enablebanking.com/sign-in](https://enablebanking.com/sign-in/) en vul je e-mailadres in.
2. Open de link in de mail. Je account is er meteen en je komt in het Control Panel.

## 2. Applicatie maken

1. Open [API applications](https://enablebanking.com/cp/applications) en kies een nieuwe applicatie.
2. Vul in:

   | Veld | Wat |
   |---|---|
   | Omgeving | **Production**. In Sandbox zitten alleen nepbanken. |
   | Privésleutel | laat de browser hem maken (de standaardkeuze) |
   | Naam | bijvoorbeeld `BankSynergy`; die zie je bij het toestemming geven |
   | Redirect URLs | `https://localhost:8765/callback` |
   | Privacy, voorwaarden en contactadres | je eigen gegevens; bij alleen eigen rekeningen controleert Enable Banking deze niet |

   Komt BankSynergy op een server met een eigen adres, zet dan ook `https://bank.example.test/koppelen/terug` bij de Redirect URLs, met je eigen adres. Je komt dan na het inloggen bij de bank vanzelf terug.

3. Klik op **Register**. Je browser downloadt een `.pem`-bestand. Dat is je privésleutel.
4. De naam van dat bestand, zonder `.pem`, is je **Application ID**. Die staat ook in het Control Panel.

De pagina op `localhost:8765` hoeft niet te bestaan. Na het inloggen bij de bank staat de code in de adresregel; die plak je in het scherm.

## 3. Je rekeningen koppelen aan de applicatie

De applicatie staat nu op "Inactive".

1. Klik op **Activate by linking accounts**.
2. Kies je bank, log in en geef toestemming.
3. Doe dit voor elke bank en elke rekening die je wilt zien. De applicatie wordt "Active".

Dit bepaalt alleen welke rekeningen de applicatie mág lezen. De toestemming om ze echt te lezen geef je daarna nog een keer, in BankSynergy. Je logt dus twee keer in bij je bank.

## 4. De sleutel bewaren

Met de `.pem` en je koppelingen samen kan iemand je saldi en transacties lezen. Daarom:

- zet hem op de plek uit [Installeren](installeren.md) en gooi het bestand in je downloads weg;
- bewaar een kopie in je wachtwoordkluis;
- zet hem nooit in Git, een chat of een mail.

Is de sleutel uitgelekt? Verwijder de applicatie in het Control Panel, maak een nieuwe en koppel opnieuw.

## Later

- **Nieuwe rekening of bank**: voeg hem eerst toe bij de applicatie in het Control Panel (stap 3) en koppel daarna in BankSynergy. Anders geeft de bank geen rekeningen door.
- **Toestemming verlengen**: bij de meeste banken geldt die 180 dagen. Het scherm waarschuwt 30 dagen van tevoren; kies dan "Opnieuw koppelen".
- **Creditcards** die een ander bedrijf uitgeeft dan je bank, zitten vaak niet in de koppeling.
