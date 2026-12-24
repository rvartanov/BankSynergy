# Gedeelde standaarden: wat BankSynergy toepast

BankSynergy volgt de standaarden die alle projecten van de familie delen. Ze staan in twee privé-repository's van de beheerder: `one-ops` (werkwijze, beveiliging, meldingen, het sjabloon voor repository's) en `design-system` (stijl en interfaceregels). Deze pagina zegt met welke versie de app het laatst is vergeleken en waar hij afwijkt. Een strengere regel in [AGENTS.md](../AGENTS.md) gaat voor.

## Toegepaste versie

Laatst vergeleken: 24-12-2026.

| Bestand in `one-ops` | SHA-256 van de toegepaste versie |
|---|---|
| `docs/shared-standards.md` | `2704280a8dadce1b8b923ad4569207be27eab0c8cc8394843da98dbe7079cc0b` |
| `docs/security-baseline.md` | `85e57edb7f71eab81b66fdacd60a7d2b47db7d9d5529b3f616897ff789c053a6` |
| `docs/notifications.md` | `a05acbde685a29deaf4f1d74ab420752c81fbf7cd921c73812425b92fa1fbede` |
| `templates/AGENTS.md` | `25dca8d8c3aa234a1ea049c68a38b9149a14f1fc7d51bdd0cd264622fcfe4447` |
| `templates/CHANGELOG.md` | `187c936c2659ffaeb975534e256994c80a4605314bc3f72de81f4da9f505f99f` |

Het design system staat gekopieerd in `web/ds/`; de versie staat in `web/ds/DESIGN-SYSTEM-VERSION`.

**Bijhouden.** Een vaste controle in `one-ops` vergelijkt deze tabel met de eigen bestanden en meldt deze repository als een bestand is veranderd. Dan: lees de wijziging, werk de app bij of maak er een issue voor, en pas in dezelfde pull request de regel (`sha256sum`) en de datum aan.

## Waar BankSynergy afwijkt

| Regel | Wat | Waarom |
|---|---|---|
| Talen | Documentatie en code-uitleg zijn alleen in het Nederlands; het scherm is in het Nederlands en Engels. | De app begon als hulpmiddel voor één gebruiker. |
| Eigen beeldmerk (interfaceregel 46) | Er is nog geen `brand/` met beeldmerk en iconen. | De beheerder heeft nog geen beeldmerk gekozen. |
| Meldingen | De app stuurt zelf geen meldingen. | Het scherm toont hoe lang een toestemming nog geldt. |
