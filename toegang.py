#!/usr/bin/env python3
"""Wie erin mag: personen met passkeys, hun sessies, en sleutels en apps voor agents.

Meestal regel je dit in het scherm, op de pagina Toegang. Deze opdrachten zijn voor de eerste
keer en voor als je niet meer kunt inloggen:

  python3 toegang.py passkey [--naam NAAM]   # code om een passkey toe te voegen
  python3 toegang.py agent NAAM [--dagen 90] [--alleen-saldi]   # sleutel voor een agent
  python3 toegang.py agent-weg NAAM          # sleutel of app intrekken
  python3 toegang.py lijst

Wie dit op de computer zelf mag draaien, is beheerder. Alles staat in toegang.json in de map van
EB_STATE_DIR; van codes, sleutels en sessies alleen de hash. De server leest het bestand bij elk
verzoek, dus herstarten hoeft niet. Zie docs/toegang.md.
"""
import argparse, collections, contextlib, dataclasses, datetime as dt, fcntl, hashlib, json, logging, os
import re, secrets, threading, time

import eb_sync

CODE_SEC = 24 * 3600        # een code voor een passkey
SESSIE_SEC = 30 * 86400     # koppelen en toegang wijzigen vragen daarbinnen een verse passkey
TIK_SEC = 600               # 'laatst gebruikt' hooguit zo vaak wegschrijven
MAX_OPEN = 1000
LOG_BYTES = 2_000_000
ROLLEN = ("beheerder", "lezer")
RECHTEN = ("saldi", "transacties")
log = logging.getLogger("bank_mcp")


class Melding(Exception):
    """Iets voor op het scherm: een sleutel uit TEKST met de waarden daarvoor."""

    def __init__(self, sleutel, **waarden):
        super().__init__(sleutel)
        self.sleutel, self.waarden = sleutel, waarden


@dataclasses.dataclass
class Sessie:
    sub: str            # van wie de sessie is
    ingelogd: int       # wanneer de passkey is gebruikt
    tot: float
    melding: tuple | None = None    # (soort, [(sleutel, waarden)]) voor de volgende pagina
    rol: str = "beheerder"
    naam: str = ""
    passkey: str = ""
    apparaat: str = ""
    id: str = ""


class Geheugen:
    """Waarden onder een geheime sleutel, met een houdbaarheid en een bovengrens."""

    def __init__(self, klok, maximum=MAX_OPEN):
        self.klok, self.maximum, self.lock = klok, maximum, threading.Lock()
        self.items = collections.OrderedDict()

    def zet(self, sleutel, waarde, duur):
        with self.lock:
            nu = self.klok()
            for k in [k for k, (tot, _) in self.items.items() if tot <= nu]:
                del self.items[k]
            while len(self.items) >= self.maximum:
                self.items.popitem(last=False)
            self.items[digest(sleutel)] = (nu + duur, waarde)

    def lees(self, sleutel):
        with self.lock:
            tot, waarde = self.items.get(digest(sleutel or ""), (0, None))
            return waarde if tot > self.klok() else None

    def neem(self, sleutel, mits=lambda waarde: True):
        """Leest en verwijdert in één stap, zodat een waarde maar één keer werkt."""
        with self.lock:
            k = digest(sleutel or "")
            tot, waarde = self.items.get(k, (0, None))
            if tot <= self.klok() or not mits(waarde):
                return None
            del self.items[k]
            return waarde


def digest(tekst):
    return hashlib.sha256(tekst.encode()).hexdigest()


def schoon(code):
    return re.sub(r"[^A-Z0-9]", "", code.upper())


def nette_naam(naam):
    naam = " ".join("".join(c for c in naam if c.isprintable()).split())
    if not 1 <= len(naam) <= 40:
        raise Melding("naam_fout")
    return naam


class Toegang:
    """Wie erin mag, in één bestand."""

    def __init__(self, klok=time.time):
        self.klok = klok

    @property
    def pad(self):
        return os.path.join(eb_sync.HOME, "toegang.json")

    def lees(self):
        return {"personen": {}, "codes": {}, "sessies": {}, "tokens": {}, "gezien": {}} | eb_sync.load(self.pad, {})

    @contextlib.contextmanager
    def wijzig(self):
        """De server en de opdrachtregel kunnen tegelijk schrijven; het slot houdt ze uit elkaar.
        Gaat er binnen het blok iets mis, dan verandert er niets."""
        os.makedirs(eb_sync.HOME, mode=0o700, exist_ok=True)
        with os.fdopen(os.open(self.pad + ".lock", os.O_WRONLY | os.O_CREAT, 0o600), "w") as slot:
            fcntl.flock(slot, fcntl.LOCK_EX)
            stand, nu = self.lees(), self.klok()
            for soort in ("codes", "sessies"):
                stand[soort] = {k: v for k, v in stand[soort].items() if v["tot"] > nu}
            stand["tokens"] = {k: v for k, v in stand["tokens"].items()
                               if v["soort"] == "sleutel" or v["tot"] > nu}
            yield stand
            eb_sync.save(self.pad, stand)

    # personen en passkeys

    def nieuwe_code(self, persoon, door):
        """Code waarmee deze persoon op een apparaat een passkey toevoegt. Een oude code vervalt."""
        code = "-".join("".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(4)) for _ in range(4))
        with self.wijzig() as stand:
            wie = zoek(stand["personen"], persoon)
            stand["codes"] = {k: v for k, v in stand["codes"].items() if v["persoon"] != persoon}
            stand["codes"][digest(schoon(code))] = {"persoon": persoon, "door": door, "tot": self.klok() + CODE_SEC}
        self.noteer("code_gemaakt", door, wie["naam"])
        return code

    def nieuwe_persoon(self, naam, rol, door):
        naam, pid = nette_naam(naam), secrets.token_hex(8)
        if rol not in ROLLEN:
            raise Melding("geweigerd")
        with self.wijzig() as stand:
            if any(p["naam"].lower() == naam.lower() for p in stand["personen"].values()):
                raise Melding("naam_bestaat")
            stand["personen"][pid] = {"naam": naam, "rol": rol, "passkeys": [], "gemaakt": int(self.klok())}
        self.noteer("persoon_erbij", door, naam)
        return pid

    def zet_rol(self, persoon, rol, door):
        if rol not in ROLLEN:
            raise Melding("geweigerd")
        with self.wijzig() as stand:
            wie = zoek(stand["personen"], persoon)
            wie["rol"] = rol
            nog_beheerd(stand)
            if rol != "beheerder":  # alleen een beheerder geeft agents toegang
                stand["tokens"] = {k: v for k, v in stand["tokens"].items() if v["door"] != persoon}
                codes_weg(stand, wie["naam"])
        self.noteer("rol_" + rol, door, wie["naam"])

    def persoon_weg(self, persoon, door):
        """Neemt ook de passkeys, sessies, agents en uitgegeven codes van deze persoon mee."""
        with self.wijzig() as stand:
            wie = zoek(stand["personen"], persoon)
            del stand["personen"][persoon]
            nog_beheerd(stand)
            for soort, veld in (("codes", "persoon"), ("sessies", "persoon"), ("tokens", "door")):
                stand[soort] = {k: v for k, v in stand[soort].items() if v[veld] != persoon}
            codes_weg(stand, wie["naam"])
        self.noteer("persoon_weg", door, wie["naam"])

    def passkey_weg(self, persoon, passkey, door):
        with self.wijzig() as stand:
            wie = zoek(stand["personen"], persoon)
            over = [p for p in wie["passkeys"] if p["id"] != passkey]
            if len(over) == len(wie["passkeys"]):
                raise Melding("weg")
            wie["passkeys"] = over
            nog_beheerd(stand)
            stand["sessies"] = {k: v for k, v in stand["sessies"].items() if v["passkey"] != passkey}
        self.noteer("passkey_weg", door, wie["naam"])

    def sessie_weg(self, sessie, door, alleen_van=None):
        with self.wijzig() as stand:
            k = next((k for k, v in stand["sessies"].items() if v["id"] == sessie and alleen_van in (None, v["persoon"])), None)
            if not k:
                raise Melding("weg")
            wie = stand["sessies"].pop(k)["persoon"]
        self.noteer("sessie_weg", door, stand["personen"].get(wie, {}).get("naam", ""))

    # sleutels en apps voor agents

    def nieuwe_sleutel(self, naam, rechten, dagen, door, door_naam):
        naam, sleutel = nette_naam(naam), "bank_" + secrets.token_urlsafe(32)
        rechten = goede_rechten(rechten)
        if dagen not in (0, 30, 90, 365):
            raise Melding("geweigerd")
        nu = int(self.klok())
        with self.wijzig() as stand:
            naam_vrij(stand, naam)
            stand["tokens"][secrets.token_hex(8)] = t = {
                "naam": naam, "soort": "sleutel", "rechten": rechten, "door": door, "gemaakt": nu, "gebruikt": None,
                "tot": nu + dagen * 86400 if dagen else None, "hash": digest(sleutel)}
        self.noteer("token_gemaakt", door_naam, met_rechten(t))
        return sleutel

    def token_rechten(self, token, rechten, door):
        with self.wijzig() as stand:
            t = zoek(stand["tokens"], token)
            t["rechten"] = goede_rechten(rechten)
        self.noteer("token_rechten", door, met_rechten(t))

    def token_weg(self, token, door):
        with self.wijzig() as stand:
            naam = zoek(stand["tokens"], token)["naam"]
            del stand["tokens"][token]
        self.noteer("token_weg", door, naam)

    def agent(self, sleutel):
        """(id, token) bij een geldige sleutel of een geldig app-token, anders None."""
        kenmerk, nu = digest(sleutel), self.klok()
        for tid, t in self.lees()["tokens"].items():
            for hash_, tot in [(t["hash"], t["tot"])] if t["soort"] == "sleutel" else t["toegang"]:
                if secrets.compare_digest(hash_, kenmerk):
                    if tot is not None and tot <= nu:
                        return None
                    if (t["gebruikt"] or 0) < nu - TIK_SEC:
                        with self.wijzig() as stand:
                            if tid not in stand["tokens"]:  # net ingetrokken
                                return None
                            stand["tokens"][tid]["gebruikt"] = int(nu)
                    return tid, t
        return None

    def gezien(self, naam):
        """Met MVD: welke agent het laatst langs kwam."""
        nu = self.klok()
        if self.lees()["gezien"].get(naam, 0) < nu - TIK_SEC:
            with self.wijzig() as stand:
                stand["gezien"][naam] = int(nu)
                nieuwste = sorted(stand["gezien"].items(), key=lambda r: -r[1])[:50]
                stand["gezien"] = dict(nieuwste)

    # logboek

    @property
    def logpad(self):
        return os.path.join(eb_sync.HOME, "logboek.jsonl")

    def noteer(self, wat, wie, doel="", goed=True):
        """Een regel over toegang: wanneer, wie, wat, op wie of wat, en of het lukte. Nooit een geheim."""
        regel = {"tijd": int(self.klok()), "wie": wie, "wat": wat, "doel": doel, "goed": goed}
        try:
            os.makedirs(eb_sync.HOME, mode=0o700, exist_ok=True)
            if os.path.exists(self.logpad) and os.path.getsize(self.logpad) > LOG_BYTES:
                os.replace(self.logpad, self.logpad + ".1")
            with os.fdopen(os.open(self.logpad, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), "a") as f:
                f.write(json.dumps(regel, ensure_ascii=False) + "\n")
        except OSError as fout:
            log.error("logboek niet geschreven: %s", type(fout).__name__)

    def logboek(self, aantal=30):
        try:
            with open(self.logpad) as f:
                regels = collections.deque(f, aantal)
        except OSError:
            return []
        uit = []
        for r in reversed(regels):
            with contextlib.suppress(ValueError):  # een half geschreven regel na een storing
                uit.append(json.loads(r))
        return uit


def zoek(verzameling, sleutel):
    if sleutel not in verzameling:
        raise Melding("weg")
    return verzameling[sleutel]


def goede_rechten(rechten):
    goed = [r for r in RECHTEN if r in rechten]
    if not goed:
        raise Melding("geweigerd")
    return goed


def met_rechten(t):
    """Voor het logboek: naam, rechten en einddatum van een sleutel of app."""
    tot = f'; {dt.datetime.fromtimestamp(t["tot"]):%d-%m-%Y}' if t["tot"] else ""
    return f'{t["naam"]} ({", ".join(t["rechten"])}{tot})'


def codes_weg(stand, naam):
    """Een code van iemand die geen beheerder meer is, geeft geen toegang meer."""
    stand["codes"] = {k: v for k, v in stand["codes"].items() if v["door"] != naam}


def naam_vrij(stand, naam):
    if any(t["naam"].lower() == naam.lower() for t in stand["tokens"].values()):
        raise Melding("naam_bestaat")


def nog_beheerd(stand):
    if not any(p["rol"] == "beheerder" and p["passkeys"] for p in stand["personen"].values()):
        raise Melding("laatste")


class Sessies:
    """Sessies in het bestand, zodat je na een herstart ingelogd blijft. Past op de plek van Geheugen."""

    def __init__(self, toegang):
        self.toegang, self.levend = toegang, {}

    def zet(self, kenmerk, sessie, duur):
        nu, k = self.toegang.klok(), digest(kenmerk)
        sessie.id = secrets.token_hex(8)
        with self.toegang.wijzig() as stand:
            stand["sessies"][k] = {
                "id": sessie.id, "persoon": sessie.sub, "passkey": sessie.passkey, "ingelogd": sessie.ingelogd,
                "gebruikt": int(nu), "tot": nu + duur, "apparaat": sessie.apparaat}
            self.levend = {h: s for h, s in self.levend.items() if h in stand["sessies"]} | {k: sessie}

    def lees(self, kenmerk):
        k, stand, nu = digest(kenmerk or ""), self.toegang.lees(), self.toegang.klok()
        r = stand["sessies"].get(k)
        wie = r and r["tot"] > nu and stand["personen"].get(r["persoon"])
        if not wie or all(p["id"] != r["passkey"] for p in wie["passkeys"]):
            return None
        if r["gebruikt"] < nu - TIK_SEC:
            with self.toegang.wijzig() as nieuw:
                if k not in nieuw["sessies"]:  # net beëindigd
                    return None
                nieuw["sessies"][k]["gebruikt"] = int(nu)
        sessie = self.levend.setdefault(k, Sessie(r["persoon"], r["ingelogd"], r["tot"], passkey=r["passkey"], id=r["id"]))
        sessie.rol, sessie.naam = wie["rol"], wie["naam"]
        return sessie

    def neem(self, kenmerk):
        k = digest(kenmerk or "")
        if k in self.toegang.lees()["sessies"]:
            with self.toegang.wijzig() as stand:
                stand["sessies"].pop(k, None)
        self.levend.pop(k, None)


# --- opdrachtregel -----------------------------------------------------------------------

def moment(tijd):
    return f"{dt.datetime.fromtimestamp(tijd):%d-%m-%Y %H:%M}" if tijd else "nog niet"


def toon(stand, nu):
    print("Personen:" if stand["personen"] else "Personen: geen")
    for p in stand["personen"].values():
        print(f'  {p["naam"]} ({p["rol"]}), passkeys: {len(p["passkeys"])}')
    print("Agents:" if stand["tokens"] else "Agents: geen")
    for t in stand["tokens"].values():
        tot = "geen einddatum" if not t["tot"] else ("verlopen" if t["tot"] <= nu else f'tot {moment(t["tot"])}')
        print(f'  {t["naam"]} ({t["soort"]}), {" en ".join(t["rechten"])}, {tot}, laatst gebruikt {moment(t["gebruikt"])}')


def juiste_gebruiker():
    """Als een andere gebruiker schrijft, kan de dienst het bestand niet meer lezen en komt niemand binnen."""
    if os.path.isdir(eb_sync.HOME) and os.stat(eb_sync.HOME).st_uid != os.geteuid():
        raise SystemExit(f"{eb_sync.HOME} is van een andere gebruiker. Draai dit als de gebruiker van de dienst:\n"
                         f"  sudo -u banksynergy env EB_STATE_DIR={eb_sync.HOME} python3 toegang.py ...")


def opdracht(a, toegang):
    stand, wie = toegang.lees(), "opdrachtregel"
    if a.cmd == "passkey":
        personen = {p["naam"].lower(): pid for pid, p in stand["personen"].items()}
        eerste = next((pid for pid, p in stand["personen"].items() if p["rol"] == "beheerder"), None)
        pid = personen.get(a.naam.lower()) if a.naam else eerste
        if a.naam and stand["personen"] and not pid:
            raise SystemExit("Deze persoon staat niet in de lijst. Voeg een nieuwe persoon toe in het scherm.")
        code = toegang.nieuwe_code(pid or toegang.nieuwe_persoon(a.naam or "Beheerder", "beheerder", wie), wie)
        print(f"Open de pagina /passkey van het scherm en vul deze code in. Hij werkt één keer, 24 uur lang.\n\n  {code}\n")
    elif a.cmd == "agent":
        beheerder = next((pid for pid, p in stand["personen"].items() if p["rol"] == "beheerder"), None)
        if not beheerder:
            raise SystemExit("Voeg eerst een passkey toe: python3 toegang.py passkey")
        sleutel = toegang.nieuwe_sleutel(a.naam, RECHTEN[:1] if a.alleen_saldi else RECHTEN, a.dagen, beheerder, wie)
        print(f"Sleutel voor {a.naam}. Hij is maar één keer te zien; bewaar hem in een wachtwoordkluis.\n\n  {sleutel}\n")
    elif a.cmd == "agent-weg":
        toegang.token_weg(next((k for k, t in stand["tokens"].items() if t["naam"].lower() == a.naam.lower()), ""), wie)
        print("Ingetrokken.")
    else:
        toon(stand, toegang.klok())


def main(argv=None):
    p = argparse.ArgumentParser(description="BankSynergy: wie erin mag, zonder MVD")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("passkey", help="code om een passkey toe te voegen")
    s.add_argument("--naam", help="voor wie; standaard de eerste beheerder")
    s = sub.add_parser("agent", help="sleutel voor een agent maken")
    s.add_argument("naam")
    s.add_argument("--dagen", type=int, default=90, choices=(0, 30, 90, 365), help="0 is zonder einddatum")
    s.add_argument("--alleen-saldi", action="store_true", help="geen transacties")
    sub.add_parser("agent-weg", help="sleutel of app intrekken").add_argument("naam")
    sub.add_parser("lijst", help="wie erin mag")
    a, toegang = p.parse_args(argv), Toegang()
    juiste_gebruiker()
    print(f"Bestand: {toegang.pad}")
    try:
        opdracht(a, toegang)
    except Melding as m:
        from teksten import TEKST
        raise SystemExit(TEKST[m.sleutel][0]) from None
    except ValueError:
        raise SystemExit("Dit bestand is beschadigd. Zet een reservekopie terug, of geef het een andere naam en begin "
                         "opnieuw met: python3 toegang.py passkey") from None


if __name__ == "__main__":
    main()
