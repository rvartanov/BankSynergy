#!/usr/bin/env python3
"""Toegang zonder MVD: passkeys voor de beheerder en een sleutel per agent.

  .venv/bin/python eigen_toegang.py passkey          # code om een passkey toe te voegen (30 minuten geldig)
  .venv/bin/python eigen_toegang.py passkey-weg 2    # nummer uit 'lijst'
  .venv/bin/python eigen_toegang.py agent claude     # nieuwe sleutel voor een agent; vervangt een oude
  .venv/bin/python eigen_toegang.py agent-weg claude
  .venv/bin/python eigen_toegang.py lijst

Wie dit op de computer zelf mag draaien, is de beheerder. Alles staat in toegang.json in de map
van EB_STATE_DIR; van codes en sleutels alleen de hash. De server leest het bestand bij elk
verzoek, dus herstarten hoeft niet. Zie docs/installeren.md.
"""
import argparse, contextlib, copy, dataclasses, datetime as dt, fcntl, os, re, secrets, time, urllib.parse

import webauthn
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement, UserVerificationRequirement)

import eb_sync
import mvd_verify
from bank_web import INLOG_SEC, Geheugen, Melding, Sessie, digest

CODE_SEC = 30 * 60
SESSIE_SEC = 8 * 3600
LEEG = {"passkeys": [], "agents": {}, "code": None}


class Toegang:
    """Wie erin mag, in één bestand."""

    def __init__(self, klok=time.time):
        self.klok = klok

    @property
    def pad(self):
        return os.path.join(eb_sync.HOME, "toegang.json")

    def lees(self):
        return copy.deepcopy(LEEG) | eb_sync.load(self.pad, {})

    @contextlib.contextmanager
    def wijzig(self):
        """De server en de opdrachtregel kunnen tegelijk schrijven; het slot houdt ze uit elkaar."""
        os.makedirs(eb_sync.HOME, mode=0o700, exist_ok=True)
        with open(self.pad + ".lock", "w") as slot:
            fcntl.flock(slot, fcntl.LOCK_EX)
            stand = self.lees()
            yield stand
            eb_sync.save(self.pad, stand)

    def nieuwe_code(self):
        code = "-".join("".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(4)) for _ in range(4))
        with self.wijzig() as stand:
            stand["code"] = {"hash": digest(schoon(code)), "tot": self.klok() + CODE_SEC}
        return code

    def code_klopt(self, stand, code_hash):
        code = stand["code"]
        return bool(code) and code["tot"] > self.klok() and secrets.compare_digest(code["hash"], code_hash)

    def nieuwe_agent(self, naam):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}", naam):
            raise SystemExit("Kies een naam van hooguit 40 letters, cijfers, spaties, punten of streepjes.")
        sleutel = "bank_" + secrets.token_urlsafe(32)
        with self.wijzig() as stand:
            stand["agents"][naam] = {"hash": digest(sleutel), "gemaakt": int(self.klok())}
        return sleutel


def schoon(code):
    return re.sub(r"[^A-Z0-9]", "", code.upper())


@dataclasses.dataclass
class Agent:
    name: str
    expires_at: int | None = None


class Agents:
    """Controleert de sleutel van een agent; past op de plek van mvd_verify.Verifier."""

    def __init__(self, toegang, issuer):
        self.toegang, self.issuer = toegang, issuer

    def verify(self, token):
        kenmerk = digest(token)
        for naam, agent in self.toegang.lees()["agents"].items():
            if secrets.compare_digest(agent["hash"], kenmerk):
                return Agent(naam)
        raise mvd_verify.InvalidToken("onbekende sleutel")


class PasskeyInlog:
    """Inloggen met een eigen passkey; past op de plek van bank_web.Inlog."""

    eigen, sessie_sec = True, SESSIE_SEC

    def __init__(self, toegang, basis, klok=time.time):
        self.toegang, self.basis, self.klok = toegang, basis, klok
        self.rp = urllib.parse.urlsplit(basis).hostname
        # Apart: inloggen kan iedereen beginnen, toevoegen alleen met een code. Zo verdringt een stroom
        # verzoeken nooit een passkey die net wordt toegevoegd.
        self.open = {"inloggen": Geheugen(klok), "toevoegen": Geheugen(klok)}

    def bewaar(self, soort, **waarden):
        """Een aanvraag die bij deze browser hoort. Geeft (state, waarde voor het startkoekje)."""
        state, browser = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.open[soort].zet(state, waarden | {"uitdaging": secrets.token_bytes(32), "browser": digest(browser)}, INLOG_SEC)
        return state, browser

    def neem(self, soort, state, browser):
        begin = self.open[soort].neem(state)
        if not begin or not secrets.compare_digest(begin["browser"], digest(browser or "")):
            raise Melding("inlog_fout")
        return begin

    # inloggen

    def begin(self, naar, vers):
        state, browser = self.bewaar("inloggen", naar=naar)
        return "/inloggen?" + urllib.parse.urlencode({"state": state}), browser

    def opties(self, state):
        """Wat de browser aan de passkey vraagt, of None als de aanvraag verlopen is."""
        begin = self.open["inloggen"].lees(state)
        if not begin:
            return None
        return options_to_json(webauthn.generate_authentication_options(
            rp_id=self.rp, challenge=begin["uitdaging"], user_verification=UserVerificationRequirement.REQUIRED))

    def rond_af(self, vraag, browser):
        begin = self.neem("inloggen", vraag.get("state"), browser)
        try:
            antwoord = webauthn.helpers.parse_authentication_credential_json(vraag.get("antwoord", ""))
            with self.toegang.wijzig() as stand:
                passkey = next(p for p in stand["passkeys"] if p["id"] == bytes_to_base64url(antwoord.raw_id))
                goed = webauthn.verify_authentication_response(
                    credential=antwoord, expected_challenge=begin["uitdaging"], expected_rp_id=self.rp,
                    expected_origin=self.basis, credential_public_key=base64url_to_bytes(passkey["sleutel"]),
                    credential_current_sign_count=passkey["teller"], require_user_verification=True)
                passkey |= {"teller": goed.new_sign_count, "gebruikt": int(self.klok())}
        except (WebAuthnException, StopIteration, ValueError, KeyError, TypeError):
            raise Melding("inlog_fout") from None
        return Sessie(passkey["id"], int(self.klok()), self.klok() + SESSIE_SEC), begin["naar"]

    def geldig(self, sessie):
        """Een passkey die is weggehaald, is ook meteen uitgelogd."""
        return any(p["id"] == sessie.sub for p in self.toegang.lees()["passkeys"])

    # een passkey toevoegen

    def begin_toevoegen(self, code):
        """Geeft (state, opties voor de browser, waarde voor het startkoekje)."""
        stand, code_hash = self.toegang.lees(), digest(schoon(code))
        if not self.toegang.code_klopt(stand, code_hash):
            raise Melding("code_fout")
        state, browser = self.bewaar("toevoegen", code=code_hash)
        opties = webauthn.generate_registration_options(
            rp_id=self.rp, rp_name="BankSynergy", user_name="beheerder", challenge=self.open["toevoegen"].lees(state)["uitdaging"],
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(p["id"])) for p in stand["passkeys"]])
        return state, options_to_json(opties), browser

    def rond_toevoegen_af(self, vraag, browser):
        begin = self.neem("toevoegen", vraag.get("state"), browser)
        try:
            goed = webauthn.verify_registration_response(
                credential=vraag.get("antwoord", ""), expected_challenge=begin["uitdaging"], expected_rp_id=self.rp,
                expected_origin=self.basis, require_user_verification=True)
        except (WebAuthnException, ValueError, KeyError, TypeError):
            raise Melding("passkey_fout") from None
        with self.toegang.wijzig() as stand:
            if not self.toegang.code_klopt(stand, begin["code"]):  # een code werkt één keer
                raise Melding("code_fout")
            stand["code"] = None
            stand["passkeys"].append({
                "id": bytes_to_base64url(goed.credential_id), "sleutel": bytes_to_base64url(goed.credential_public_key),
                "teller": goed.sign_count, "gemaakt": int(self.klok()), "gebruikt": None})


# --- opdrachtregel -----------------------------------------------------------------------

def datum(tijd):
    return f"{dt.datetime.fromtimestamp(tijd):%d-%m-%Y %H:%M}" if tijd else "nog niet"


def toon(stand):
    print("Passkeys:" if stand["passkeys"] else "Passkeys: geen")
    for nr, p in enumerate(stand["passkeys"], 1):
        print(f'  {nr}. toegevoegd {datum(p["gemaakt"])}, laatst gebruikt {datum(p["gebruikt"])}')
    print("Agents:" if stand["agents"] else "Agents: geen")
    for naam, agent in stand["agents"].items():
        print(f'  {naam}, sleutel gemaakt {datum(agent["gemaakt"])}')


def juiste_gebruiker():
    """Als een andere gebruiker schrijft, kan de dienst het bestand niet meer lezen en komt niemand binnen."""
    if os.path.isdir(eb_sync.HOME) and os.stat(eb_sync.HOME).st_uid != os.geteuid():
        raise SystemExit(f"{eb_sync.HOME} is van een andere gebruiker. Draai dit als de gebruiker van de dienst:\n"
                         f"  sudo -u banksynergy env EB_STATE_DIR={eb_sync.HOME} .venv/bin/python eigen_toegang.py ...")


def main(argv=None):
    p = argparse.ArgumentParser(description="BankSynergy: wie erin mag, zonder MVD")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("passkey", help="code om een passkey toe te voegen")
    sub.add_parser("passkey-weg", help="passkey intrekken").add_argument("nummer", type=int)
    sub.add_parser("agent", help="sleutel voor een agent maken of vervangen").add_argument("naam")
    sub.add_parser("agent-weg", help="sleutel van een agent intrekken").add_argument("naam")
    sub.add_parser("lijst", help="wie erin mag")
    a, toegang = p.parse_args(argv), Toegang()
    juiste_gebruiker()
    print(f"Bestand: {toegang.pad}")
    if a.cmd == "passkey":
        print(f"Open de pagina /toegang van het scherm en vul deze code in (30 minuten geldig):\n\n  {toegang.nieuwe_code()}\n")
    elif a.cmd == "agent":
        print(f"Sleutel voor {a.naam}. Hij is maar één keer te zien; bewaar hem in een wachtwoordkluis.\n\n"
              f"  {toegang.nieuwe_agent(a.naam)}\n")
    elif a.cmd == "lijst":
        toon(toegang.lees())
    else:
        with toegang.wijzig() as stand:
            if a.cmd == "agent-weg":
                if not stand["agents"].pop(a.naam, None):
                    raise SystemExit("Deze agent staat niet in de lijst.")
            elif not 1 <= a.nummer <= len(stand["passkeys"]):
                raise SystemExit("Dit nummer staat niet in de lijst.")
            else:
                del stand["passkeys"][a.nummer - 1]
        print("Ingetrokken.")


if __name__ == "__main__":
    main()
