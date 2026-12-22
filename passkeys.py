"""Inloggen met een eigen passkey (WebAuthn), zonder MVD. Past op de plek van bank_web.Inlog."""
import secrets, time, urllib.parse

import webauthn
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor, ResidentKeyRequirement, UserVerificationRequirement)

from toegang import SESSIE_SEC, Geheugen, Melding, Sessie, Sessies, digest, schoon

INLOG_SEC = 10 * 60


class PasskeyInlog:
    eigen, sessie_sec = True, SESSIE_SEC

    def __init__(self, toegang, basis, klok=time.time):
        self.toegang, self.basis, self.klok = toegang, basis, klok
        self.rp, self.sessies = urllib.parse.urlsplit(basis).hostname, Sessies(toegang)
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
                kenmerk = bytes_to_base64url(antwoord.raw_id)
                pid, wie, passkey = next((pid, wie, p) for pid, wie in stand["personen"].items()
                                         for p in wie["passkeys"] if p["id"] == kenmerk)
                goed = webauthn.verify_authentication_response(
                    credential=antwoord, expected_challenge=begin["uitdaging"], expected_rp_id=self.rp,
                    expected_origin=self.basis, credential_public_key=base64url_to_bytes(passkey["sleutel"]),
                    credential_current_sign_count=passkey["teller"], require_user_verification=True)
                passkey |= {"teller": goed.new_sign_count, "gebruikt": int(self.klok())}
        except (WebAuthnException, StopIteration, ValueError, KeyError, TypeError):
            raise Melding("inlog_fout") from None
        return Sessie(pid, int(self.klok()), self.klok() + SESSIE_SEC, rol=wie["rol"], naam=wie["naam"],
                      passkey=kenmerk), begin["naar"]

    # een passkey toevoegen

    def begin_toevoegen(self, code):
        """Geeft (state, opties voor de browser, waarde voor het startkoekje)."""
        stand, kenmerk = self.toegang.lees(), digest(schoon(code))
        pid = self.van_code(stand, kenmerk)
        wie = stand["personen"][pid]
        state, browser = self.bewaar("toevoegen", code=kenmerk)
        opties = webauthn.generate_registration_options(
            rp_id=self.rp, rp_name="BankSynergy", user_name=wie["naam"], user_id=pid.encode(),
            challenge=self.open["toevoegen"].lees(state)["uitdaging"],
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED, user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(p["id"])) for p in wie["passkeys"]])
        return state, options_to_json(opties), browser

    def van_code(self, stand, kenmerk):
        code = stand["codes"].get(kenmerk)
        if not code or code["tot"] <= self.klok() or code["persoon"] not in stand["personen"]:
            raise Melding("code_fout")
        return code["persoon"]

    def rond_toevoegen_af(self, vraag, browser, apparaat):
        begin = self.neem("toevoegen", vraag.get("state"), browser)
        try:
            goed = webauthn.verify_registration_response(
                credential=vraag.get("antwoord", ""), expected_challenge=begin["uitdaging"], expected_rp_id=self.rp,
                expected_origin=self.basis, require_user_verification=True)
        except (WebAuthnException, ValueError, KeyError, TypeError):
            raise Melding("passkey_fout") from None
        nieuw = bytes_to_base64url(goed.credential_id)
        with self.toegang.wijzig() as stand:
            wie = stand["personen"][self.van_code(stand, begin["code"])]  # een code werkt één keer
            if any(p["id"] == nieuw for w in stand["personen"].values() for p in w["passkeys"]):
                raise Melding("passkey_fout")
            del stand["codes"][begin["code"]]
            wie["passkeys"].append({
                "id": nieuw, "sleutel": bytes_to_base64url(goed.credential_public_key), "apparaat": apparaat,
                "teller": goed.sign_count, "gemaakt": int(self.klok()), "gebruikt": None})
        self.toegang.noteer("passkey_erbij", wie["naam"], apparaat)
