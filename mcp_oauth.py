"""Apps koppelen met OAuth: de app opent een inlogpagina en de beheerder kiest daar de rechten.

De MCP-bibliotheek controleert het protocol (PKCE, terugkeeradres); deze module beslist en
bewaart. Een app-token geldt een uur en vernieuwt zichzelf. Zie docs/mcp.md.
"""
import os, secrets, time, urllib.parse

import anyio.to_thread
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizeError, RefreshToken, RegistrationError, TokenError)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from toegang import RECHTEN, Geheugen, Melding, digest, goede_rechten, met_rechten, zoek

TOKEN_SEC = 3600            # een app-token
VERVERS_SEC = 90 * 86400    # zo lang mag een app ongebruikt blijven
CODE_SEC = 60
AANVRAAG_SEC = 15 * 60
MAX_OUD = 20                # zoveel vervangen vernieuwtokens per app onthouden
HERHAAL_SEC = 60            # een app die geen antwoord kreeg, mag het zo lang nog eens proberen
# offline_access: sommige apps vragen dit bij naam; elke app krijgt een token om te vernieuwen
SCOPES = (*RECHTEN, "offline_access")
# Vaste apps met het begin van hun terugkeerpad; daarnaast je eigen computer, en meer met BANK_APP_HOSTS.
APPS = {"claude.ai": "/api/mcp/auth_callback", "claude.com": "/api/mcp/auth_callback", "chatgpt.com": "/connector"}


class Client(OAuthClientInformationFull):
    def validate_scope(self, requested_scope):
        """Onbekende rechten weglaten in plaats van weigeren: de beheerder kiest de rechten, niet de app."""
        return [s for s in SCOPES if s in (requested_scope or "").split()] or None


class Provider:
    def __init__(self, toegang, basis, klok=time.time):
        self.toegang, self.basis, self.resource, self.klok = toegang, basis, basis + "/mcp", klok
        self.hosts = set(os.environ.get("BANK_APP_HOSTS", "").lower().split())
        # Een app komt pas op schijf als de beheerder ja zegt.
        self.clients, self.aanvragen, self.codes, self.gebruikt = (Geheugen(klok) for _ in range(4))

    # aanmelden van een app

    def mag_terug(self, adres):
        deel = urllib.parse.urlsplit(adres)
        if deel.username is not None or deel.password is not None or deel.fragment:
            return False
        if deel.scheme == "http":
            return deel.hostname in ("localhost", "127.0.0.1", "::1")
        if deel.scheme != "https":
            return False
        return deel.hostname in self.hosts or deel.netloc in APPS and deel.path.startswith(APPS[deel.netloc])

    async def register_client(self, client_info):
        adressen = [str(a) for a in client_info.redirect_uris or []]
        if not 1 <= len(adressen) <= 10 or any(len(a) > 2000 or not self.mag_terug(a) for a in adressen):
            raise RegistrationError("invalid_redirect_uri", "This server does not send sign-ins to that address. "
                                                            "The administrator can allow its host with BANK_APP_HOSTS.")
        naam = "".join(c for c in client_info.client_name or "" if c.isprintable()).strip()
        client_info.client_name = naam[:40] or "App"
        # Een geheim voegt bij PKCE niets toe en zou leesbaar op schijf moeten staan.
        client_info.client_secret = client_info.client_secret_expires_at = None
        client_info.token_endpoint_auth_method = "none"
        client_info.scope = " ".join(SCOPES)
        self.clients.zet(client_info.client_id, {
            "client_id": client_info.client_id, "client_name": client_info.client_name, "redirect_uris": adressen,
            "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"], "scope": client_info.scope}, 86400)

    async def get_client(self, client_id):
        gegevens = self.clients.lees(client_id)
        if not gegevens:
            stand = await anyio.to_thread.run_sync(self.toegang.lees)
            gegevens = next((t["client"] for t in stand["tokens"].values()
                             if t["soort"] == "app" and t["client"]["client_id"] == client_id), None)
        return Client.model_validate(gegevens) if gegevens else None

    async def authorize(self, client, params):
        if not self.mag_terug(str(params.redirect_uri)):
            raise AuthorizeError("unauthorized_client", "Redirect address not allowed.")
        if params.resource is not None and params.resource.rstrip("/") not in (self.resource, self.basis):
            raise AuthorizeError("invalid_request", "Unknown resource.")
        aanvraag = secrets.token_urlsafe(32)
        self.aanvragen.zet(aanvraag, {"client": client, "params": params}, AANVRAAG_SEC)
        return f"{self.basis}/toegang/app?{urllib.parse.urlencode({'aanvraag': aanvraag})}"

    # het besluit van de beheerder, vanuit toegang_web.py

    def besluit(self, aanvraag, rechten, sessie):
        """Geeft het adres waar de browser heen moet; rechten is leeg bij weigeren."""
        a = self.aanvragen.neem(aanvraag)
        if not a:
            return None
        params, antwoord = a["params"], {"error": "access_denied"}
        if rechten:
            rechten, code = goede_rechten(rechten), secrets.token_urlsafe(32)
            self.codes.zet(code, {"door": sessie.sub, "wie": sessie.naam, "code": AuthorizationCode(
                code=code, scopes=rechten, expires_at=time.time() + CODE_SEC, client_id=a["client"].client_id,
                code_challenge=params.code_challenge, redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly, resource=self.resource)}, CODE_SEC)
            antwoord = {"code": code}
        else:
            self.toegang.noteer("app_geweigerd", sessie.naam, a["client"].client_name)
        if params.state is not None:
            antwoord["state"] = params.state
        deel = urllib.parse.urlsplit(str(params.redirect_uri))
        vraag = urllib.parse.parse_qsl(deel.query, keep_blank_values=True) + list(antwoord.items())
        return deel._replace(query=urllib.parse.urlencode(vraag)).geturl()

    # tokens

    async def load_authorization_code(self, client, authorization_code):
        eerder = self.gebruikt.lees(authorization_code)
        if eerder:  # een code die terugkomt, kan gestolen zijn
            await anyio.to_thread.run_sync(self.beeindig, eerder)
            return None
        gevonden = self.codes.lees(authorization_code)
        return gevonden["code"] if gevonden and gevonden["code"].client_id == client.client_id else None

    async def exchange_authorization_code(self, client, authorization_code):
        return await anyio.to_thread.run_sync(self.koppel, client, authorization_code)

    def koppel(self, client, code):
        begin = self.codes.neem(code.code)
        if not begin:
            raise TokenError("invalid_grant", "authorization code does not exist")
        tid, token, ververs, nu = secrets.token_hex(8), *nieuw_paar(), int(self.klok())
        try:
            with self.toegang.wijzig() as stand:
                # Tussen het ja en het ophalen kan de beheerder zijn weggehaald.
                if zoek(stand["personen"], begin["door"])["rol"] != "beheerder":
                    raise Melding("geen_recht")
                naam, nr = client.client_name, 1
                while any(t["naam"].lower() == naam.lower() for t in stand["tokens"].values()):
                    nr += 1
                    naam = f"{client.client_name} {nr}"
                stand["tokens"][tid] = t = {
                    "naam": naam, "soort": "app", "rechten": code.scopes, "door": begin["door"], "gemaakt": nu, "gebruikt": None,
                    "tot": nu + VERVERS_SEC, "toegang": [[digest(token), nu + TOKEN_SEC]], "ververs": digest(ververs),
                    "oud": [], "client": client.model_dump(mode="json", exclude_none=True)}
        except Melding:
            raise TokenError("invalid_grant", "authorization code does not exist") from None
        self.gebruikt.zet(code.code, tid, AANVRAAG_SEC)
        self.toegang.noteer("app_gekoppeld", begin["wie"], met_rechten(t))
        return antwoord_met(token, ververs, code.scopes)

    def app_met(self, stand, client_id, ververs):
        """(id, token, sinds) bij een vernieuwtoken van deze app; sinds is wanneer het is vervangen, of None."""
        kenmerk = digest(ververs)
        for tid, t in stand["tokens"].items():
            if t["soort"] == "app" and t["client"]["client_id"] == client_id and t["tot"] > self.klok():
                if secrets.compare_digest(t["ververs"], kenmerk):
                    return tid, t, None
                for hash_, sinds in t["oud"]:
                    if secrets.compare_digest(hash_, kenmerk):
                        return tid, t, sinds
        return None

    async def load_refresh_token(self, client, refresh_token):
        stand = await anyio.to_thread.run_sync(self.toegang.lees)
        if not self.app_met(stand, client.client_id, refresh_token):
            return None
        return RefreshToken(token=refresh_token, client_id=client.client_id, scopes=list(SCOPES), resource=self.resource)

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        # De rechten zijn die van de koppeling, zodat de beheerder ze kan wijzigen zonder opnieuw te koppelen.
        return await anyio.to_thread.run_sync(self.vernieuw, client.client_id, refresh_token.token)

    def vernieuw(self, client_id, oud):
        token, ververs, nu = *nieuw_paar(), int(self.klok())
        with self.toegang.wijzig() as stand:
            gevonden = self.app_met(stand, client_id, oud)
            if gevonden:
                tid, t, sinds = gevonden
                if sinds is not None and sinds < nu - HERHAAL_SEC:
                    gevonden = None  # een oud token dat later terugkomt, kan gestolen zijn
                    del stand["tokens"][tid]
                    self.toegang.noteer("app_hergebruik", "app " + t["naam"], t["naam"], False)
            if gevonden:
                # Ook bij een herhaling: wie van de twee het andere token heeft, valt later door de mand.
                t["oud"] = [*t["oud"], [t["ververs"], nu]][-MAX_OUD:]
                geldig = [r for r in t["toegang"] if r[1] > nu][-3:]
                t |= {"ververs": digest(ververs), "tot": nu + VERVERS_SEC, "toegang": [*geldig, [digest(token), nu + TOKEN_SEC]]}
        if not gevonden:
            raise TokenError("invalid_grant", "refresh token does not exist")
        return antwoord_met(token, ververs, t["rechten"])

    async def load_access_token(self, token):
        """Voor elk verzoek van een agent: een app-token of een eigen sleutel."""
        gevonden = await anyio.to_thread.run_sync(self.toegang.agent, token)
        if not gevonden:
            return None
        tid, t = gevonden
        return AccessToken(token=token, client_id=t["client"]["client_id"] if t["soort"] == "app" else tid, scopes=t["rechten"],
                           resource=self.resource, subject=tid, claims={"naam": t["naam"]})

    async def revoke_token(self, token):
        if isinstance(token, RefreshToken):
            stand = await anyio.to_thread.run_sync(self.toegang.lees)
            gevonden = self.app_met(stand, token.client_id, token.token)
            tid = gevonden and gevonden[0]
        else:
            tid = token.subject
        if tid:
            await anyio.to_thread.run_sync(self.beeindig, tid)

    def beeindig(self, tid):
        with self.toegang.wijzig() as stand:
            t = stand["tokens"].pop(tid, None)
        if t:
            self.toegang.noteer("token_weg", "app " + t["naam"], t["naam"])


def nieuw_paar():
    return "bankapp_" + secrets.token_urlsafe(32), "bankver_" + secrets.token_urlsafe(32)


def antwoord_met(token, ververs, rechten):
    return OAuthToken(access_token=token, token_type="Bearer", expires_in=TOKEN_SEC, scope=" ".join(rechten),
                      refresh_token=ververs)
