"""Beheerscherm voor de beheerder: gekoppelde banken, saldi en (opnieuw) koppelen.

Inloggen gaat met een eigen passkey (passkeys.py) of met de passkey van MVD (OpenID Connect,
publieke client met PKCE). Een agent die saldi mag lezen, komt hier niet binnen. Sessies en
openstaande koppelingen staan alleen in het geheugen. Zie docs/scherm.md.
"""
import base64, datetime as dt, functools, hashlib, html, json, logging, os
import re, secrets, threading, time, urllib.parse, urllib.request

import anyio.to_thread
import jwt
from starlette.responses import FileResponse, HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

import eb_sync
import mvd_verify
from teksten import TEKST
from toegang import Geheugen, Melding, Sessie, Toegang, digest

SESSIE_SEC = 15 * 60     # daarna opnieuw langs MVD; zolang je daar bent ingelogd gaat dat vanzelf
INLOG_SEC = 10 * 60      # zo lang mag het inloggen bij MVD duren
KOPPEL_SEC = 30 * 60     # en het inloggen bij de bank
VERS_INGELOGD_SEC = 5 * 60   # koppelen vraagt een passkey die niet ouder is dan dit
LEES_SEC = 5 * 60        # met deze ruimte om de pagina te lezen
MAX_FORMULIER = 8192
POGINGEN, POGING_SEC = 10, 600   # zo vaak mag inloggen per adres mislukken
SESSIE, START, VERBORGEN = "__Host-bank", "__Host-bank-start", "__Host-bank-verborgen"
MAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
BESTANDEN = {"tokens.css": "ds/tokens.css", "base.css": "ds/base.css", "semantic.css": "ds/semantic.css",
             "app.css": "app.css", "passkey.js": "passkey.js"}
KOPPEN = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; form-action 'self'; "
                               "base-uri 'none'; frame-ancestors 'none'",
    # niet no-referrer: dan stuurt de browser bij een formulier 'Origin: null'
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}
log = logging.getLogger("bank_mcp")
e = html.escape

ICOON = {
    "success": '<circle cx="12" cy="12" r="10"/><path d="m16 9-5.5 5.5L8 12"/>',
    "warning": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3M12 9v4M12 17h.01"/>',
    "oog": '<path d="M2.1 12.3a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.8 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.8 0"/>'
           '<circle cx="12" cy="12" r="3"/>',
    "oog_dicht": '<path d="M10.7 5.1a10.74 10.74 0 0 1 11.2 6.5 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-1.4 2.5M14.1 14.2a3 3 0 '
                 '0 1-4.2-4.2M17.5 17.5a10.75 10.75 0 0 1-15.4-5.2 1 1 0 0 1 0-.7 10.75 10.75 0 0 1 4.4-5.1M2 2l20 20"/>',
    "danger": '<path d="M12 16h.01M12 8v4M15.312 2a2 2 0 0 1 1.414.586l4.688 4.688A2 2 0 0 1 22 8.688v6.624a2 2 '
              '0 0 1-.586 1.414l-4.688 4.688a2 2 0 0 1-1.414.586H8.688a2 2 0 0 1-1.414-.586l-4.688-4.688A2 2 0 0 '
              '1 2 15.312V8.688a2 2 0 0 1 .586-1.414l4.688-4.688A2 2 0 0 1 8.688 2z"/>',
}


# --- inloggen bij MVD --------------------------------------------------------------------

class Inlog:
    """OpenID Connect bij MVD: authorization code met PKCE, state en nonce."""

    eigen, sessie_sec = False, SESSIE_SEC

    def __init__(self, mvd, client, terug, sleutels, klok=time.time, haal=mvd_verify._fetch):
        self.mvd, self.client, self.terug = mvd, client, terug
        self.sleutels, self.klok, self.haal = sleutels, klok, haal
        self.open, self.sessies = Geheugen(klok), Geheugen(klok)

    def begin(self, naar, vers):
        """Geeft (adres bij MVD, waarde voor het startkoekje)."""
        state, nonce, verifier, browser = (secrets.token_urlsafe(32) for _ in range(4))
        self.open.zet(state, {"nonce": nonce, "verifier": verifier, "browser": digest(browser), "naar": naar},
                      INLOG_SEC)
        uitdaging = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        vraag = {"response_type": "code", "client_id": self.client, "redirect_uri": self.terug, "scope": "openid",
                 "state": state, "nonce": nonce, "code_challenge": uitdaging, "code_challenge_method": "S256"}
        if vers:
            vraag["max_age"] = str(VERS_INGELOGD_SEC)
        return f"{self.mvd}/oidc/authorize?{urllib.parse.urlencode(vraag)}", browser

    def rond_af(self, vraag, browser):
        """Geeft (Sessie, waarheen). Melding als MVD of de browser iets anders zegt."""
        begin = self.open.neem(vraag.get("state"))
        if not begin or not secrets.compare_digest(begin["browser"], digest(browser or "")):
            raise Melding("inlog_fout")
        if vraag.get("error"):
            raise Melding("geen_toegang" if vraag["error"] == "access_denied" else "inlog_fout")
        verzoek = urllib.request.Request(
            self.mvd + "/oidc/token", method="POST", headers={"Accept": "application/json"},
            data=urllib.parse.urlencode({
                "grant_type": "authorization_code", "code": vraag.get("code", ""), "client_id": self.client,
                "redirect_uri": self.terug, "code_verifier": begin["verifier"]}).encode())
        try:
            wie = self.controleer(json.loads(self.haal(verzoek))["id_token"], begin["nonce"])
        except mvd_verify.Unavailable:
            raise Melding("mvd_weg") from None
        except (jwt.PyJWTError, ValueError, KeyError, TypeError):
            raise Melding("inlog_fout") from None
        if wie.get("acr") != "mvd:passkey":
            raise Melding("passkey")
        return Sessie(wie["sub"], wie["auth_time"], self.klok() + SESSIE_SEC), begin["naar"]

    def controleer(self, token, nonce):
        kop = jwt.get_unverified_header(token)
        sleutel = self.sleutels.key(str(kop.get("kid")))
        if sleutel is None or kop.get("typ") != "JWT":
            raise ValueError("onbekende sleutel of soort token")
        # de tijden controleren we met onze eigen klok
        wie = jwt.decode(token, sleutel, algorithms=["EdDSA"], audience=self.client, issuer=self.mvd,
                         options={"require": ["iss", "aud", "sub", "exp", "iat"], "verify_exp": False,
                                  "verify_iat": False, "verify_nbf": False})
        nu, ruimte = self.klok(), mvd_verify.LEEWAY
        if not wie["iat"] - ruimte <= nu < wie["exp"] + ruimte:
            raise ValueError("verlopen")
        if not isinstance(wie.get("auth_time"), int) or wie["auth_time"] > nu + ruimte:
            raise ValueError("geen tijd van inloggen")
        if not secrets.compare_digest(str(wie.get("nonce")), nonce):
            raise ValueError("andere nonce")
        return wie


# --- koppelen ----------------------------------------------------------------------------

class Koppelaar:
    def __init__(self, bank, redirect, toegang, klok=time.time):
        self.bank, self.redirect, self.toegang, self.klok = bank, redirect, toegang, klok
        self.open, self.lock = Geheugen(klok), threading.Lock()
        self.land = os.environ.get("BANK_LAND", "NL").upper()
        self.lijst = (0, [])

    def banken(self):
        tot, namen = self.lijst
        if self.klok() >= tot:
            try:
                antwoord = eb_sync.call(self.bank.conf, "GET", "/aspsps", params={"country": self.land})
            except eb_sync.ApiFout as fout:
                raise bankfout(fout) from None
            namen = sorted({b["name"] for b in antwoord.get("aspsps", [])}, key=str.lower)
            self.lijst = (self.klok() + 86400, namen)
        return namen

    def begin(self, naam, sub):
        try:
            url, state, bank, tot = eb_sync.begin_koppeling(self.bank.conf, naam, self.land, self.redirect)
        except eb_sync.Koppelfout:
            raise Melding("geen_naam") from None
        except eb_sync.ApiFout as fout:
            raise bankfout(fout) from None
        if urllib.parse.urlsplit(url).scheme != "https":
            raise Melding("bank_fout", code="adres")
        self.open.zet(state, {"bank": bank, "tot": tot, "sub": sub}, KOPPEL_SEC)
        return bank, url

    def rond_af(self, state, code, sessie):
        """Slaat de nieuwe koppeling pas op als de bank rekeningen geeft."""
        begin = self.open.neem(state, lambda b: b["sub"] == sessie.sub)
        if not begin:
            raise Melding("onbekend")
        bank = begin["bank"]
        if not code:
            raise Melding("afgebroken")
        try:
            nieuw = eb_sync.rond_koppeling_af(self.bank.conf, begin["tot"], code)
        except eb_sync.ApiFout as fout:
            raise bankfout(fout) from None
        if not nieuw["accounts"]:
            raise Melding("leeg", bank=bank)
        with self.lock:
            oud = eb_sync.load(eb_sync.SESS, {}).get(bank, {"accounts": []})["accounts"]
            eb_sync.bewaar_koppeling(bank, nieuw)
        self.bank.vergeet(a["uid"] for a in oud)
        log.info("beheer: bank gekoppeld")
        self.toegang.noteer("bank_gekoppeld", wie_is(sessie), bank)
        weg = {a["iban"] for a in oud if a.get("iban")} - {a["iban"] for a in nieuw["accounts"]}
        regels = [("gekoppeld", {"bank": bank, "n": len(nieuw["accounts"]), "datum": datum(nieuw["valid_until"])})]
        if weg:
            regels.append(("minder", {"n": len(weg)}))
        return ("warning" if weg else "success"), regels


def wie_is(sessie):
    return sessie.naam or "beheerder"  # MVD geeft alleen een kenmerk door, geen naam


def bankfout(fout):
    code = fout.code if re.fullmatch(r"[A-Z0-9_]{1,60}", fout.code or "") else fout.status
    return Melding("bank_fout", code=code or "geen_antwoord")


# --- opmaak ------------------------------------------------------------------------------

def datum(tekst):
    d = dt.date.fromisoformat(tekst[:10])
    return f"{d:%d-%m-%Y}"


def bedrag(getal, valuta, taal):
    s = f"{abs(getal):,.2f}"
    if taal == "nl":
        s = s.translate(str.maketrans(",.", ".,"))
    return f"{'−' if getal < 0 else ''}{'€' if valuta == 'EUR' else valuta}\u00a0{s}"


def kies_saldo(rijen):
    """Een bank geeft vaak meer soorten saldo; toon het geboekte, anders het beschikbare."""
    volgorde = {"ITBD": (0, "geboekt"), "CLBD": (1, "geboekt"), "ITAV": (2, "beschikbaar"), "CLAV": (3, "beschikbaar")}
    if not rijen:
        return None, ""
    rij = min(rijen, key=lambda r: volgorde.get(r["soort"], (9, ""))[0])
    return rij, volgorde.get(rij["soort"], (9, "saldo"))[1]


class Pagina:
    def __init__(self, taal):
        self.taal = taal

    def t(self, sleutel, **waarden):
        if waarden.get("code") == "geen_antwoord":
            waarden["code"] = self.t("geen_antwoord")
        return TEKST[sleutel][0 if self.taal == "nl" else 1].format(**waarden)

    def h(self, sleutel, **waarden):
        return e(self.t(sleutel, **waarden))

    def icoon(self, soort, maat):
        return (f'<svg class="ds-i" width="{maat}" height="{maat}" viewBox="0 0 24 24" fill="none" '
                'stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" '
                f'aria-hidden="true" focusable="false">{ICOON[soort]}</svg>')

    def melding(self, soort, regels):
        titel = {"success": "gelukt", "warning": "let_op", "danger": "mislukt"}[soort]
        tekst = "".join(f"<p>{e(r)}</p>" for r in regels)
        return (f'<div class="ds-callout ds-callout--{soort}" role="{"alert" if soort == "danger" else "status"}">'
                f'{self.icoon(soort, 20)}<div class="ds-callout__body"><strong class="ds-callout__title">'
                f'{self.h(titel)}</strong>{tekst}</div></div>')

    def terug(self):
        return f'<p><a href="/">{self.h("terug")}</a></p>'

    def heel(self, titel, inhoud, status=200, naar=None, script=None, tab=None, form_action=""):
        verder = f'<meta http-equiv="refresh" content="1;url={e(naar)}">' if naar else ""
        stijl = "".join(f'<link rel="stylesheet" href="/web/{naam}">' for naam in BESTANDEN if naam.endswith(".css"))
        koppen = KOPPEN
        if script:
            stijl += f'<script src="/web/{script}" defer></script>'
            koppen = KOPPEN | {"Content-Security-Policy": KOPPEN["Content-Security-Policy"] + "; script-src 'self'"}
        if form_action:  # Chrome past form-action ook toe op het adres waar een formulier naar doorstuurt
            koppen = koppen | {"Content-Security-Policy": koppen["Content-Security-Policy"].replace(
                "form-action 'self'", f"form-action 'self' {form_action}")}
        tabs = "".join(f'<a href="{pad}"{" aria-current=page" if tab == naam else ""}>{self.h(naam)}</a>'
                       for naam, pad in (("banken", "/"), ("toegang", "/toegang"))) if tab else ""
        if tabs:
            tabs = f'<nav class="ds-tabs" aria-label="BankSynergy">{tabs}</nav>'
        return HTMLResponse(
            f'<!doctype html><html lang="{self.taal}"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f'<title>{e(titel)} · BankSynergy</title>{stijl}{verder}</head><body class="ds-shell">'
            f'<a class="ds-skip" href="#main">{self.h("naar_inhoud")}</a>'
            '<header class="ds-top"><a class="ds-brand" href="/">BankSynergy</a></header>'
            f'<main class="ds-main ds-main--narrow" id="main" tabindex="-1">{tabs}<h1>{e(titel)}</h1>{inhoud}</main>'
            '</body></html>', status, koppen)

    def fout(self, m, status=400, opnieuw=False):
        knop = f'<p><a class="ds-btn" href="/">{self.h("opnieuw_inloggen")}</a></p>' if opnieuw else self.terug()
        return self.heel(self.t("mislukt"), self.melding("danger", [self.t(m.sleutel, **m.waarden)]) + knop, status)

    def passkey(self, soort, titel, uitleg, knop, naar, state, opties, onder=""):
        return self.heel(self.t(titel), (
            f'<p>{self.h(uitleg)}</p><noscript><p>{self.h("javascript")}</p></noscript>'
            f'<p id="passkey-fout" role="alert" hidden>{self.h("passkey_browser")}</p>'
            f'<form method="post" action="{naar}" data-passkey="{soort}" data-opties="{e(opties)}">'
            f'<input type="hidden" name="state" value="{e(state)}"><input type="hidden" name="antwoord">'
            f'<button class="ds-btn ds-btn--primary">{self.h(knop)}</button></form>{onder}'), script="passkey.js")

    def code(self):
        return self.heel(self.t("toevoegen"), (
            f'<p>{self.h("code_uitleg")}</p><form method="post" action="/passkey"><label class="ds-field">'
            f'<span class="ds-label">{self.h("code")}</span><input class="ds-input" name="code" required '
            'autocomplete="off" autocapitalize="characters" spellcheck="false"></label>'
            f'<button class="ds-btn ds-btn--primary">{self.h("verder")}</button></form>{self.terug()}'))

    def overzicht(self, stand, melding, verborgen, beheer, uitloggen):
        delen = [self.melding(melding[0], [self.t(s, **w) for s, w in melding[1]])] if melding else []
        if stand["bijgewerkt"]:
            icoon, tekst, waarde = ("oog", "toon", "0") if verborgen else ("oog_dicht", "verberg", "1")
            delen.append('<div class="ds-page-tools">'
                         f'<span class="ds-muted">{self.h("bijgewerkt", tijd=stand["bijgewerkt"])}</span>'
                         '<form method="post" action="/vernieuwen">'
                         f'<button class="ds-btn">{self.h("vernieuwen")}</button></form>'
                         '<form method="post" action="/saldo">'
                         f'<button class="ds-btn" name="verberg" value="{waarde}">{self.icoon(icoon, 20)}{self.h(tekst)}'
                         '</button></form></div>')
        if stand["meldingen"]:
            delen.append(self.melding("warning", stand["meldingen"]))
        delen += [self.bank(b, verborgen, beheer) for b in stand["banken"]] or [f'<p>{self.h("geen_bank")}</p>']
        if beheer:
            delen.append(f'<p><a class="ds-btn" href="/koppelen">{self.h("andere")}</a></p>')
        if uitloggen:
            delen.append(f'<form method="post" action="/uitloggen"><button class="ds-btn">{self.h("uitloggen")}'
                         '</button></form>')
        return self.heel(self.t("banken"), "".join(delen), tab="banken")

    def bank(self, b, verborgen, beheer):
        dagen = b["dagen"]
        soort, sleutel = (("danger", "verlopen") if dagen < 0 else ("warning", "bijna") if dagen < 30
                          else ("success", "geldig"))
        rijen = "".join(self.rekening(r, verborgen) for r in b["rekeningen"])
        return (f'<section class="ds-card bank"><div class="bank-kop"><h2>{e(b["naam"])}</h2>'
                f'<span class="ds-status ds-status--{soort}">{self.icoon(soort, 16)}{self.h(sleutel, dagen=dagen)}'
                f'</span></div><ul class="rekeningen">{rijen}</ul>'
                f'<div class="bank-voet"><span class="ds-muted">{self.h("tot", datum=datum(b["tot"]))}</span>'
                + (self.opnieuw(b["naam"], dagen < 30) if beheer else "") + '</div></section>')

    def opnieuw(self, naam, nodig):
        return (f'<a class="ds-btn{" ds-btn--primary" if nodig else ""}" '
                f'href="/koppelen?{e(urllib.parse.urlencode({"bank": naam}))}">{self.h("opnieuw")}'
                f'<span class="ds-visually-hidden"> {e(naam)}</span></a>')

    def rekening(self, r, verborgen):
        rij, soort = kies_saldo(r["saldi"])
        if rij is not None and verborgen:  # het bedrag gaat dan ook niet naar de browser
            return (f'<li><span>{e(r["label"])}</span><span class="saldo"><strong aria-hidden="true">••••</strong>'
                    f'<span class="ds-visually-hidden">{self.h("verborgen")}</span></span></li>')
        if rij is None:
            return f'<li><span>{e(r["label"])}</span><span class="ds-muted">{self.h("geen_saldo")}</span></li>'
        op = f' {datum(rij["datum"])}' if rij["datum"] else ""
        return (f'<li><span>{e(r["label"])}</span><span class="saldo"><strong>'
                f'{e(bedrag(rij["bedrag"], rij["valuta"], self.taal))}</strong>'
                f'<span class="ds-muted">{self.h(soort)}{op}</span></span></li>')

    def eerst_toevoegen(self):
        return self.heel(self.t("andere"), (
            f'<p>{self.h("nieuw_uitleg")}</p><ol><li>{self.h("nieuw_1")}<br>'
            '<a href="https://enablebanking.com/cp/applications" target="_blank" rel="noreferrer">'
            f'{self.h("control_link")}</a></li><li>{self.h("nieuw_2")}</li><li>{self.h("nieuw_3")}</li></ol>'
            f'<p><a class="ds-btn ds-btn--primary" href="/koppelen?lijst=1">{self.h("nieuw_klaar")}</a></p>{self.terug()}'))

    def kiezen(self, namen):
        opties = "".join(f"<option>{e(n)}</option>" for n in namen)
        return self.heel(self.t("andere"), (
            f'<p>{self.h("nieuw_lijst")}</p><form method="get" action="/koppelen"><label class="ds-field"><span class="ds-label">{self.h("bank")}'
            f'</span><select class="ds-select" name="bank" required><option value="">{self.h("kies")}</option>{opties}'
            f'</select></label><button class="ds-btn ds-btn--primary">{self.h("verder")}</button></form>{self.terug()}'))

    def bevestigen(self, bank, bestaat):
        extra = self.h("koppel_oud") if bestaat else self.h("control")
        return self.heel(self.t("koppel_titel", bank=bank), (
            f'<p>{self.h("koppel_uitleg")}</p><p>{extra}</p><form method="post" action="/koppelen">'
            f'<input type="hidden" name="bank" value="{e(bank)}">'
            f'<button class="ds-btn ds-btn--primary">{self.h("naar_bank", bank=bank)}</button></form>{self.terug()}'))

    def naar_bank(self, bank, url, plakken):
        knop = (f'<p><a class="ds-btn ds-btn--primary" href="{e(url)}" rel="noreferrer"'
                f'{" target=_blank" if plakken else ""}>{self.h("naar_bank", bank=bank)}</a></p>')
        titel = self.t("koppel_titel", bank=bank)
        if not plakken:
            return self.heel(titel, f'<p>{self.h("doorsturen", bank=bank)}</p>{knop}', naar=url)
        return self.heel(titel, (
            f'{knop}<p>{self.h("plak_uitleg")}</p><form method="post" action="/koppelen/plakken">'
            f'<label class="ds-field"><span class="ds-label">{self.h("adresregel")}</span>'
            '<input class="ds-input" name="adres" required autocomplete="off" autocapitalize="off" spellcheck="false">'
            f'</label><button class="ds-btn">{self.h("afronden")}</button></form>{self.terug()}'))


def apparaat(request):
    """Een herkenbare naam voor de lijst met sessies, uit wat de browser over zichzelf zegt."""
    wat = request.headers.get("user-agent", "")
    systeem = next((naam for teken, naam in (("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"),
                                             ("Macintosh", "Mac"), ("Windows", "Windows"), ("Linux", "Linux")) if teken in wat), "")
    browser = next((naam for teken, naam in (("Edg", "Edge"), ("Firefox", "Firefox"), ("FxiOS", "Firefox"), ("CriOS", "Chrome"),
                                             ("Chrome", "Chrome"), ("Safari", "Safari")) if teken in wat), "")
    return ", ".join(d for d in (browser, systeem) if d) or "?"


def taal_van(request):
    """De eerste taal van de browser die we kennen; anders Nederlands."""
    for deel in request.headers.get("accept-language", "").lower().split(","):
        if deel.strip()[:2] in ("nl", "en"):
            return deel.strip()[:2]
    return "nl"


# --- routes ------------------------------------------------------------------------------

def maak_routes(bank, basis, inlog, redirect, klok=time.time, toegang=None, provider=None):
    """basis: het adres van dit scherm, zoals https://bank.example.test. redirect: het adres dat bij
    Enable Banking staat; is dat niet van dit scherm, dan plakt de beheerder de adresregel."""
    host = urllib.parse.urlsplit(basis).netloc
    toegang = toegang or Toegang(klok)
    sessies, koppelaar, mislukt = inlog.sessies, Koppelaar(bank, redirect, toegang, klok), Geheugen(klok)
    draden = anyio.CapacityLimiter(8)  # een traag MVD of trage bank houdt zo de MCP-tools niet op
    plakken = redirect != basis + "/koppelen/terug"

    def ga(naar):
        return RedirectResponse(naar, 303, KOPPEN)

    def naar_inloggen(naar, vers=False):
        adres, browser = inlog.begin(naar, vers)
        antwoord = ga(adres)
        antwoord.set_cookie(START, browser, max_age=INLOG_SEC, secure=True, httponly=True, samesite="lax")
        return antwoord

    def poging(request, wat, functie, *args):
        """Voert een open stap uit, maar niet meer als die vanaf dit adres te vaak mislukte."""
        adres = request.client.host if request.client else ""
        nu, eerder = klok(), mislukt.lees(adres) or []
        eerder = [t for t in eerder if t > nu - POGING_SEC]
        if len(eerder) >= POGINGEN:
            raise Melding("te_vaak")
        try:
            return functie(*args)
        except Melding:
            mislukt.zet(adres, [*eerder, nu], POGING_SEC)
            log.warning("beheer: %s mislukt vanaf %s", wat, adres)
            toegang.noteer(wat, adres, goed=False)
            raise

    def scherm(functie, open_voor_iedereen=False, vers=False, beheer=False):
        """Controleert host, herkomst en sessie, en voert functie(request, pagina, sessie, formulier) uit."""
        @functools.wraps(functie)
        async def route(request):
            pagina, lees = Pagina(taal_van(request)), request.method in ("GET", "HEAD")
            if request.headers.get("host") != host:
                return Response("Onbekende host", 421, KOPPEN)
            formulier = {}
            if not lees:
                # Een andere site, ook een ander adres van hetzelfde domein, mag hier niets versturen.
                if request.headers.get("origin") != basis:
                    return pagina.fout(Melding("geweigerd"), 403)
                inhoud = b""
                async for stuk in request.stream():
                    inhoud += stuk
                    if len(inhoud) > MAX_FORMULIER:
                        return pagina.fout(Melding("geweigerd"), 413)
                formulier = dict(urllib.parse.parse_qsl(inhoud.decode("utf-8", "replace")))

            def werk():
                sessie = None if open_voor_iedereen else sessies.lees(request.cookies.get(SESSIE))
                te_oud = vers and sessie and klok() - sessie.ingelogd > VERS_INGELOGD_SEC + LEES_SEC
                if not open_voor_iedereen and (not sessie or te_oud):
                    hier = request.url.path + (f"?{request.url.query}" if request.url.query else "")
                    if formulier.get("adres"):  # een geplakte koppeling gaat na het inloggen verder
                        state, code = eb_sync.lees_terugkeer(formulier["adres"])
                        hier, vraag = "/koppelen/terug", {"state": state, "code": code}
                        return naar_inloggen(f"{hier}?{urllib.parse.urlencode(vraag)}")
                    return naar_inloggen(hier if lees else "/toegang" if hier.startswith("/toegang") else "/", vers)
                if beheer and sessie.rol != "beheerder":
                    toegang.noteer("geen_recht", wie_is(sessie), request.url.path, False)
                    return pagina.fout(Melding("geen_recht"), 403)
                try:
                    return functie(request, pagina, sessie, formulier)
                except Melding as m:
                    if m.sleutel == "geen_recht":
                        toegang.noteer("geen_recht", wie_is(sessie), request.url.path, False)
                    return pagina.fout(m, 429 if m.sleutel == "te_vaak" else 400)
                except Exception as fout:  # nooit bankgegevens in het log of op de foutpagina
                    log.error("scherm %s mislukt: %s", functie.__name__, type(fout).__name__)
                    return pagina.fout(Melding("mislukt"), 500)
            return await anyio.to_thread.run_sync(werk, limiter=draden)
        return route

    def overzicht(request, pagina, sessie, _formulier):
        melding, sessie.melding = sessie.melding, None
        return pagina.overzicht(bank.overzicht(), melding, request.cookies.get(VERBORGEN) == "1",
                                sessie.rol == "beheerder", inlog.eigen)

    def saldo(_request, _pagina, _sessie, formulier):
        """De keuze blijft op dit apparaat bewaard, ook na opnieuw inloggen."""
        antwoord = ga("/")
        if formulier.get("verberg") == "1":
            antwoord.set_cookie(VERBORGEN, "1", max_age=365 * 86400, secure=True, httponly=True, samesite="lax")
        else:
            antwoord.delete_cookie(VERBORGEN, secure=True, httponly=True, samesite="lax")
        return antwoord

    def vernieuwen(_request, _pagina, _sessie, _formulier):
        bank.saldi(vers=True)
        return ga("/")

    def koppelen(request, pagina, _sessie, _formulier):
        gekoppeld, naam = bank.koppelingen(), request.query_params.get("bank")
        if not naam:
            if not request.query_params.get("lijst"):
                return pagina.eerst_toevoegen()
            return pagina.kiezen([b for b in koppelaar.banken() if b not in gekoppeld])
        if naam not in gekoppeld and naam not in koppelaar.banken():
            raise Melding("geen_naam")
        return pagina.bevestigen(naam, naam in gekoppeld)

    def naar_de_bank(_request, pagina, sessie, formulier):
        naam, url = koppelaar.begin(formulier.get("bank", ""), sessie.sub)
        return pagina.naar_bank(naam, url, plakken)

    def afronden(sessie, state, code):
        try:
            sessie.melding = koppelaar.rond_af(state, code, sessie)
        except Melding as m:
            # wie de pagina herlaadt, houdt de uitslag van de eerste keer
            if not (m.sleutel == "onbekend" and sessie.melding):
                sessie.melding = ("danger", [(m.sleutel, m.waarden)])
        return ga("/")

    def terug_van_bank(request, _pagina, sessie, _formulier):
        return afronden(sessie, request.query_params.get("state", ""), request.query_params.get("code", ""))

    def geplakt(_request, _pagina, sessie, formulier):
        return afronden(sessie, *eb_sync.lees_terugkeer(formulier.get("adres", "")))

    def ingelogd(request, pagina, _sessie, formulier):
        try:
            if inlog.eigen:
                sessie, naar = poging(request, "inloggen", inlog.rond_af, formulier, request.cookies.get(START))
            else:
                sessie, naar = inlog.rond_af(request.query_params, request.cookies.get(START))
        except Melding as m:
            return pagina.fout(m, 429 if m.sleutel == "te_vaak" else 403, opnieuw=True)
        sessies.neem(request.cookies.get(SESSIE))  # de nieuwe sessie komt in de plaats van de oude
        kenmerk, sessie.apparaat = secrets.token_urlsafe(32), apparaat(request)
        sessies.zet(kenmerk, sessie, inlog.sessie_sec)
        log.info("beheer: ingelogd")
        toegang.noteer("ingelogd", wie_is(sessie), sessie.apparaat)
        antwoord = ga(naar)
        antwoord.set_cookie(SESSIE, kenmerk, max_age=inlog.sessie_sec, secure=True, httponly=True, samesite="lax")
        antwoord.delete_cookie(START, secure=True, httponly=True, samesite="lax")
        return antwoord

    def uitloggen(request, _pagina, sessie, _formulier):
        sessies.neem(request.cookies.get(SESSIE))
        toegang.noteer("uitgelogd", wie_is(sessie))
        antwoord = ga("/")
        antwoord.delete_cookie(SESSIE, secure=True, httponly=True, samesite="lax")
        return antwoord

    def inloggen(request, pagina, _sessie, _formulier):
        state = request.query_params.get("state", "")
        opties = inlog.opties(state)
        if not opties:
            return naar_inloggen("/")
        return pagina.passkey("inloggen", "inloggen", "inlog_uitleg", "inlog_knop", "/inloggen/klaar", state, opties,
                              f'<p><a href="/passkey">{pagina.h("eerste_keer")}</a></p>')

    def code(_request, pagina, _sessie, _formulier):
        return pagina.code()

    def toevoegen(request, pagina, _sessie, formulier):
        state, opties, browser = poging(request, "code", inlog.begin_toevoegen, formulier.get("code", ""))
        antwoord = pagina.passkey("toevoegen", "toevoegen", "maak_uitleg", "toevoegen", "/passkey/klaar", state, opties)
        antwoord.set_cookie(START, browser, max_age=INLOG_SEC, secure=True, httponly=True, samesite="lax")
        return antwoord

    def toegevoegd(request, _pagina, _sessie, formulier):
        inlog.rond_toevoegen_af(formulier, request.cookies.get(START), apparaat(request))
        log.info("beheer: passkey toegevoegd")
        return ga("/")

    def bestand(request):
        naam = BESTANDEN.get(request.path_params["naam"])
        if not naam:
            return Response("Niet gevonden", 404)
        return FileResponse(os.path.join(MAP, naam), media_type="text/css" if naam.endswith(".css") else "text/javascript",
                            headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"})

    import toegang_web
    eigen = toegang_web.maak_routes(scherm, ga, basis, inlog, toegang, provider) + ([
        Route("/inloggen", scherm(inloggen, open_voor_iedereen=True), methods=["GET"]),
        Route("/inloggen/klaar", scherm(ingelogd, open_voor_iedereen=True), methods=["POST"]),
        Route("/uitloggen", scherm(uitloggen), methods=["POST"]),
        Route("/passkey", scherm(code, open_voor_iedereen=True), methods=["GET"]),
        Route("/passkey", scherm(toevoegen, open_voor_iedereen=True), methods=["POST"]),
        Route("/passkey/klaar", scherm(toegevoegd, open_voor_iedereen=True), methods=["POST"]),
    ] if inlog.eigen else [
        Route("/inloggen/klaar", scherm(ingelogd, open_voor_iedereen=True), methods=["GET"]),
    ])
    return eigen + [
        Route("/", scherm(overzicht), methods=["GET"]),
        Route("/vernieuwen", scherm(vernieuwen), methods=["POST"]),
        Route("/saldo", scherm(saldo), methods=["POST"]),
        Route("/koppelen", scherm(koppelen, vers=True, beheer=True), methods=["GET"]),
        Route("/koppelen", scherm(naar_de_bank, vers=True, beheer=True), methods=["POST"]),
        Route("/koppelen/terug", scherm(terug_van_bank, beheer=True), methods=["GET"]),
        Route("/koppelen/plakken", scherm(geplakt, beheer=True), methods=["POST"]),
        Route("/web/{naam}", bestand, methods=["GET"]),
    ]
