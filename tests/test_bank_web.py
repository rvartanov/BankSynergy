"""Het beheerscherm, offline: een nep-MVD en een nep-Enable Banking met verzonnen gegevens."""
import asyncio, base64, hashlib, json, logging, os, re, sys, unittest, urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import httpx2  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from test_bank_mcp import Basis, NepMvd, SESSIES  # noqa: E402

import bank_mcp  # noqa: E402
import bank_web  # noqa: E402
import eb_sync  # noqa: E402
import mvd_verify  # noqa: E402
import toegang  # noqa: E402

BASIS, PERSONEN, CLIENT = "https://bank.example.test", "https://mvd.example.test", "client-1"
TERUG = BASIS + "/koppelen/terug"
NIEUW = {"session_id": "s9", "access": {"valid_until": "2027-07-01T10:00:00Z"}, "accounts": [
    {"uid": "uid-nieuw", "account_id": {"iban": "NL13TEST0123456789"}, "name": "A. Voorbeeld", "currency": "EUR"}]}


class Scherm(Basis):
    redirect = TERUG

    def setUp(self):
        super().setUp()
        self.mvd, self.claims, self.kop, self.bank_antwoord = NepMvd(), {}, {}, NIEUW
        self.uitgever, self.vragen, self.gezien = PERSONEN, {}, []
        self.sub, self.auth_time = "beheerder", None
        p = mock.patch.object(eb_sync, "call", side_effect=self.enable_banking)
        p.start()
        self.addCleanup(p.stop)
        self.maak()

    def maak(self):
        sleutels = mvd_verify.KeySet(PERSONEN + "/oidc/jwks", fetch=self.mvd.jwks)
        self.inlog = bank_web.Inlog(PERSONEN, CLIENT, BASIS + "/inloggen/klaar", sleutels,
                                    klok=lambda: self.nu, haal=self.wissel)
        self.app = Starlette(routes=bank_web.maak_routes(self.bank, BASIS, self.inlog, self.redirect, lambda: self.nu))
        self.http = self.browser()

    def browser(self):
        return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=self.app), base_url=BASIS)

    def enable_banking(self, _conf, methode, pad, body=None, params=None):
        self.gezien.append((methode, pad))
        if pad == "/aspsps":
            return {"aspsps": [{"name": "Testbank"}, {"name": "Nieuwe <b>bank</b>"}]}
        if pad == "/auth":
            self.auth = body
            return {"url": "https://bank-inlog.example/x?a=1&b=2"}
        if isinstance(self.bank_antwoord, Exception):
            raise self.bank_antwoord
        return self.bank_antwoord

    def wissel(self, verzoek):
        """Het token-adres van MVD: controleert PKCE zoals het echte."""
        v = dict(urllib.parse.parse_qsl(verzoek.data.decode()))
        vraag = self.vragen.pop(v["code"])
        uitdaging = base64.urlsafe_b64encode(hashlib.sha256(v["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        assert (vraag["code_challenge"], vraag["redirect_uri"]) == (uitdaging, v["redirect_uri"])
        nu = int(self.nu)
        wie = {"iss": self.uitgever, "aud": CLIENT, "sub": self.sub, "iat": nu, "exp": nu + 3600,
               "auth_time": self.auth_time or nu, "nonce": vraag["nonce"], "acr": "mvd:passkey"} | self.claims
        kop = {"typ": "JWT", "alg": "EdDSA", "kid": "k1"} | self.kop
        deel = ".".join(eb_sync.b64(json.dumps(d).encode()) for d in (kop, wie))
        return json.dumps({"id_token": deel + "." + eb_sync.b64(self.mvd.sleutel.sign(deel.encode()))}).encode()

    def doe(self, methode, pad, http=None, origin=BASIS, **kw):
        koppen = kw.pop("headers", {}) | ({"Origin": origin} if methode == "POST" and origin else {})
        return asyncio.run((http or self.http).request(methode, pad, headers=koppen, **kw))

    def mvd_stap(self, antwoord, http=None):
        """Wat de browser bij MVD doet: inloggen en terugkomen."""
        self.assertEqual(antwoord.status_code, 303)
        adres = urllib.parse.urlsplit(antwoord.headers["location"])
        self.assertEqual(f"{adres.scheme}://{adres.netloc}{adres.path}", PERSONEN + "/oidc/authorize")
        vraag = dict(urllib.parse.parse_qsl(adres.query))
        self.vragen["c1"] = self.vraag = vraag
        return self.doe("GET", "/inloggen/klaar", http, params={"code": "c1", "state": vraag["state"]})

    def log_in(self, pad="/"):
        antwoord = self.mvd_stap(self.doe("GET", pad))
        self.assertEqual((antwoord.status_code, antwoord.headers["location"]), (303, pad), antwoord.text)

    def sessies(self):
        return eb_sync.load(eb_sync.SESS, {})


class TestInloggen(Scherm):
    def test_zonder_inlog_geen_gegevens(self):
        for methode, pad in (("GET", "/"), ("GET", "/koppelen"), ("GET", "/koppelen/terug?state=a&code=b"),
                             ("POST", "/vernieuwen"), ("POST", "/koppelen"), ("POST", "/koppelen/plakken")):
            antwoord = self.doe(methode, pad)
            self.assertEqual(antwoord.status_code, 303, pad)
            self.assertTrue(antwoord.headers["location"].startswith(PERSONEN), pad)
        self.assertEqual(self.gezien, [])
        self.saldo.assert_not_called()

    def test_overzicht(self):
        self.log_in()
        pagina = self.doe("GET", "/", headers={"Accept-Language": "nl"})
        self.assertEqual(pagina.status_code, 200)
        for tekst in (">…6789<", "€\u00a0100,10", "geboekt 21-12-2026", "Nog 166 dagen geldig", "07-06-2027"):
            self.assertIn(tekst, pagina.text)
        for geheim in ("NL13TEST0123456789", "uid-geheim", "A. Voorbeeld"):
            self.assertNotIn(geheim, pagina.text)
        self.assertIn("default-src 'none'", pagina.headers["content-security-policy"])
        self.assertEqual(pagina.headers["cache-control"], "no-store")
        self.assertIn("€\u00a0100.10", self.doe("GET", "/", headers={"Accept-Language": "en-GB"}).text)
        self.assertEqual(self.saldo.call_count, 2)  # per rekening één keer, ook na opnieuw openen

    def test_saldo_verbergen(self):
        self.log_in()
        self.doe("POST", "/saldo", data={"verberg": "1"})
        pagina = self.doe("GET", "/").text
        self.assertNotIn("100,10", pagina)
        self.assertIn("Saldo verborgen", pagina)
        self.nu += bank_web.SESSIE_SEC + 1  # ook na opnieuw inloggen
        self.log_in()
        self.assertNotIn("100,10", self.doe("GET", "/").text)
        self.doe("POST", "/saldo", data={"verberg": "0"})
        self.assertIn("100,10", self.doe("GET", "/").text)

    def test_koekjes(self):
        antwoord = self.mvd_stap(self.doe("GET", "/"))
        koek = next(k for k in antwoord.headers.get_list("set-cookie") if k.startswith("__Host-bank="))
        for eis in ("HttpOnly", "Secure", "SameSite=lax", "Path=/"):
            self.assertIn(eis, koek)

    def test_fout_bewijs_komt_niet_binnen(self):
        nu = int(self.nu)
        for claims, kop in (({"aud": "service:banksynergy"}, {}), ({"iss": "https://kwaad.example"}, {}),
                            ({"nonce": "anders"}, {}), ({"exp": nu - 60, "iat": nu - 90}, {}), ({"iat": nu + 600}, {}),
                            ({"auth_time": None}, {}), ({"auth_time": nu + 600}, {}), ({"acr": "mvd:strong"}, {}),
                            ({"acr": None}, {}), ({}, {"typ": "at+jwt"}), ({}, {"kid": "k2"}), ({}, {"alg": "none"})):
            with self.subTest(claims=claims, kop=kop):
                self.http, self.claims, self.kop = self.browser(), claims, kop
                self.assertEqual(self.mvd_stap(self.doe("GET", "/")).status_code, 403)
                self.assertEqual(self.doe("GET", "/").status_code, 303)

    def test_andere_sleutel_en_geen_recht(self):
        echt, self.mvd = self.mvd, NepMvd()
        self.assertEqual(self.mvd_stap(self.doe("GET", "/")).status_code, 403)
        self.mvd = echt
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(self.doe("GET", "/").headers["location"]).query)["state"][0]
        antwoord = self.doe("GET", "/inloggen/klaar", params={"state": state, "error": "access_denied"})
        self.assertEqual(antwoord.status_code, 403)
        self.assertIn("geen recht", antwoord.text)

    def test_state_hoort_bij_een_browser_en_werkt_een_keer(self):
        begin = self.doe("GET", "/")
        self.assertEqual(self.mvd_stap(begin, self.browser()).status_code, 403)
        self.assertEqual(self.mvd_stap(begin).status_code, 403)

    def test_sessie_loopt_af(self):
        self.log_in()
        self.assertEqual(self.doe("GET", "/").status_code, 200)
        self.nu += bank_web.SESSIE_SEC + 1
        self.assertEqual(self.doe("GET", "/").status_code, 303)

    def test_andere_host_en_herkomst(self):
        self.log_in()
        self.assertEqual(self.doe("GET", "/", headers={"Host": "kwaad.example"}).status_code, 421)
        for origin in (None, "null", "https://ander.example.test", "https://kwaad.example"):
            for pad in ("/koppelen", "/koppelen/plakken", "/vernieuwen", "/saldo"):
                self.assertEqual(self.doe("POST", pad, origin=origin, data={"bank": "Testbank"}).status_code, 403)
        self.assertEqual(self.gezien, [])
        self.assertEqual(self.doe("POST", "/koppelen", data={"bank": "x" * 9000}).status_code, 413)

    def test_onthoudt_begrensd(self):
        for _ in range(toegang.MAX_OPEN + 5):
            self.inlog.begin("/", False)
        self.assertEqual(len(self.inlog.open.items), toegang.MAX_OPEN)


class TestMvdToegang(Scherm):
    def test_pagina_verwijst_naar_mvd(self):
        self.assertEqual(self.doe("GET", "/toegang").status_code, 303)
        toegang.Toegang(lambda: self.nu).gezien("boekhouder <b>")
        self.log_in("/toegang")
        pagina = self.doe("GET", "/toegang").text
        for tekst in (f'href="{PERSONEN}/#/roles"', "boekhouder &lt;b&gt;", "ingelogd"):
            self.assertIn(tekst, pagina)
        self.assertNotIn('name="doe"', pagina)
        for pad in ("/toegang", "/passkey", "/uitloggen"):  # hier is geen tweede administratie
            self.assertIn(self.doe("POST", pad).status_code, (404, 405))


class TestKoppelen(Scherm):
    def start(self, bank="Testbank"):
        self.log_in("/koppelen?" + urllib.parse.urlencode({"bank": bank}))
        antwoord = self.doe("POST", "/koppelen", data={"bank": bank})
        self.assertEqual(antwoord.status_code, 200, antwoord.text)
        return antwoord

    def terug(self, **vraag):
        antwoord = self.doe("GET", "/koppelen/terug", params={"state": self.auth["state"]} | vraag)
        self.assertEqual((antwoord.status_code, antwoord.headers["location"]), (303, "/"))
        return self.doe("GET", "/").text

    def test_opnieuw_koppelen(self):
        self.bank.saldi()
        pagina = self.start()
        self.assertIn("url=https://bank-inlog.example/x?a=1&amp;b=2", pagina.text)
        self.assertEqual((self.auth["redirect_url"], self.auth["psu_type"]), (TERUG, "personal"))
        self.assertEqual(self.sessies(), SESSIES)
        with self.assertLogs("bank_mcp", logging.INFO) as logs:
            tekst = self.terug(code="c")
        self.assertIn("Testbank is gekoppeld: 1 rekening(en), geldig tot 01-07-2027.", tekst)
        self.assertEqual(self.sessies()["Testbank"]["accounts"][0]["uid"], "uid-nieuw")
        self.assertEqual(self.sessies()["Proefbank"], SESSIES["Proefbank"])
        self.assertNotIn(("saldi", "uid-geheim-1"), self.bank.geheugen)
        self.assertNotIn("Testbank", "".join(logs.output))
        self.assertNotIn("is gekoppeld", self.doe("GET", "/").text)
        self.assertIn("niet bij jou", self.terug(code="c"))  # dezelfde state werkt maar één keer
        self.assertEqual({m for m, p in self.gezien if p in ("/auth", "/sessions")}, {"POST"})

    def test_oude_koppeling_blijft_als_het_misgaat(self):
        gevallen = ((NIEUW | {"accounts": []}, {"code": "c"}, "geen rekeningen door"),
                    (NIEUW, {"error": "access_denied"}, "bij de bank gestopt"),
                    (eb_sync.ApiFout(400, "WRONG_CODE", "NL13TEST0123456789"), {"code": "c"}, "(WRONG_CODE)"),
                    (eb_sync.ApiFout(500, "<b>NL13</b>", "x"), {"code": "c"}, "(500)"),
                    (eb_sync.ApiFout(None, "", "x"), {"code": "c"}, "(geen antwoord)"))
        for self.bank_antwoord, vraag, verwacht in gevallen:
            with self.subTest(verwacht):
                self.http = self.browser()
                self.start()
                tekst = self.terug(**vraag)
                self.assertIn(verwacht, tekst)
                self.assertNotIn("NL13", tekst)
                self.assertEqual(self.sessies(), SESSIES)

    def test_herladen_houdt_de_uitslag(self):
        self.start()
        for _ in range(2):
            self.doe("GET", "/koppelen/terug", params={"state": self.auth["state"], "code": "c"})
        self.assertIn("is gekoppeld", self.doe("GET", "/").text)
        self.assertEqual(self.gezien.count(("POST", "/sessions")), 1)

    def test_melding_als_een_rekening_wegvalt(self):
        self.bank_antwoord = NIEUW | {"accounts": [NIEUW["accounts"][0] | {"account_id": {"iban": "NL00TEST0000009999"}}]}
        self.start()
        self.assertIn("1 rekening(en) van de vorige koppeling", self.terug(code="c"))

    def test_koppeling_hoort_bij_wie_begon(self):
        self.start()
        self.http, self.sub = self.browser(), "iemand-anders"
        self.log_in()
        self.assertIn("niet bij jou", self.terug(code="c"))
        self.assertEqual(self.sessies(), SESSIES)

    def test_terug_na_afgelopen_sessie(self):
        self.start()
        self.nu += bank_web.SESSIE_SEC + 1
        pad = "/koppelen/terug?" + urllib.parse.urlencode({"state": self.auth["state"], "code": "c"})
        self.log_in(pad)
        self.doe("GET", pad)
        self.assertIn("is gekoppeld", self.doe("GET", "/").text)

    def test_koppelen_vraagt_een_verse_passkey(self):
        self.log_in()
        self.assertNotIn("max_age", self.vraag)
        self.nu += bank_web.VERS_INGELOGD_SEC + bank_web.LEES_SEC + 1
        self.assertEqual(self.doe("GET", "/").status_code, 200)
        self.assertEqual(self.doe("POST", "/koppelen", data={"bank": "Testbank"}).status_code, 303)
        self.assertEqual(self.gezien, [])
        self.log_in("/koppelen?bank=Testbank")
        self.assertEqual(self.vraag["max_age"], "300")

    def test_andere_bank(self):
        self.log_in("/koppelen")
        self.gezien.clear()
        eerst = self.doe("GET", "/koppelen").text  # eerst de uitleg, nog zonder lijst
        self.assertIn("https://enablebanking.com/cp/applications", eerst)
        self.assertNotIn("<option", eerst)
        self.assertEqual(self.gezien, [])
        lijst = self.doe("GET", "/koppelen?lijst=1").text
        self.assertNotIn("<option>Testbank<", lijst)  # die is al gekoppeld
        self.assertIn("<option>Nieuwe &lt;b&gt;bank&lt;/b&gt;</option>", lijst)
        self.assertIn("Control Panel", self.doe("GET", "/koppelen", params={"bank": "Nieuwe <b>bank</b>"}).text)
        self.assertIn("niet in de lijst", self.doe("GET", "/koppelen", params={"bank": "Weg"}).text)
        self.assertIn("niet in de lijst", self.doe("POST", "/koppelen", data={"bank": "Weg"}).text)


class TestPlakken(TestKoppelen):
    """Zolang het adres van dit scherm niet bij Enable Banking staat."""
    redirect = eb_sync.REDIRECT

    def terug(self, **vraag):
        adres = self.redirect + "?" + urllib.parse.urlencode({"state": self.auth["state"]} | vraag)
        self.doe("POST", "/koppelen/plakken", data={"adres": adres})
        return self.doe("GET", "/").text

    def test_opnieuw_koppelen(self):
        pagina = self.start()
        self.assertNotIn('http-equiv="refresh"', pagina.text)
        self.assertIn('name="adres"', pagina.text)
        self.assertIn("is gekoppeld", self.terug(code="c"))


    def test_plakken_na_afgelopen_sessie(self):
        self.start()
        self.nu += bank_web.SESSIE_SEC + 1
        adres = self.redirect + "?" + urllib.parse.urlencode({"state": self.auth["state"], "code": "c"})
        verder = self.mvd_stap(self.doe("POST", "/koppelen/plakken", data={"adres": adres})).headers["location"]
        self.assertTrue(verder.startswith("/koppelen/terug?"))
        self.doe("GET", verder)
        self.assertIn("is gekoppeld", self.doe("GET", "/").text)


class TestOpmaak(unittest.TestCase):
    def test_saldo_en_bedrag(self):
        soorten = [{"soort": s} for s in ("XPCD", "CLAV", "ITBD", "CLBD")]
        self.assertEqual(bank_web.kies_saldo(soorten), ({"soort": "ITBD"}, "geboekt"))
        self.assertEqual(bank_web.kies_saldo(soorten[:2])[1], "beschikbaar")
        self.assertEqual(bank_web.bedrag(-1234567.5, "EUR", "nl"), "−€\u00a01.234.567,50")
        self.assertEqual(bank_web.bedrag(12, "USD", "en"), "USD\u00a012.00")

    def test_teksten_in_beide_talen(self):
        for sleutel, (nl, en) in bank_web.TEKST.items():
            self.assertEqual(set(re.findall(r"{\w+}", nl)), set(re.findall(r"{\w+}", en)), sleutel)

    def test_eigen_stijl_gebruikt_alleen_tokens(self):
        with open(os.path.join(bank_web.MAP, "app.css")) as f:
            stijl = f.read()
        self.assertIsNone(re.search(r"#[0-9a-f]{3,8}\b|rgb|hsl", stijl))
        bekend = ""
        for naam in ("tokens", "base", "semantic"):
            with open(os.path.join(bank_web.MAP, "ds", naam + ".css")) as f:
                bekend += f.read()
        for token in set(re.findall(r"var\((--[\w-]+)", stijl)):
            self.assertIn(token + ":", bekend)


class TestInstellen(unittest.TestCase):
    def test_uit_tenzij_ingesteld(self):
        with mock.patch.dict(os.environ, clear=True):
            self.assertEqual(bank_mcp.met_mvd(None, PERSONEN)[1], [])
            os.environ |= {"BANK_WEB_CLIENT": "c", "BANK_WEB_URL": "http://bank.example.test", "BANK_WEB_MVD": PERSONEN}
            with self.assertRaises(SystemExit):
                bank_mcp.met_mvd(None, PERSONEN)
            os.environ["BANK_WEB_URL"] = BASIS
            self.assertTrue(bank_mcp.met_mvd(None, PERSONEN)[1])

    def test_geen_betalingen(self):
        for module in (bank_web, bank_mcp, eb_sync):
            with open(module.__file__) as f:
                self.assertNotIn("/payments", f.read())


if __name__ == "__main__":
    unittest.main()
