"""Toegang zonder MVD, offline: een nagebouwde passkey en verzonnen gegevens."""
import asyncio, contextlib, hashlib, html, io, json, os, re, sys, unittest, urllib.parse
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cbor2  # noqa: E402
import httpx2  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from starlette.applications import Starlette  # noqa: E402
from test_bank_mcp import Basis  # noqa: E402

import bank_mcp  # noqa: E402
import bank_web  # noqa: E402
import eb_sync  # noqa: E402
import eigen_toegang  # noqa: E402
import mvd_verify  # noqa: E402

BASIS = "https://bank.example.test"


class Passkey:
    """Doet wat een telefoon doet: een sleutelpaar maken en een uitdaging ondertekenen."""

    def __init__(self, herkomst=BASIS, rp="bank.example.test", vlaggen=0x05):
        self.herkomst, self.rp, self.vlaggen = herkomst, rp, vlaggen  # 0x05: aanwezig en gecontroleerd
        self.sleutel, self.id, self.teller = ec.generate_private_key(ec.SECP256R1()), os.urandom(16), 0

    def antwoord(self, soort, uitdaging, extra=b"", vlaggen=0):
        client = json.dumps({"type": soort, "challenge": uitdaging, "origin": self.herkomst}).encode()
        gegevens = (hashlib.sha256(self.rp.encode()).digest() + bytes([self.vlaggen | vlaggen])
                    + self.teller.to_bytes(4, "big") + extra)
        return client, gegevens

    def json(self, **antwoord):
        kenmerk = eb_sync.b64(self.id)
        return json.dumps({"id": kenmerk, "rawId": kenmerk, "type": "public-key", "clientExtensionResults": {},
                           "response": {k: eb_sync.b64(v) for k, v in antwoord.items()}})

    def maak(self, opties):
        p = self.sleutel.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: p.x.to_bytes(32, "big"), -3: p.y.to_bytes(32, "big")})
        client, gegevens = self.antwoord("webauthn.create", opties["challenge"],
                                         bytes(16) + len(self.id).to_bytes(2, "big") + self.id + cose, 0x40)
        return self.json(clientDataJSON=client,
                         attestationObject=cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": gegevens}))

    def teken(self, opties):
        client, gegevens = self.antwoord("webauthn.get", opties["challenge"])
        handtekening = self.sleutel.sign(gegevens + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return self.json(clientDataJSON=client, authenticatorData=gegevens, signature=handtekening)


class Eigen(Basis):
    def setUp(self):
        super().setUp()
        self.toegang = eigen_toegang.Toegang(klok=lambda: self.nu)
        self.inlog = eigen_toegang.PasskeyInlog(self.toegang, BASIS, klok=lambda: self.nu)
        self.app = Starlette(routes=bank_web.maak_routes(self.bank, BASIS, self.inlog, BASIS + "/koppelen/terug",
                                                         lambda: self.nu))
        self.http = self.browser()

    def browser(self):
        return httpx2.AsyncClient(transport=httpx2.ASGITransport(app=self.app), base_url=BASIS)

    def doe(self, methode, pad, http=None, origin=BASIS, **kw):
        koppen = {"Origin": origin} if methode == "POST" and origin else {}
        return asyncio.run((http or self.http).request(methode, pad, headers=koppen, **kw))

    def formulier(self, pagina):
        """(state, opties) uit de pagina die de passkey vraagt."""
        self.assertEqual(pagina.status_code, 200, pagina.text)
        state = re.search(r'name="state" value="([^"]+)"', pagina.text)[1]
        return state, json.loads(html.unescape(re.search(r'data-opties="([^"]+)"', pagina.text)[1]))

    def voeg_toe(self, passkey, code=None, http=None):
        state, opties = self.formulier(self.doe("POST", "/toegang", http, data={"code": code or self.toegang.nieuwe_code()}))
        return self.doe("POST", "/toegang/klaar", http, data={"state": state, "antwoord": passkey.maak(opties)})

    def log_in(self, passkey, pad="/", http=None):
        naar = self.doe("GET", pad, http)
        self.assertEqual(naar.status_code, 303)
        self.assertTrue(naar.headers["location"].startswith("/inloggen?state="))
        state, opties = self.formulier(self.doe("GET", naar.headers["location"], http))
        self.laatste = {"state": state, "antwoord": passkey.teken(opties)}
        return self.doe("POST", "/inloggen/klaar", http, data=self.laatste)


class TestPasskey(Eigen):
    def test_toevoegen_inloggen_uitloggen(self):
        passkey = Passkey()
        self.assertEqual(self.voeg_toe(passkey).headers["location"], "/")
        self.assertEqual(self.doe("GET", "/").status_code, 303)  # toevoegen is nog niet inloggen
        klaar = self.log_in(passkey, "/koppelen?bank=Testbank")
        self.assertEqual(klaar.headers["location"], "/koppelen?bank=Testbank")
        koek = next(k for k in klaar.headers.get_list("set-cookie") if k.startswith("__Host-bank="))
        for eis in ("HttpOnly", "Secure", "SameSite=lax", "Path=/"):
            self.assertIn(eis, koek)
        pagina = self.doe("GET", "/").text
        self.assertIn("100,10", pagina)
        self.assertIn("Uitloggen", pagina)
        oud = dict(self.http.cookies)
        self.assertEqual(self.doe("POST", "/uitloggen").status_code, 303)
        ander = self.browser()
        ander.cookies.update(oud)
        self.assertEqual(self.doe("GET", "/", ander).status_code, 303)

    def test_antwoord_werkt_een_keer_en_alleen_in_dezelfde_browser(self):
        passkey = Passkey()
        self.voeg_toe(passkey)
        self.assertEqual(self.log_in(passkey).status_code, 303)
        self.assertEqual(self.doe("POST", "/inloggen/klaar", data=self.laatste).status_code, 403)
        state, opties = self.formulier(self.doe("GET", self.doe("GET", "/", self.browser()).headers["location"]))
        self.assertEqual(self.doe("POST", "/inloggen/klaar", self.browser(),
                                  data={"state": state, "antwoord": passkey.teken(opties)}).status_code, 403)

    def test_verkeerde_passkeys(self):
        goed = Passkey()
        self.voeg_toe(goed)
        vreemd = Passkey()
        nagemaakt = Passkey()
        nagemaakt.id = goed.id
        for naam, kw in (("andere site", {"herkomst": "https://kwaad.example"}), ("ander domein", {"rp": "kwaad.example"}),
                         ("zonder controle", {"vlaggen": 0x01})):
            fout = Passkey(**kw)
            fout.id, fout.sleutel = goed.id, goed.sleutel
            with self.subTest(naam):
                self.assertEqual(self.log_in(fout, http=self.browser()).status_code, 403)
        for fout in (vreemd, nagemaakt):
            self.assertEqual(self.log_in(fout, http=self.browser()).status_code, 403)
        for antwoord in ("", "{}", "[]", "null", '{"id":1}', "x" * 100):
            http = self.browser()
            state, _ = self.formulier(self.doe("GET", self.doe("GET", "/", http).headers["location"], http))
            kapot = self.doe("POST", "/inloggen/klaar", http, data={"state": state, "antwoord": antwoord})
            self.assertEqual(kapot.status_code, 403, antwoord)

    def test_code(self):
        code = self.toegang.nieuwe_code()
        self.assertEqual(self.doe("POST", "/toegang", data={"code": "ABCD-ABCD-ABCD-ABCD"}).status_code, 400)
        self.assertEqual(self.voeg_toe(Passkey(), code.lower().replace("-", " ")).status_code, 303)
        self.assertEqual(self.doe("POST", "/toegang", data={"code": code}).status_code, 400)  # werkt één keer
        code = self.toegang.nieuwe_code()
        state, opties = self.formulier(self.doe("POST", "/toegang", data={"code": code}))
        self.nu += eigen_toegang.CODE_SEC + 1
        self.assertEqual(self.doe("POST", "/toegang", data={"code": code}).status_code, 400)
        self.assertEqual(self.doe("POST", "/toegang/klaar",
                                  data={"state": state, "antwoord": Passkey().maak(opties)}).status_code, 400)
        self.assertEqual(len(self.toegang.lees()["passkeys"]), 1)
        for leeg in ("", "-"):
            self.assertEqual(self.doe("POST", "/toegang", data={"code": leeg}).status_code, 400)

    def test_twee_browsers_met_dezelfde_code(self):
        code = self.toegang.nieuwe_code()
        a, b = self.browser(), self.browser()
        eerste = self.formulier(self.doe("POST", "/toegang", a, data={"code": code}))
        tweede = self.formulier(self.doe("POST", "/toegang", b, data={"code": code}))
        uit = [self.doe("POST", "/toegang/klaar", h, data={"state": s, "antwoord": Passkey().maak(o)}).status_code
               for h, (s, o) in ((a, eerste), (b, tweede))]
        self.assertEqual((uit, len(self.toegang.lees()["passkeys"])), ([303, 400], 1))

    def test_ingetrokken_passkey_is_meteen_uitgelogd(self):
        passkey = Passkey()
        self.voeg_toe(passkey)
        self.log_in(passkey)
        self.assertEqual(self.doe("GET", "/").status_code, 200)
        with contextlib.redirect_stdout(io.StringIO()):
            eigen_toegang.main(["passkey-weg", "1"])
        self.assertEqual(self.doe("GET", "/").status_code, 303)
        self.assertEqual(self.log_in(passkey).status_code, 403)

    def test_stroom_verzoeken_verdringt_toevoegen_niet(self):
        state, opties = self.formulier(self.doe("POST", "/toegang", data={"code": self.toegang.nieuwe_code()}))
        for _ in range(bank_web.MAX_OPEN + 1):
            self.inlog.begin("/", False)
        self.assertEqual(self.doe("POST", "/toegang/klaar",
                                  data={"state": state, "antwoord": Passkey().maak(opties)}).status_code, 303)

    def test_andere_site_en_script(self):
        for pad in ("/toegang", "/toegang/klaar", "/inloggen/klaar", "/uitloggen"):
            for origin in ("https://kwaad.example", None):
                self.assertEqual(self.doe("POST", pad, origin=origin, data={"code": "x"}).status_code, 403, pad)
        naar = self.doe("GET", "/").headers["location"]
        self.assertIn("script-src 'self'", self.doe("GET", naar).headers["content-security-policy"])
        self.assertNotIn("script-src", self.doe("GET", "/toegang").headers["content-security-policy"])
        self.assertTrue(self.doe("GET", "/web/passkey.js").headers["content-type"].startswith("text/javascript"))
        self.assertEqual(self.doe("GET", "/inloggen?state=x").status_code, 303)

    def test_koppelen_vraagt_verse_passkey(self):
        passkey = Passkey()
        self.voeg_toe(passkey)
        self.log_in(passkey)
        self.nu += 3600
        self.assertEqual(self.doe("GET", "/").status_code, 200)  # de sessie loopt nog
        self.assertEqual(self.doe("GET", "/koppelen?bank=Testbank").status_code, 303)


class TestAgents(Eigen):
    def test_sleutel(self):
        agents = eigen_toegang.Agents(self.toegang, BASIS)
        uit = io.StringIO()
        with contextlib.redirect_stdout(uit):
            eigen_toegang.main(["agent", "boekhouder"])
        sleutel = re.search(r"bank_\S+", uit.getvalue())[0]
        self.assertEqual(agents.verify(sleutel).name, "boekhouder")
        with open(self.toegang.pad) as f:
            self.assertNotIn(sleutel, f.read())
        self.assertEqual(os.stat(self.toegang.pad).st_mode & 0o777, 0o600)
        nieuw = self.toegang.nieuwe_agent("boekhouder")
        for fout in (sleutel, "", "bank_", nieuw + "x"):
            with self.assertRaises(mvd_verify.InvalidToken):
                agents.verify(fout)
        with contextlib.redirect_stdout(io.StringIO()):
            eigen_toegang.main(["agent-weg", "boekhouder"])
        with self.assertRaises(mvd_verify.InvalidToken):
            agents.verify(nieuw)

    def test_andere_gebruiker(self):
        with mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1), self.assertRaises(SystemExit):
            eigen_toegang.main(["agent", "boekhouder"])
        self.assertFalse(os.path.exists(self.toegang.pad))

    def test_foute_opdrachten(self):
        for opdracht in (["agent", "a\nb"], ["agent", ""], ["agent-weg", "niemand"], ["passkey-weg", "1"], ["passkey-weg", "0"]):
            with self.assertRaises(SystemExit):
                eigen_toegang.main(opdracht)


class TestInstellen(Eigen):
    def test_mvd_half_ingesteld(self):
        with mock.patch.dict(os.environ, {"BANK_WEB_CLIENT": "c"}, clear=True), \
                mock.patch.object(eb_sync, "need_conf", return_value={}), self.assertRaisesRegex(SystemExit, "MVD_ISSUER"):
            bank_mcp.main()

    def test_adres(self):
        for goed, terug in (("https://bank.example.test", "https://bank.example.test/koppelen/terug"),
                            ("http://localhost:8768", eb_sync.REDIRECT)):
            with mock.patch.dict(os.environ, clear=True), mock.patch.object(bank_web, "maak_routes") as routes:
                bank_mcp.zelfstandig(self.bank, goed)
                self.assertEqual(routes.call_args.args[3], terug)
        for fout in ("http://bank.example.test", "http://127.0.0.1:8768", "https://bank.example.test/pad", "bank", ""):
            with self.assertRaises(SystemExit, msg=fout):
                bank_mcp.zelfstandig(self.bank, fout)


if __name__ == "__main__":
    unittest.main()
