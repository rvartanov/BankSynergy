"""Toegang zonder MVD, offline: een nagebouwde passkey en verzonnen gegevens."""
import asyncio, base64, contextlib, hashlib, html, io, json, os, re, socket, sys, threading, time, unittest, urllib.parse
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
import mcp_oauth  # noqa: E402
import passkeys  # noqa: E402
import toegang  # noqa: E402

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
        self.klok = lambda: self.nu
        self.toegang = toegang.Toegang(self.klok)
        self.inlog = passkeys.PasskeyInlog(self.toegang, BASIS, self.klok)
        self.provider = mcp_oauth.Provider(self.toegang, BASIS, self.klok)
        self.app = Starlette(routes=bank_web.maak_routes(
            self.bank, BASIS, self.inlog, BASIS + "/koppelen/terug", self.klok, self.toegang, self.provider))
        self.http = self.browser()

    def persoon(self, naam="Beheerder", rol="beheerder", http=None):
        """Een persoon met een passkey, meteen ingelogd. Geeft (id, passkey)."""
        pid, passkey = self.toegang.nieuwe_persoon(naam, rol, "test"), Passkey()
        self.voeg_toe(passkey, self.toegang.nieuwe_code(pid, "test"), http)
        self.assertEqual(self.log_in(passkey, http=http).status_code, 303)
        return pid, passkey

    def eerste_code(self):
        with contextlib.redirect_stdout(io.StringIO()) as uit:
            toegang.opdracht(mock.Mock(cmd="passkey", naam=None), self.toegang)
        return re.search(r"\S{19}", uit.getvalue())[0]

    def aantal_passkeys(self):
        return sum(len(p["passkeys"]) for p in self.toegang.lees()["personen"].values())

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
        state, opties = self.formulier(self.doe("POST", "/passkey", http, data={"code": code or self.eerste_code()}))
        return self.doe("POST", "/passkey/klaar", http, data={"state": state, "antwoord": passkey.maak(opties)})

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
        self.nu += bank_web.POGING_SEC + 1
        for antwoord in ("", "{}", "[]", "null", '{"id":1}', "x" * 100):
            http = self.browser()
            state, _ = self.formulier(self.doe("GET", self.doe("GET", "/", http).headers["location"], http))
            kapot = self.doe("POST", "/inloggen/klaar", http, data={"state": state, "antwoord": antwoord})
            self.assertEqual(kapot.status_code, 403, antwoord)

    def test_code(self):
        code = self.eerste_code()
        self.assertEqual(self.doe("POST", "/passkey", data={"code": "ABCD-ABCD-ABCD-ABCD"}).status_code, 400)
        self.assertEqual(self.voeg_toe(Passkey(), code.lower().replace("-", " ")).status_code, 303)
        self.assertEqual(self.doe("POST", "/passkey", data={"code": code}).status_code, 400)  # werkt één keer
        code = self.eerste_code()
        state, opties = self.formulier(self.doe("POST", "/passkey", data={"code": code}))
        self.nu += toegang.CODE_SEC + 1
        self.assertEqual(self.doe("POST", "/passkey", data={"code": code}).status_code, 400)
        self.assertEqual(self.doe("POST", "/passkey/klaar",
                                  data={"state": state, "antwoord": Passkey().maak(opties)}).status_code, 400)
        self.assertEqual(self.aantal_passkeys(), 1)
        for leeg in ("", "-"):
            self.assertEqual(self.doe("POST", "/passkey", data={"code": leeg}).status_code, 400)

    def test_twee_browsers_met_dezelfde_code(self):
        code = self.eerste_code()
        a, b = self.browser(), self.browser()
        eerste = self.formulier(self.doe("POST", "/passkey", a, data={"code": code}))
        tweede = self.formulier(self.doe("POST", "/passkey", b, data={"code": code}))
        uit = [self.doe("POST", "/passkey/klaar", h, data={"state": s, "antwoord": Passkey().maak(o)}).status_code
               for h, (s, o) in ((a, eerste), (b, tweede))]
        self.assertEqual((uit, self.aantal_passkeys()), ([303, 400], 1))

    def test_ingetrokken_passkey_is_meteen_uitgelogd(self):
        pid, _ = self.persoon()
        tweede, http = Passkey(), self.browser()
        self.voeg_toe(tweede, self.toegang.nieuwe_code(pid, "test"), http)
        self.log_in(tweede, http=http)
        self.assertEqual(self.doe("GET", "/", http).status_code, 200)
        self.doe("POST", "/toegang", data={"doe": "passkey_weg", "persoon": pid, "passkey": eb_sync.b64(tweede.id)})
        self.assertEqual(self.doe("GET", "/", http).status_code, 303)
        self.assertEqual(self.log_in(tweede, http=http).status_code, 403)
        self.assertEqual(self.doe("GET", "/").status_code, 200)

    def test_te_vaak_fout(self):
        for _ in range(bank_web.POGINGEN):
            self.assertEqual(self.doe("POST", "/passkey", data={"code": "FOUT"}).status_code, 400)
        code = self.eerste_code()
        self.assertEqual(self.doe("POST", "/passkey", data={"code": code}).status_code, 429)
        self.nu += bank_web.POGING_SEC + 1
        self.assertEqual(self.doe("POST", "/passkey", data={"code": code}).status_code, 200)
        self.assertEqual(sum(not r["goed"] for r in self.toegang.logboek()), bank_web.POGINGEN)

    def test_sessie_overleeft_herstart_maar_niet_de_einddatum(self):
        self.persoon()
        self.inlog.sessies.levend.clear()
        self.assertEqual(self.doe("GET", "/").status_code, 200)
        self.nu += toegang.SESSIE_SEC
        self.assertEqual(self.doe("GET", "/").status_code, 303)

    def test_stroom_verzoeken_verdringt_toevoegen_niet(self):
        state, opties = self.formulier(self.doe("POST", "/passkey", data={"code": self.eerste_code()}))
        for _ in range(toegang.MAX_OPEN + 1):
            self.inlog.begin("/", False)
        self.assertEqual(self.doe("POST", "/passkey/klaar",
                                  data={"state": state, "antwoord": Passkey().maak(opties)}).status_code, 303)

    def test_andere_site_en_script(self):
        for pad in ("/passkey", "/toegang", "/toegang/app", "/passkey/klaar", "/inloggen/klaar", "/uitloggen"):
            for origin in ("https://kwaad.example", None):
                self.assertEqual(self.doe("POST", pad, origin=origin, data={"code": "x"}).status_code, 403, pad)
        naar = self.doe("GET", "/").headers["location"]
        self.assertIn("script-src 'self'", self.doe("GET", naar).headers["content-security-policy"])
        self.assertNotIn("script-src", self.doe("GET", "/passkey").headers["content-security-policy"])
        self.assertTrue(self.doe("GET", "/web/passkey.js").headers["content-type"].startswith("text/javascript"))
        self.assertEqual(self.doe("GET", "/inloggen?state=x").status_code, 303)

    def test_koppelen_vraagt_verse_passkey(self):
        passkey = Passkey()
        self.voeg_toe(passkey)
        self.log_in(passkey)
        self.nu += 3600
        self.assertEqual(self.doe("GET", "/").status_code, 200)  # de sessie loopt nog
        self.assertEqual(self.doe("GET", "/koppelen?bank=Testbank").status_code, 303)


class TestPersonen(Eigen):
    def wijzig(self, http=None, **velden):
        self.doe("POST", "/toegang", http, data=velden)
        return self.doe("GET", "/toegang", http).text

    def test_lezer_ziet_alleen_saldi_en_zichzelf(self):
        baas, _ = self.persoon()
        http = self.browser()
        lezer, _ = self.persoon("Huisgenoot", "lezer", http)
        overzicht = self.doe("GET", "/", http).text
        self.assertIn("100,10", overzicht)
        self.assertNotIn("/koppelen", overzicht)
        eigen = self.doe("GET", "/toegang", http).text
        self.assertIn("Huisgenoot", eigen)
        for verborgen in ("Beheerder", "Sleutel maken", "Logboek", "persoon_weg"):
            self.assertNotIn(verborgen, eigen)
        for methode, pad in (("GET", "/koppelen"), ("POST", "/koppelen"), ("GET", "/koppelen/terug"), ("POST", "/koppelen/plakken"),
                             ("GET", "/toegang/app"), ("POST", "/toegang/app")):
            self.assertEqual(self.doe(methode, pad, http).status_code, 403, pad)
        voor = self.toegang.lees()
        sessie = next(s["id"] for s in voor["sessies"].values() if s["persoon"] == baas)
        passkey = voor["personen"][baas]["passkeys"][0]["id"]
        for velden in ({"doe": "rol", "persoon": lezer, "rol": "beheerder"}, {"doe": "persoon_weg", "persoon": baas},
                       {"doe": "code", "persoon": baas}, {"doe": "passkey_weg", "persoon": baas, "passkey": passkey},
                       {"doe": "passkey_weg", "persoon": lezer, "passkey": passkey}, {"doe": "sessie_weg", "sessie": sessie},
                       {"doe": "persoon_erbij", "naam": "x", "rol": "beheerder"}, {"doe": "sleutel", "naam": "x", "rechten": "alles"},
                       {"doe": "token_weg", "token": "x"}, {"doe": "token_rechten", "token": "x"}, {}):
            self.doe("POST", "/toegang", http, data=velden)
            na = self.toegang.lees()
            self.assertEqual([na[k] for k in ("personen", "tokens", "codes")], [voor[k] for k in ("personen", "tokens", "codes")], velden)
            self.assertIn(sessie, [s["id"] for s in na["sessies"].values()])
        self.assertIn(("Huisgenoot", "geen_recht", "/toegang", False),
                      [(r["wie"], r["wat"], r["doel"], r["goed"]) for r in self.toegang.logboek()])
        self.assertIn("Code voor Huisgenoot", self.doe("POST", "/toegang", http, data={"doe": "code", "persoon": lezer}).text)

    def test_laatste_beheerder_blijft(self):
        pid, passkey = self.persoon()
        self.toegang.nieuwe_persoon("Zonder passkey", "beheerder", "test")
        for velden in ({"doe": "rol", "rol": "lezer"}, {"doe": "persoon_weg"}, {"doe": "passkey_weg", "passkey": eb_sync.b64(passkey.id)}):
            self.assertIn("moet een beheerder", self.wijzig(persoon=pid, **velden))
        self.assertEqual(self.doe("GET", "/").status_code, 200)

    def test_persoon_weg_neemt_alles_mee(self):
        self.persoon()
        http = self.browser()
        ander, passkey = self.persoon("Ander", http=http)
        sleutel = self.toegang.nieuwe_sleutel("agent-a", ["saldi"], 30, ander, "Ander")
        self.assertIn("is bewaard", self.wijzig(doe="persoon_weg", persoon=ander))
        self.assertEqual(self.doe("GET", "/", http).status_code, 303)
        self.assertEqual(self.log_in(passkey, http=http).status_code, 403)
        self.assertIsNone(self.toegang.agent(sleutel))

    def test_code_van_weggehaalde_beheerder(self):
        eerste, _ = self.persoon("Eerste", http=self.browser())
        for weg in (lambda p: self.toegang.persoon_weg(p, "test"), lambda p: self.toegang.zet_rol(p, "lezer", "test")):
            ander = self.toegang.nieuwe_persoon("Ander", "beheerder", "test")
            code = self.toegang.nieuwe_code(eerste, "Ander")
            weg(ander)
            self.assertEqual(self.doe("POST", "/passkey", data={"code": code}).status_code, 400)

    def test_beschadigd_bestand(self):
        with open(self.toegang.pad, "w") as f:
            f.write('{"personen": {')
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(SystemExit, "beschadigd"):
            toegang.main(["lijst"])

    def test_nieuwe_persoon_en_sessie_beeindigen(self):
        self.persoon()
        antwoord = self.doe("POST", "/toegang", data={"doe": "persoon_erbij", "naam": " <i>Gast</i> ", "rol": "lezer"}).text
        self.assertIn("Code voor &lt;i&gt;Gast&lt;/i&gt;", antwoord)
        code, http, passkey = re.search(r"<code>(\S{19})</code>", antwoord)[1], self.browser(), Passkey()
        self.voeg_toe(passkey, code, http)
        self.log_in(passkey, http=http)
        sessie = next(s["id"] for s in self.toegang.lees()["sessies"].values() if s["passkey"] == eb_sync.b64(passkey.id))
        self.wijzig(doe="sessie_weg", sessie=sessie)
        self.assertEqual(self.doe("GET", "/", http).status_code, 303)
        self.assertIn("al in gebruik", self.wijzig(doe="persoon_erbij", naam="beheerder", rol="lezer"))
        for naam in ("", "x" * 41):
            self.assertIn("hooguit 40", self.wijzig(doe="persoon_erbij", naam=naam, rol="lezer"))

    def test_toegang_vraagt_verse_passkey(self):
        self.persoon()
        self.nu += 3600
        self.assertEqual(self.doe("GET", "/").status_code, 200)
        self.assertEqual(self.doe("GET", "/toegang").status_code, 303)
        self.doe("POST", "/toegang", data={"doe": "sleutel", "naam": "agent-a", "rechten": "alles", "dagen": "0"})
        self.assertEqual(self.toegang.lees()["tokens"], {})


class TestSleutels(Eigen):
    def maak(self, **velden):
        pagina = self.doe("POST", "/toegang", data={"doe": "sleutel", "naam": "agent-a", "rechten": "saldi", "dagen": "30"} | velden).text
        return re.search(r"<code>(bank_\S+)</code>", pagina)[1]

    def test_maken_wijzigen_verlopen_intrekken(self):
        self.persoon()
        sleutel = self.maak()
        tid, t = self.toegang.agent(sleutel)
        self.assertEqual((t["naam"], t["rechten"]), ("agent-a", ["saldi"]))
        for pad in (self.toegang.pad, self.toegang.logpad):
            with open(pad) as f:
                self.assertNotIn(sleutel, f.read())
            self.assertEqual(os.stat(pad).st_mode & 0o777, 0o600)
        self.assertNotIn(sleutel, self.doe("GET", "/toegang").text)
        self.doe("POST", "/toegang", data={"doe": "token_rechten", "token": tid, "rechten": "alles"})
        self.assertEqual(self.toegang.agent(sleutel)[1]["rechten"], ["saldi", "transacties"])
        self.nu += 30 * 86400
        self.assertIsNone(self.toegang.agent(sleutel))
        self.nu -= 1
        self.assertTrue(self.toegang.agent(sleutel))
        for fout in ("", "bank_", sleutel + "x"):
            self.assertIsNone(self.toegang.agent(fout))
        self.toegang.token_weg(tid, "test")
        self.assertIsNone(self.toegang.agent(sleutel))

    def test_onbekende_keuzes(self):
        self.persoon()
        for velden in ({"rechten": "betalen"}, {"rechten": ""}, {"dagen": "9999"}, {"dagen": "x"}, {"naam": ""}):
            self.doe("POST", "/toegang", data={"doe": "sleutel", "naam": "agent-a", "rechten": "saldi", "dagen": "30"} | velden)
        self.assertEqual(self.toegang.lees()["tokens"], {})

    def test_opdrachtregel(self):
        def doe(*opdracht):
            with contextlib.redirect_stdout(io.StringIO()) as uit:
                toegang.main(list(opdracht))
            return uit.getvalue()
        with self.assertRaises(SystemExit):
            doe("agent", "agent-a")  # eerst een beheerder
        self.assertRegex(doe("passkey"), r"[A-Z0-9-]{19}")
        sleutel = re.search(r"bank_\S+", doe("agent", "agent-a", "--alleen-saldi"))[0]
        self.assertEqual(toegang.Toegang().agent(sleutel)[1]["rechten"], ["saldi"])
        self.assertIn("agent-a (sleutel), saldi", doe("lijst"))
        doe("agent-weg", "agent-a")
        self.assertIsNone(toegang.Toegang().agent(sleutel))
        for fout in (["agent", ""], ["agent-weg", "niemand"], ["passkey", "--naam", "niemand"], ["agent", "a", "--dagen", "5"]):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                doe(*fout)
        with mock.patch.object(os, "geteuid", return_value=os.geteuid() + 1), self.assertRaises(SystemExit):
            doe("lijst")


class TestApps(Eigen):
    terug = "http://127.0.0.1:5555/callback"

    def setUp(self):
        super().setUp()
        self.nu = time.time()  # de MCP-bibliotheek kijkt op de echte klok
        self.app = bank_mcp.maak_app(self.bank, ["bank.example.test"], None, self.app.routes, self.provider)
        self.http = self.browser()

    def json(self, methode, pad, **kw):
        antwoord = self.doe(methode, pad, self.browser(), origin=None, **kw)
        return antwoord.status_code, antwoord.json() if antwoord.content else None

    def meld_aan(self, terug=None, **extra):
        return self.json("POST", "/register", json={"client_name": "Voorbeeldapp", "redirect_uris": [terug or self.terug]} | extra)

    def vraag(self, client, **anders):
        self.verifier = "v" * 50
        uitdaging = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).rstrip(b"=").decode()
        vraag = {"response_type": "code", "client_id": client, "redirect_uri": self.terug, "state": "s1",
                 "code_challenge": uitdaging, "code_challenge_method": "S256", "resource": BASIS + "/mcp"} | anders
        return self.doe("GET", "/authorize", params=vraag)

    def koppel(self, rechten="saldi"):
        client = self.meld_aan()[1]["client_id"]
        naar = self.vraag(client).headers["location"].removeprefix(BASIS)
        pagina = self.doe("GET", naar)
        self.assertEqual(pagina.status_code, 200, naar)
        self.assertIn("form-action 'self' http://127.0.0.1:5555;", pagina.headers["content-security-policy"])
        self.aanvraag = {"aanvraag": naar.split("aanvraag=")[1], "rechten": rechten, "doe": "geef"}
        klaar = self.doe("POST", "/toegang/app", data=self.aanvraag)
        adres = klaar.headers["location"]
        self.assertTrue(adres.startswith(self.terug + "?code="), adres)
        self.code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(adres).query))
        self.assertEqual(self.code["state"], "s1")
        return client

    def wissel(self, client, **anders):
        return self.json("POST", "/token", data={"grant_type": "authorization_code", "code": self.code["code"], "client_id": client,
                                                 "redirect_uri": self.terug, "code_verifier": self.verifier} | anders)

    def ververs(self, client, token):
        return self.json("POST", "/token", data={"grant_type": "refresh_token", "refresh_token": token, "client_id": client})

    def lees(self, token):
        return asyncio.run(self.provider.load_access_token(token))

    def test_koppelen_vernieuwen_intrekken(self):
        self.persoon()
        client = self.koppel()
        self.assertEqual(self.wissel(client, code_verifier="x" * 50)[0], 400)
        status, paar = self.wissel(client)
        self.assertEqual((status, paar["scope"], paar["expires_in"]), (200, "saldi", 3600))
        toegangsbewijs = self.lees(paar["access_token"])
        self.assertEqual((toegangsbewijs.scopes, toegangsbewijs.claims["naam"]), (["saldi"], "Voorbeeldapp"))
        with open(self.toegang.pad) as f:
            schijf = f.read()
        for geheim in (paar["access_token"], paar["refresh_token"], self.code["code"]):
            self.assertNotIn(geheim, schijf)
        self.nu += 3601
        self.assertIsNone(self.lees(paar["access_token"]))
        nieuw = self.ververs(client, paar["refresh_token"])[1]
        self.assertTrue(self.lees(nieuw["access_token"]))
        self.assertEqual(self.ververs(client, paar["refresh_token"])[0], 200)  # het antwoord ging verloren
        self.doe("POST", "/toegang", data={"doe": "token_weg", "token": toegangsbewijs.subject})
        self.nu -= 3601  # zodat de passkey vers is
        self.doe("POST", "/toegang", data={"doe": "token_weg", "token": toegangsbewijs.subject})
        self.assertIsNone(self.lees(nieuw["access_token"]))
        self.assertEqual(self.ververs(client, nieuw["refresh_token"])[0], 400)

    def test_gestolen_tokens_stoppen_de_koppeling(self):
        self.persoon()
        client = self.koppel()
        paar = self.wissel(client)[1]
        nieuw = self.ververs(client, paar["refresh_token"])[1]
        self.nu += mcp_oauth.HERHAAL_SEC + 5
        self.assertEqual(self.ververs(client, paar["refresh_token"])[0], 400)
        self.assertIsNone(self.lees(nieuw["access_token"]))
        self.assertIn("app_hergebruik", [r["wat"] for r in self.toegang.logboek()])
        # Een dief die binnen een minuut herhaalt, valt op zodra de echte app weer vernieuwt.
        self.nu = time.time()
        client = self.koppel()
        paar = self.wissel(client)[1]
        echt = self.ververs(client, paar["refresh_token"])[1]
        dief = self.ververs(client, paar["refresh_token"])[1]
        self.nu += 3000
        self.assertEqual(self.ververs(client, echt["refresh_token"])[0], 400)
        self.assertIsNone(self.lees(dief["access_token"]))
        self.assertEqual(self.ververs(client, dief["refresh_token"])[0], 400)
        self.nu -= 3000
        client = self.koppel()
        paar = self.wissel(client)[1]
        self.assertEqual(self.wissel(client)[0], 400)  # dezelfde code nog eens
        self.assertIsNone(self.lees(paar["access_token"]))

    def test_app_stopt_zelf(self):
        self.persoon()
        client = self.koppel()
        paar = self.wissel(client)[1]
        ander = self.meld_aan()[1]["client_id"]
        self.assertEqual(self.ververs(ander, paar["refresh_token"])[0], 400)
        # een publieke app heeft geen geheim, maar de bibliotheek verwacht het veld
        self.json("POST", "/revoke", data={"token": paar["access_token"], "client_id": client, "client_secret": ""})
        self.assertIsNone(self.lees(paar["access_token"]))

    def test_weigeren_en_opnieuw_gebruiken(self):
        self.persoon()
        self.koppel()
        self.assertEqual(self.doe("POST", "/toegang/app", data=self.aanvraag).status_code, 400)
        client = self.meld_aan()[1]["client_id"]
        naar = self.vraag(client).headers["location"]
        weg = self.doe("POST", "/toegang/app", data={"aanvraag": naar.split("aanvraag=")[1], "rechten": "alles", "doe": "weiger"})
        self.assertEqual(weg.headers["location"], self.terug + "?error=access_denied&state=s1")

    def test_vreemde_apps(self):
        for adres in ("https://kwaad.example/cb", "http://bank.example.test/cb", "https://claude.ai.kwaad.example/cb",
                      "https://claude.ai@kwaad.example/cb", "javascript:alert(1)", "app://x",
                      "https://claude.ai:444/api/mcp/auth_callback", "https://claude.ai/public/x"):
            self.assertEqual(self.meld_aan(adres)[0], 400, adres)
        status, app = self.meld_aan("https://claude.ai/api/mcp/auth_callback", token_endpoint_auth_method="client_secret_post")
        self.assertEqual((status, app["token_endpoint_auth_method"], app.get("client_secret")), (201, "none", None))
        client = self.meld_aan()[1]["client_id"]
        self.assertEqual(self.vraag(client, redirect_uri="http://127.0.0.1:5555/anders").status_code, 400)
        self.assertIn("error=invalid_request", self.vraag(client, resource="https://ander.example.test").headers["location"])
        self.assertIn("error=invalid_request", self.vraag(client, code_challenge_method="plain").headers["location"])
        self.assertEqual(self.toegang.lees()["tokens"], {})  # een aanmelding komt niet op schijf

    def test_weggehaalde_beheerder_geeft_geen_token(self):
        self.persoon("Eerste", http=self.browser())
        ander, _ = self.persoon("Ander")
        client = self.koppel()
        self.toegang.persoon_weg(ander, "test")
        self.assertEqual(self.wissel(client)[0], 400)

    def test_vindbaar(self):
        gegevens = self.json("GET", "/.well-known/oauth-protected-resource/mcp")[1]
        self.assertEqual(gegevens["resource"], BASIS + "/mcp")
        self.assertEqual(self.json("GET", "/.well-known/oauth-authorization-server")[1]["code_challenge_methods_supported"], ["S256"])


class TestServer(Eigen):
    def test_rechten_per_tool(self):
        """Echte server en de officiële client: een sleutel voor saldi leest geen transacties."""
        import uvicorn
        from mcp.client.client import Client
        from mcp.client.streamable_http import streamable_http_client
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            poort = s.getsockname()[1]
        basis = f"http://localhost:{poort}"
        with mock.patch.dict(os.environ, clear=True):
            provider, routes = bank_mcp.zelfstandig(self.bank, basis)
        pid = provider.toegang.nieuwe_persoon("Beheerder", "beheerder", "test")
        sleutel = provider.toegang.nieuwe_sleutel("agent-a", ["saldi"], 30, pid, "test")
        srv = uvicorn.Server(uvicorn.Config(bank_mcp.maak_app(self.bank, [f"localhost:{poort}"], None, routes, provider),
                                            host="127.0.0.1", port=poort, log_level="error"))
        draad = threading.Thread(target=srv.run)

        async def gesprek():
            async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {sleutel}"}) as http:
                async with Client(streamable_http_client(basis + "/mcp", http_client=http)) as c:
                    return (await c.call_tool("saldi", {}), await c.call_tool("rekeningen", {}),
                            await c.call_tool("transacties", {"van": "2026-12-01"}))
        draad.start()
        try:
            eind = time.time() + 20
            while not srv.started and time.time() < eind:
                time.sleep(0.05)
            zonder = httpx2.post(basis + "/mcp", json={})
            self.assertEqual(zonder.status_code, 401)
            self.assertIn("/.well-known/oauth-protected-resource/mcp", zonder.headers["www-authenticate"])
            saldi, rekeningen, transacties = asyncio.run(gesprek())
        finally:
            srv.should_exit = True
            draad.join(20)
        self.assertFalse(saldi.is_error or rekeningen.is_error)
        self.assertTrue(transacties.is_error)
        self.tx.assert_not_called()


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
