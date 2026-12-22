"""Offline tests met verzonnen gegevens: geen netwerk naar een bank, geen echte sleutels."""
import asyncio, contextlib, datetime as dt, json, logging, os, socket, sys, tempfile, threading, time, unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bank_mcp  # noqa: E402
import eb_sync  # noqa: E402
import mvd_verify  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

NU = dt.datetime(2026, 12, 22, 12, 0, tzinfo=dt.timezone.utc).timestamp()
SESSIES = {
    "Testbank": {"session_id": "s1", "valid_until": "2027-06-07T10:00:00Z", "accounts": [
        {"uid": "uid-geheim-1", "iban": "NL13TEST0123456789", "name": "A. Voorbeeld", "currency": "EUR"}]},
    "Proefbank": {"session_id": "s2", "valid_until": "2027-06-07T10:00:00+00:00", "accounts": [
        {"uid": "uid-geheim-2", "iban": None, "name": "A. Voorbeeld", "currency": "EUR"}]},
}


def tx(datum, bedrag, naam="Winkel", tekst="boodschappen"):
    return {"transaction_amount": {"amount": bedrag, "currency": "EUR"}, "credit_debit_indicator": "DBIT",
            "booking_date": datum, "creditor": {"name": naam}, "status": "BOOK",
            "creditor_account": {"iban": "NL00TEST0000004321"}, "remittance_information": [tekst]}


TXS = [tx("2026-12-20", "12.50"), tx("2026-12-01", "7.00", "Boekhandel", "naar NL49 TEST 0000 0012 34 BOEK"),
       tx("2026-10-02", "3.00")]
SALDO = [{"balance_type": "CLBD", "balance_amount": {"amount": "100.10", "currency": "EUR"},
          "reference_date": "2026-12-21"}]


class Basis(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        for naam, waarde in (("HOME", d.name), ("SESS", os.path.join(d.name, "sessions.json"))):
            p = mock.patch.object(eb_sync, naam, waarde)
            p.start()
            self.addCleanup(p.stop)
        eb_sync.save(eb_sync.SESS, SESSIES)
        self.nu = NU
        self.bank = bank_mcp.Bank({}, klok=lambda: self.nu)
        self.tx = self.patch("get_transactions", return_value=TXS)
        self.saldo = self.patch("get_balances", return_value=SALDO)

    def patch(self, naam, **kw):
        p = mock.patch.object(eb_sync, naam, **kw)
        self.addCleanup(p.stop)
        return p.start()


class TestBank(Basis):
    def test_periode_zoeken_en_bank(self):
        r = self.bank.transacties("2026-12-01", "2026-12-20", bank="testbank")
        self.assertEqual([(t["datum"], t["bedrag"]) for t in r["transacties"]],
                         [("2026-12-20", -12.5), ("2026-12-01", -7.0)])
        self.assertEqual(self.bank.transacties("2026-12-01", bank="Testbank", zoek="BOEKHANDEL")["aantal"], 1)
        with self.assertRaises(ValueError):
            self.bank.transacties("2026-12-01", bank="Andere")
        with self.assertRaises(ValueError):
            self.bank.transacties("2026-12-02", "2026-12-01")

    def test_geen_volledige_rekeningnummers_of_uids(self):
        uit = json.dumps([self.bank.rekeningen(), self.bank.saldi(), self.bank.transacties("2026-10-01")],
                         ensure_ascii=False)
        for verboden in ("TEST", "0123456789", "uid-geheim", "Voorbeeld", "0000 0012"):
            self.assertNotIn(verboden, uit)
        self.assertIn("naar …1234 BOEK", uit)
        self.assertIn("Testbank …6789", uit)

    def test_kenmerk_is_vast_en_uniek(self):
        met_ref = tx("2026-12-20", "5.00") | {"entry_reference": "r1", "transaction_id": "wisselt-1"}
        data = [tx("2026-12-20", "4.00"), tx("2026-12-20", "4.00"), met_ref]
        self.tx.return_value = data
        def haal(van):
            r = self.bank.transacties(van, bank="Testbank")
            return sorted(t["kenmerk"] for t in r["transacties"])
        eerst = haal("2026-12-01")
        self.assertEqual(len(set(eerst)), 3)
        self.nu += bank_mcp.BEWAAR_SEC  # opnieuw ophalen, na opnieuw koppelen, met andere volgorde
        nieuw = json.loads(json.dumps(SESSIES))
        nieuw["Testbank"]["accounts"][0]["uid"] = "uid-geheim-9"
        eb_sync.save(eb_sync.SESS, nieuw)
        self.tx.return_value = [met_ref | {"transaction_id": "wisselt-2"}, tx("2026-12-21", "1.00")] + data[:2]
        self.assertTrue(set(eerst) < set(haal("2026-12-20")))

    def test_iban_in_elke_schrijfwijze(self):
        iban = "NL13TEST0123456789"
        g = [iban[i:i + 4] for i in range(0, 18, 4)]
        for vorm in (iban, iban.lower(), "IBAN" + iban, "ref_" + iban + "X", "-".join(g), ".".join(g),
                     "\u00a0".join(g), "  ".join(g), iban[:8] + " " + iban[8:], "NL 13" + iban[4:], "\t".join(g), "\u2009".join(g), ": ".join(g)):
            with self.subTest(vorm):
                uit = bank_mcp.zonder_ibans(f"van {vorm} december")
                self.assertIn("…6789", uit)
                self.assertNotIn("0123", uit)
                self.assertTrue(uit.startswith("van ") and uit.endswith(" december"), uit)
        self.assertEqual(bank_mcp.zonder_ibans(f"{iban} factuur 723940 termijn {iban}"),
                         "…6789 factuur 723940 termijn …6789")
        for gewoon in ("factuur AB12 van 12 december 2026", "pas12 Utrecht", "Kenmerk REF87455328 termijn huur 1537", ""):
            self.assertEqual(bank_mcp.zonder_ibans(gewoon), gewoon)

    def test_vers_en_fouten_belasten_de_bank_niet(self):
        self.bank.saldi("Testbank")
        for _ in range(5):
            self.bank.saldi("Testbank", vers=True)
        self.assertEqual(self.saldo.call_count, 1)
        self.nu += bank_mcp.BEWAAR_SEC
        self.saldo.side_effect = eb_sync.ApiFout(429, "", "x")
        for _ in range(5):
            self.assertIn("vorige stand", self.bank.saldi("Testbank")["meldingen"][0])
        self.assertEqual(self.saldo.call_count, 2)
        self.nu += bank_mcp.WACHT_VOL_SEC
        self.saldo.side_effect = None
        self.assertEqual(self.bank.saldi("Testbank")["meldingen"], [])

    def test_oudere_periode_geweigerd_toont_wat_er_is(self):
        self.bank.transacties("2026-12-01", bank="Testbank")
        self.tx.side_effect = eb_sync.ApiFout(429, "", "x")
        r = self.bank.transacties("2026-06-01", bank="Testbank")
        self.assertEqual(r["aantal"], 3)
        self.assertIn("vorige stand vanaf 2026-09-24", r["meldingen"][0])

    def test_binnen_zes_uur_uit_geheugen(self):
        self.bank.transacties("2026-12-01")
        self.bank.transacties("2026-11-01", zoek="winkel")
        self.assertEqual(self.tx.call_count, 2)  # een keer per rekening
        self.nu += bank_mcp.BEWAAR_SEC
        self.bank.transacties("2026-12-01")
        self.assertEqual(self.tx.call_count, 4)
        self.nu += bank_mcp.VERS_SEC
        self.bank.transacties("2026-12-01", vers=True)
        self.assertEqual(self.tx.call_count, 6)

    def test_bank_weigert_geeft_vorige_stand_met_melding(self):
        self.bank.saldi()
        self.nu += bank_mcp.VERS_SEC
        self.saldo.side_effect = eb_sync.ApiFout(429, "ASPSP_RATE_LIMIT_EXCEEDED", "vol uid-geheim-1")
        r = self.bank.saldi(vers=True)
        self.assertEqual(len(r["saldi"]), 2)
        self.assertIn("vorige stand", r["meldingen"][0])
        self.assertNotIn("uid-geheim", json.dumps(r))

    def test_een_bank_kapot_andere_werkt(self):
        def haal(_conf, uid, _van):
            if uid == "uid-geheim-1":
                raise eb_sync.ApiFout(401, "EXPIRED_SESSION", "x")
            return TXS
        self.tx.side_effect = haal
        r = self.bank.transacties("2026-12-01")
        self.assertEqual({t["rekening"] for t in r["transacties"]}, {"Proefbank rekening 1"})
        self.assertIn("opnieuw koppelen", r["meldingen"][0])

    def test_oude_begindatum_valt_terug_op_90_dagen(self):
        self.tx.side_effect = lambda _c, _u, van: TXS if van >= "2026-09-01" else (_ for _ in ()).throw(
            eb_sync.ApiFout(422, "WRONG_TRANSACTIONS_PERIOD", "x"))
        r = self.bank.transacties("2025-01-01", bank="Testbank")
        self.assertEqual(r["aantal"], 3)
        self.assertIn("2026-10-02", r["meldingen"][0])
        self.bank.transacties("2024-01-01", bank="Testbank")
        self.assertEqual(self.tx.call_count, 2)  # tweede keer uit het geheugen

    def test_geweigerde_begindatum_gebruikt_verse_stand(self):
        self.bank.transacties("2026-12-01", bank="Testbank")
        self.tx.side_effect = eb_sync.ApiFout(422, "WRONG_TRANSACTIONS_PERIOD", "x")
        for van in ("2026-01-01", "2025-01-01"):
            r = self.bank.transacties(van, bank="Testbank")
            self.assertEqual(r["aantal"], 3)
            self.assertIn("oudste ontvangen", r["meldingen"][0])
        self.assertEqual(self.tx.call_count, 2)

    def test_te_veel_regels_wordt_gemeld(self):
        with mock.patch.object(bank_mcp, "MAX_REGELS", 2):
            r = self.bank.transacties("2026-10-01")
        self.assertEqual((r["aantal"], len(r["transacties"])), (6, 2))
        self.assertIn("nieuwste 2", r["meldingen"][-1])


MVD, DIENST = "https://mvd.example.test", "service:banksynergy"


class NepMvd:
    """Geeft bewijzen uit zoals MVD, met een eigen testsleutel."""

    def __init__(self):
        self.sleutel, self.bereikbaar = Ed25519PrivateKey.generate(), True
        self.verifier = mvd_verify.Verifier(
            MVD, DIENST, mvd_verify.KeySet(MVD + "/oidc/jwks", fetch=self.jwks))

    def jwks(self, _verzoek):
        if not self.bereikbaar:
            raise mvd_verify.Unavailable("uit")
        x = eb_sync.b64(self.sleutel.public_key().public_bytes_raw())
        return json.dumps({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": x}]}).encode()

    def token(self, **anders):
        nu = int(time.time())
        claims = {"iss": MVD, "aud": DIENST, "sub": "rol", "client_id": "agent", "iat": nu, "exp": nu + 300,
                  "jti": "1", "mvd_role": "boekhouder", "act": {"sub": "agent", "name": "a"}, "name": "boekhouder (a)"} | anders
        deel = ".".join(eb_sync.b64(json.dumps(d).encode())
                        for d in ({"typ": "at+jwt", "alg": "EdDSA", "kid": "k1"}, claims))
        return deel + "." + eb_sync.b64(self.sleutel.sign(deel.encode()))


class TestServer(Basis):
    """Echte HTTP-server op een vrije poort, aangesproken met de officiële MCP-client."""

    def setUp(self):
        super().setUp()
        self.mvd = NepMvd()

    @contextlib.contextmanager
    def draait(self, **meer):
        import uvicorn
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            poort = s.getsockname()[1]
        srv = uvicorn.Server(uvicorn.Config(bank_mcp.maak_app(self.bank, [f"127.0.0.1:{poort}"], self.mvd.verifier, **meer),
                                            host="127.0.0.1", port=poort, log_level="error"))
        t = threading.Thread(target=srv.run)
        t.start()
        try:
            eind = time.time() + 20
            while not srv.started and time.time() < eind:
                time.sleep(0.05)
            yield f"http://127.0.0.1:{poort}"
        finally:
            srv.should_exit = True
            t.join(20)

    def post(self, url, token=None, host=None):
        import httpx2
        h = {"Accept": "application/json, text/event-stream"}
        if token:
            h["Authorization"] = f"Bearer {token}"
        if host:
            h["Host"] = host
        return httpx2.post(url + "/mcp", headers=h,
                           json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code

    def test_lezen_gaat_door_als_laatst_gezien_mislukt(self):
        from mcp.client.client import Client
        from mcp.client.streamable_http import streamable_http_client
        import httpx2

        async def vraag(url):
            http = httpx2.AsyncClient(headers={"Authorization": f"Bearer {self.mvd.token()}"})
            async with http, Client(streamable_http_client(url + "/mcp", http_client=http)) as c:
                return await c.call_tool("saldi", {})
        with self.draait(gezien=mock.Mock(side_effect=ValueError)) as url:
            self.assertFalse(asyncio.run(vraag(url)).is_error)

    def test_toegang_en_tools(self):
        import httpx2
        from mcp.client.client import Client
        from mcp.client.streamable_http import streamable_http_client
        token = self.mvd.token()

        async def gesprek(url):
            async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
                async with Client(streamable_http_client(url + "/mcp", http_client=http)) as c:
                    tools = (await c.list_tools()).tools
                    goed = await c.call_tool("transacties", {"van": "2026-12-01", "zoek": "winkel"})
                    fout = await c.call_tool("transacties", {"van": "gisteren"})
                    self.saldo.side_effect = ValueError("NL13TEST0123456789")
                    kapot = await c.call_tool("saldi", {})
                    return tools, goed, fout, kapot

        with self.assertLogs("bank_mcp", logging.INFO) as logs, self.draait() as url:
            self.assertEqual(self.post(url), 401)
            verlopen = int(time.time()) - 60
            for fout in ("fout", self.mvd.token(aud="service:anders"), self.mvd.token(iss="https://kwaad.example"),
                         self.mvd.token(exp=verlopen), NepMvd().token(), token[:-4] + "AAAA"):
                self.assertEqual(self.post(url, fout), 401)
            self.assertEqual(self.post(url, token), 200)
            self.assertIn(self.post(url, token, host="kwaad.example"), (403, 421))
            tools, goed, fout, kapot = asyncio.run(gesprek(url))
            self.assertEqual(httpx2.get(url + "/health").status_code, 200)
            self.assertEqual({t.name for t in tools}, {"rekeningen", "saldi", "transacties"})
            self.assertTrue(all(t.annotations.read_only_hint for t in tools))
            self.assertFalse(goed.is_error)
            self.assertIn("Winkel", goed.content[0].text)
            self.assertTrue(fout.is_error and kapot.is_error)
            self.assertNotIn("TEST", kapot.content[0].text)
        tekst = "\n".join(logs.output)
        self.assertIn("agent='boekhouder (a)' tool=transacties", tekst)
        for verboden in ("TEST", "Winkel", token):
            self.assertNotIn(verboden, tekst)

    def test_mvd_onbereikbaar_weigert(self):
        self.mvd.bereikbaar = False
        with self.assertLogs("bank_mcp", logging.WARNING), self.draait() as url:
            self.assertEqual(self.post(url, self.mvd.token()), 401)

    def test_health_meldt_bijna_verlopen(self):
        import httpx2
        self.nu = dt.datetime(2027, 6, 1, tzinfo=dt.timezone.utc).timestamp()
        with self.draait() as url:
            r = httpx2.get(url + "/health")
        self.assertEqual((r.status_code, r.json()["status"]), (503, "problem"))


class TestAlleenLezen(unittest.TestCase):
    def test_server_gebruikt_alleen_get(self):
        gezien = []
        with mock.patch.object(eb_sync, "call", side_effect=lambda c, m, p, **kw: gezien.append((m, p)) or {}):
            eb_sync.get_transactions({}, "u", "2026-12-01")
            eb_sync.get_balances({}, "u")
        self.assertEqual({m for m, _ in gezien}, {"GET"})
        with open(bank_mcp.__file__) as f:
            bron = f.read()
        for verboden in ("start_link", "finish_link", "eb_sync.call"):
            self.assertNotIn(verboden, bron)


if __name__ == "__main__":
    unittest.main()
