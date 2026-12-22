#!/usr/bin/env python3
"""Enable Banking: banken koppelen en transacties ophalen, alleen lezen.

Geen extra pakketten nodig: ondertekenen gaat via de `openssl`-opdracht.

Eenmalig:
  python3 eb_sync.py setup --app-id <APPLICATION_ID> --key ~/pad/naar/sleutel.pem
Per bank (elke ~180 dagen opnieuw):
  python3 eb_sync.py banks                  # toont exacte banknamen voor NL
  python3 eb_sync.py link --bank "ING"
  python3 eb_sync.py link --bank "ABN AMRO"
  python3 eb_sync.py link --bank "N26"
Ophalen (zo vaak als je wilt):
  python3 eb_sync.py fetch --from 2026-12-01 --out bank-uitvoer
Status:
  python3 eb_sync.py status
Cloud (EB_APP_ID, EB_PRIVATE_KEY en EB_STATE_DIR als omgevingsvariabelen):
  python3 eb_sync.py link-start --bank "ING"     # print bank-URL
  python3 eb_sync.py link-finish --url "<terug-URL met code en state>"
Zie README.md.
"""
import argparse, base64, csv, datetime as dt, http.client, json, os, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request, uuid, webbrowser

API = "https://api.enablebanking.com"
HOME = os.path.expanduser(os.environ.get("EB_STATE_DIR", "~/.banksynergy"))
CONF = os.path.join(HOME, "config.json")
SESS = os.path.join(HOME, "sessions.json")
REDIRECT = "https://localhost:8765/callback"


class ApiFout(Exception):
    """Enable Banking weigerde een verzoek of was niet bereikbaar."""

    def __init__(self, status, code, tekst):
        super().__init__(tekst)
        self.status = status  # HTTP-status, of None zonder antwoord
        self.code = code      # foutcode uit het antwoord, bijv. EXPIRED_SESSION


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def load(path, default):
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return default


def save(path, data):
    os.makedirs(HOME, mode=0o700, exist_ok=True)
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        os.chmod(tmp, 0o600)  # ook als het bestand er nog stond
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())  # anders kan een stroomstoring een leeg bestand achterlaten
    os.replace(tmp, path)


def jwt(conf):
    now = int(time.time())
    head = {"typ": "JWT", "alg": "RS256", "kid": conf["app_id"]}
    body = {"iss": "enablebanking.com", "aud": "api.enablebanking.com", "iat": now, "exp": now + 3600}
    msg = (b64(json.dumps(head, separators=(",", ":")).encode()) + "." +
           b64(json.dumps(body, separators=(",", ":")).encode()))
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", conf["key"]],
                         input=msg.encode(), capture_output=True, check=True).stdout
    return msg + "." + b64(sig)


def call(conf, method, path, body=None, params=None):
    url = API + path + ("?" + urllib.parse.urlencode(params) if params else "")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + jwt(conf), "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            tekst = e.read().decode(errors="replace")
        except (OSError, http.client.HTTPException):
            tekst = ""
        try:
            code = str(json.loads(tekst).get("error") or "")
        except (ValueError, AttributeError):
            code = ""
        raise ApiFout(e.code, code, f"Fout {e.code} bij {method} {path}: {tekst[:500]}") from None
    except (OSError, ValueError, http.client.HTTPException) as e:  # geen verbinding, time-out of geen geldige JSON
        raise ApiFout(None, "", f"Geen bruikbaar antwoord bij {method} {path}: {type(e).__name__}") from None


def need_conf():
    # Cloud: EB_APP_ID + EB_PRIVATE_KEY (PEM-inhoud) als omgevingsvariabelen.
    if os.environ.get("EB_APP_ID") and os.environ.get("EB_PRIVATE_KEY"):
        import atexit, tempfile
        fd, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w") as f:
            f.write(os.environ["EB_PRIVATE_KEY"].replace("\\n", "\n"))
        os.chmod(path, 0o600)
        atexit.register(lambda: os.path.exists(path) and os.remove(path))
        return {"app_id": os.environ["EB_APP_ID"].strip(), "key": path}
    # Dienst: de sleutel staat al in een bestand, bijvoorbeeld een systemd-credential.
    if os.environ.get("EB_APP_ID") and os.environ.get("EB_PRIVATE_KEY_FILE"):
        return {"app_id": os.environ["EB_APP_ID"].strip(), "key": os.environ["EB_PRIVATE_KEY_FILE"]}
    conf = load(CONF, None)
    if not conf:
        raise SystemExit("Eerst: python3 eb_sync.py setup --app-id ... --key ... (zie docs/enable-banking.md)")
    return conf


def cmd_setup(a):
    key = os.path.abspath(os.path.expanduser(a.key))
    if not os.path.exists(key):
        raise SystemExit(f"Sleutelbestand niet gevonden: {key}")
    save(CONF, {"app_id": a.app_id.strip(), "key": key})
    call(load(CONF, None), "GET", "/application")
    print("Ingesteld en verbinding met Enable Banking werkt.")


def cmd_banks(a):
    res = call(need_conf(), "GET", "/aspsps", params={"country": a.country})
    for x in res.get("aspsps", []):
        print(f'{x["name"]}  (max. toestemming: {x.get("maximum_consent_validity", "?")} s)')


PENDING = os.path.join(HOME, "pending.json")


class Koppelfout(Exception):
    """Koppelen kan zo niet; de tekst zegt waarom."""


def begin_koppeling(conf, bank_name, country, redirect=REDIRECT):
    """Vraagt toestemming aan bij een bank. Geeft (adres van de bank, state, banknaam, geldig tot)."""
    banks = call(conf, "GET", "/aspsps", params={"country": country}).get("aspsps", [])
    match = [b for b in banks if b["name"].lower() == bank_name.lower()]
    if not match:
        raise Koppelfout("Bank niet gevonden. Gebruik een naam uit: python3 eb_sync.py banks")
    bank = match[0]
    secs = min(bank.get("maximum_consent_validity") or 180 * 86400, 180 * 86400)
    until = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=secs - 3600)).isoformat()
    state = str(uuid.uuid4())
    res = call(conf, "POST", "/auth", {
        "access": {"valid_until": until},
        "aspsp": {"name": bank["name"], "country": country},
        "state": state, "redirect_url": redirect, "psu_type": "personal"})
    return res["url"], state, bank["name"], until


def rond_koppeling_af(conf, until, code):
    """Ruilt de code van de bank voor een koppeling, zonder die op te slaan."""
    s = call(conf, "POST", "/sessions", {"code": code})
    return {"session_id": s["session_id"], "valid_until": s.get("access", {}).get("valid_until", until),
            "accounts": [{"uid": x["uid"], "iban": (x.get("account_id") or {}).get("iban"),
                          "name": x.get("name"), "currency": x.get("currency")} for x in s["accounts"]]}


def bewaar_koppeling(bank, sessie):
    save(SESS, load(SESS, {}) | {bank: sessie})


def lees_terugkeer(back_url):
    """(state, code) uit de adresregel waarmee de bank terugkwam."""
    q = urllib.parse.parse_qs(urllib.parse.urlparse(back_url.strip()).query)
    return q.get("state", [""])[0], q.get("code", [""])[0]


def start_link(conf, bank_name, country):
    try:
        url, state, bank, until = begin_koppeling(conf, bank_name, country)
    except Koppelfout as e:
        raise SystemExit(str(e)) from None
    save(PENDING, load(PENDING, {}) | {state: {"bank": bank, "until": until}})
    return url, state


def finish_link(conf, back_url):
    state, code = lees_terugkeer(back_url)
    pending = load(PENDING, {})
    if state not in pending or not code:
        raise SystemExit("Deze adresregel hoort niet bij een openstaande koppeling (state/code ontbreekt).")
    p = pending.pop(state)
    sessie = rond_koppeling_af(conf, p["until"], code)
    bewaar_koppeling(p["bank"], sessie)
    save(PENDING, pending)
    print(f'Gekoppeld: {p["bank"]}, {len(sessie["accounts"])} rekening(en), geldig tot {sessie["valid_until"][:10]}.')


def cmd_link(a):
    """Interactief (eigen computer): opent de bank en vraagt om de adresregel."""
    conf = need_conf()
    url, _ = start_link(conf, a.bank, a.country)
    print("\n1. Je browser opent nu je bank. Log in en geef toestemming.")
    print("2. Daarna kom je op een pagina die niet laadt (localhost). Dat is normaal.")
    print("3. Kopieer de VOLLEDIGE adresregel van die pagina en plak hem hieronder.\n")
    print(url + "\n")
    webbrowser.open(url)
    finish_link(conf, input("Adresregel: "))


def cmd_link_start(a):
    """Niet-interactief (cloud): print alleen de bank-URL."""
    url, _ = start_link(need_conf(), a.bank, a.country)
    print(url)


def cmd_link_finish(a):
    finish_link(need_conf(), a.url)


def cmd_status(a):
    for bank, s in load(SESS, {}).items():
        days = (dt.datetime.fromisoformat(s["valid_until"].replace("Z", "+00:00")) -
                dt.datetime.now(dt.timezone.utc)).days
        ibans = ", ".join(x["iban"] or x["name"] or "?" for x in s["accounts"])
        print(f"{bank}: nog {days} dagen geldig ({ibans})")


def flat(bank, acc, t):
    amt = float(t["transaction_amount"]["amount"])
    if t.get("credit_debit_indicator") == "DBIT":
        amt = -abs(amt)
    other = t.get("creditor") if amt < 0 else t.get("debtor")
    other_acc = t.get("creditor_account") if amt < 0 else t.get("debtor_account")
    return {
        "bank": bank, "rekening": acc["iban"] or acc["name"],
        "datum": t.get("booking_date") or t.get("value_date") or t.get("transaction_date"),
        "bedrag": amt, "valuta": t["transaction_amount"]["currency"],
        "tegenpartij": (other or {}).get("name") or "",
        "tegenrekening": (other_acc or {}).get("iban") or "",
        "omschrijving": " ".join(t.get("remittance_information") or []),
        "status": t.get("status"),
        "id": t.get("entry_reference") or t.get("transaction_id") or "",
    }


def get_transactions(conf, uid, date_from):
    params, txs = {"date_from": date_from}, []
    while True:
        r = call(conf, "GET", f"/accounts/{uid}/transactions", params=params)
        txs += r.get("transactions", [])
        if not r.get("continuation_key"):
            return txs
        params["continuation_key"] = r["continuation_key"]


def get_balances(conf, uid):
    return call(conf, "GET", f"/accounts/{uid}/balances").get("balances", [])


def cmd_fetch(a):
    conf = need_conf()
    sessions = load(SESS, {})
    if not sessions:
        raise SystemExit("Nog geen bank gekoppeld. Eerst: python3 eb_sync.py link --bank ...")
    out = os.path.abspath(os.path.expanduser(a.out))
    os.makedirs(out, exist_ok=True)
    rows, saldi, raw = [], [], {}
    for bank, s in sessions.items():
        for acc in s["accounts"]:
            txs = get_transactions(conf, acc["uid"], a.date_from)
            raw[f'{bank} {acc["iban"]}'] = txs
            rows += [flat(bank, acc, t) for t in txs]
            for b in get_balances(conf, acc["uid"]):
                saldi.append({"bank": bank, "rekening": acc["iban"] or acc["name"],
                              "soort": b.get("balance_type"), "bedrag": b["balance_amount"]["amount"],
                              "datum": b.get("reference_date") or b.get("last_change_date_time")})
            print(f'{bank} {acc["iban"]}: {len(txs)} transacties')
    rows.sort(key=lambda r: (r["datum"] or "", r["bank"]))
    stamp = dt.date.today().isoformat()
    with open(os.path.join(out, f"bank-transacties-{stamp}.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["leeg"])
        w.writeheader(); w.writerows(rows)
    with open(os.path.join(out, f"bank-saldi-{stamp}.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["bank", "rekening", "soort", "bedrag", "datum"])
        w.writeheader(); w.writerows(saldi)
    with open(os.path.join(out, f"bank-ruw-{stamp}.json"), "w") as f:
        json.dump(raw, f, indent=1, ensure_ascii=False)
    print(f"Klaar: {len(rows)} transacties in {out}")


def main(argv=None):
    p = argparse.ArgumentParser(description="Enable Banking: transacties ophalen (alleen-lezen)")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup", help="lokaal: app-id en pad naar .pem opslaan")
    s.add_argument("--app-id", required=True); s.add_argument("--key", required=True); s.set_defaults(f=cmd_setup)
    s = sub.add_parser("banks", help="banknamen per land")
    s.add_argument("--country", default="NL"); s.set_defaults(f=cmd_banks)
    s = sub.add_parser("link", help="interactief een bank koppelen (eigen computer)")
    s.add_argument("--bank", required=True); s.add_argument("--country", default="NL"); s.set_defaults(f=cmd_link)
    s = sub.add_parser("link-start", help="cloud: bank-URL maken")
    s.add_argument("--bank", required=True); s.add_argument("--country", default="NL"); s.set_defaults(f=cmd_link_start)
    s = sub.add_parser("link-finish", help="cloud: koppeling afronden met de terug-URL")
    s.add_argument("--url", required=True); s.set_defaults(f=cmd_link_finish)
    s = sub.add_parser("status", help="geldigheid van de koppelingen")
    s.set_defaults(f=cmd_status)
    s = sub.add_parser("fetch", help="transacties en saldi ophalen naar CSV/JSON")
    s.add_argument("--from", dest="date_from", default=(dt.date.today() - dt.timedelta(days=89)).isoformat(),
                   help="eerste dag, JJJJ-MM-DD; standaard 89 dagen terug")
    s.add_argument("--out", default="bank-uitvoer", help="map voor de CSV- en JSON-bestanden"); s.set_defaults(f=cmd_fetch)
    a = p.parse_args(argv)
    try:
        a.f(a)
    except ApiFout as e:
        raise SystemExit(str(e)) from None


if __name__ == "__main__":
    main()
