"""De pagina Toegang: personen, passkeys, sessies, sleutels en apps, en het logboek.

Met MVD regel je dat allemaal daar; dan toont de pagina alleen wie er las en de weg naar MVD.
"""
import datetime as dt, urllib.parse

from starlette.responses import RedirectResponse
from starlette.routing import Route

from bank_web import KOPPEN, e
from teksten import TEKST
from toegang import RECHTEN, Melding


def moment(tijd):
    return f"{dt.datetime.fromtimestamp(tijd):%d-%m-%Y %H:%M}"


def knop(p, doe, tekst, bij="", hoofd=False, **velden):
    """Een formulier van één knop. bij: waar de knop over gaat, voor wie het scherm laat voorlezen."""
    verborgen = "".join(f'<input type="hidden" name="{n}" value="{e(w)}">' for n, w in {"doe": doe, **velden}.items())
    extra = f'<span class="ds-visually-hidden"> {e(bij)}</span>' if bij else ""
    return (f'<form method="post" action="/toegang">{verborgen}<button class="ds-btn{" ds-btn--primary" if hoofd else ""}">'
            f'{p.h(tekst)}{extra}</button></form>')


def keuze(p, naam, label, opties, gekozen=None):
    rijen = "".join(f'<option value="{w}"{" selected" if w == gekozen else ""}>{p.h(t)}</option>' for w, t in opties)
    return (f'<label class="ds-field"><span class="ds-label">{p.h(label)}</span>'
            f'<select class="ds-select" name="{naam}">{rijen}</select></label>')


def naamveld(p):
    return (f'<label class="ds-field"><span class="ds-label">{p.h("naam")}</span>'
            '<input class="ds-input" name="naam" required maxlength="40" autocomplete="off"></label>')


RECHTKEUZE = (("saldi", "alleen_saldi"), ("alles", "alles"))


def rechten_van(formulier):
    return {"saldi": RECHTEN[:1], "alles": RECHTEN}.get(formulier.get("rechten"), ())


def persoon(p, pid, wie, stand, sessie):
    beheer = sessie.rol == "beheerder"
    def gebruikt(t):
        return moment(t) if t else p.t("nooit")
    def rij(tekst, onder, actie):
        return f'<li><span>{e(tekst)}<span class="ds-muted">{e(onder)}</span></span>{actie}</li>'
    sleutels = "".join(rij(k["apparaat"], p.t("sinds", gemaakt=moment(k["gemaakt"]), gebruikt=gebruikt(k["gebruikt"])),
                           knop(p, "passkey_weg", "verwijder", f'{p.t("passkeys")} {k["apparaat"]}', persoon=pid, passkey=k["id"]))
                       for k in wie["passkeys"])
    sessies = "".join(rij(s["apparaat"] + (f' ({p.t("deze")})' if s["id"] == sessie.id else ""),
                          p.t("laatst", gebruikt=moment(s["gebruikt"])),
                          knop(p, "sessie_weg", "log_uit", s["apparaat"], sessie=s["id"]))
                      for s in stand["sessies"].values() if s["persoon"] == pid)
    leeg = f'<li class="ds-muted">{p.h("geen")}</li>'
    acties = knop(p, "code", "nieuwe_passkey", wie["naam"], persoon=pid)
    if beheer:
        naar = "lezer" if wie["rol"] == "beheerder" else "beheerder"
        acties += knop(p, "rol", "maak_" + naar, wie["naam"], persoon=pid, rol=naar)
        acties += knop(p, "persoon_weg", "persoon_weg", wie["naam"], persoon=pid)
        if naar == "lezer":
            acties += f'<p class="ds-muted">{p.h("maak_lezer_uitleg")}</p>'
        acties += f'<p class="ds-muted">{p.h("persoon_weg_uitleg")}</p>'
    zelf = pid == sessie.sub
    return (f'<details class="ds-card bank"{" open" if zelf else ""}><summary><strong>{e(wie["naam"])}</strong> '
            f'<span class="ds-muted">{p.h("rol_" + wie["rol"])}{", " + p.h("jij") if zelf else ""}</span></summary>'
            f'<h3>{p.h("passkeys")}</h3><ul class="rekeningen">{sleutels or leeg}</ul>'
            f'<h3>{p.h("sessies")}</h3><ul class="rekeningen">{sessies or leeg}</ul><div class="acties">{acties}</div></details>')


def token(p, tid, t, stand, nu):
    alles = "transacties" in t["rechten"]
    if not t["tot"]:
        tot = p.t("geen_einde")
    else:
        tot = p.t("geldig_tot" if t["tot"] > nu else "token_verlopen", datum=moment(t["tot"])[:10])
    feiten = [p.t("soort_" + t["soort"]), p.t("alles" if alles else "alleen_saldi").lower(), tot,
              p.t("laatst", gebruikt=moment(t["gebruikt"]) if t["gebruikt"] else p.t("nooit")),
              p.t("door", naam=stand["personen"].get(t["door"], {}).get("naam", "?"))]
    return (f'<li><span><strong>{e(t["naam"])}</strong><span class="ds-muted">{e(", ".join(feiten))}</span></span>'
            '<span class="acties">'
            + knop(p, "token_rechten", "zet_saldi" if alles else "zet_alles", t["naam"], token=tid, rechten="saldi" if alles else "alles")
            + knop(p, "token_weg", "intrekken", t["naam"], token=tid) + '</span></li>')


def logregels(p, regels):
    def regel(r):
        wat = f'log_{r["wat"]}'
        goed = "" if r["goed"] else f' ({p.t("niet_gelukt")})'
        return (f'<li><span class="ds-muted">{moment(r["tijd"])}</span> '
                f'<span>{e(r["wie"])}: {p.h(wat) if wat in TEKST else e(r["wat"])} {e(r["doel"])}{e(goed)}</span></li>')
    inhoud = "".join(map(regel, regels))
    return (f'<details class="ds-card bank"><summary><strong>{p.h("logboek")}</strong></summary>'
            + (f'<ul class="rekeningen logboek">{inhoud}</ul>' if inhoud else f'<p>{p.h("log_leeg")}</p>') + '</details>')


def maak_routes(scherm, ga, basis, inlog, toegang, provider):
    def melding(p, sessie):
        m, sessie.melding = sessie.melding, None
        return p.melding(m[0], [p.t(s, **w) for s, w in m[1]]) if m else ""

    def met_mvd(_request, p, _sessie, _formulier):
        gezien = "".join(f'<li><span>{e(naam)}</span><span class="ds-muted">{p.h("laatst", gebruikt=moment(tijd))}</span></li>'
                         for naam, tijd in toegang.lees()["gezien"].items())
        return p.heel(p.t("toegang"), (
            f'<p>{p.h("mvd_uitleg")}</p><p><a class="ds-btn ds-btn--primary" href="{e(inlog.mvd)}/#/roles">{p.h("mvd_link")}</a></p>'
            f'<section class="ds-card bank"><h2>{p.h("mvd_gezien")}</h2><ul class="rekeningen">'
            f'{gezien or "<li>" + p.h("geen") + "</li>"}</ul></section>{logregels(p, toegang.logboek())}'), tab="toegang")

    def overzicht(_request, p, sessie, _formulier):
        stand, beheer = toegang.lees(), sessie.rol == "beheerder"
        mensen = sorted(stand["personen"].items(), key=lambda r: (r[0] != sessie.sub, r[1]["naam"].lower()))
        delen = [melding(p, sessie)]
        kaarten = "".join(persoon(p, pid, wie, stand, sessie) for pid, wie in mensen if beheer or pid == sessie.sub)
        if not beheer:
            return p.heel(p.t("toegang"), "".join(delen) + kaarten, tab="toegang")
        rollen = keuze(p, "rol", "rol", (("lezer", "rol_lezer"), ("beheerder", "rol_beheerder")))
        delen.append(f'<h2>{p.h("personen")}</h2>{kaarten}<details class="ds-card bank"><summary>{p.h("persoon_erbij")}</summary>'
                     f'<form method="post" action="/toegang"><input type="hidden" name="doe" value="persoon_erbij">{naamveld(p)}{rollen}'
                     f'<p class="ds-muted">{p.h("rollen_uitleg")}</p>'
                     f'<button class="ds-btn ds-btn--primary">{p.h("persoon_erbij")}</button></form></details>')
        rijen = "".join(token(p, tid, t, stand, toegang.klok()) for tid, t in stand["tokens"].items())
        dagen = keuze(p, "dagen", "geldigheid", [(str(d), f"dagen_{d}") for d in (30, 90, 365, 0)], "90")
        delen.append(f'<h2>{p.h("agents")}</h2><p>{p.h("agents_uitleg", adres=basis + "/mcp")}</p><div class="ds-card bank">'
                     + (f'<ul class="rekeningen">{rijen}</ul>' if rijen else f'<p>{p.h("geen_agents")}</p>')
                     + f'</div><details class="ds-card bank"><summary>{p.h("sleutel_maken")}</summary><form method="post" action="/toegang">'
                     f'<input type="hidden" name="doe" value="sleutel">{naamveld(p)}{keuze(p, "rechten", "rechten", RECHTKEUZE)}{dagen}'
                     f'<button class="ds-btn ds-btn--primary">{p.h("sleutel_maken")}</button></form></details>')
        delen.append(logregels(p, toegang.logboek()))
        return p.heel(p.t("toegang"), "".join(delen), tab="toegang")

    def een_keer(p, titel, naam, uitleg, geheim):
        """Een geheim dat alleen op deze pagina staat."""
        return p.heel(p.t(titel, naam=naam), f'<p>{uitleg}</p><p class="ds-card geheim"><code>{e(geheim)}</code></p>'
                                             f'<p><a class="ds-btn" href="/toegang">{p.h("terug_toegang")}</a></p>', tab="toegang")

    def geef_code(p, pid, door):
        code = toegang.nieuwe_code(pid, door)
        return een_keer(p, "code_titel", toegang.lees()["personen"][pid]["naam"], p.h("code_geef", adres=basis + "/passkey"), code)

    def wijzigen(_request, p, sessie, f):
        doe, beheer, door = f.get("doe"), sessie.rol == "beheerder", sessie.naam
        # Een lezer regelt alleen de eigen passkeys en sessies.
        zelf = doe in ("code", "passkey_weg") and f.get("persoon") == sessie.sub or doe == "sessie_weg"
        if not beheer and not zelf:
            raise Melding("geen_recht")
        try:
            if doe == "code":
                return geef_code(p, f.get("persoon", ""), door)
            if doe == "persoon_erbij":
                return geef_code(p, toegang.nieuwe_persoon(f.get("naam", ""), f.get("rol"), door), door)
            if doe == "sleutel":
                dagen = f.get("dagen", "")
                sleutel = toegang.nieuwe_sleutel(f.get("naam", ""), rechten_van(f), int(dagen) if dagen in ("0", "30", "90", "365") else -1,
                                                 sessie.sub, door)
                return een_keer(p, "sleutel_titel", f["naam"], p.h("sleutel_geef"), sleutel)
            if doe == "rol":
                toegang.zet_rol(f.get("persoon"), f.get("rol"), door)
            elif doe == "persoon_weg":
                toegang.persoon_weg(f.get("persoon"), door)
            elif doe == "passkey_weg":
                toegang.passkey_weg(f.get("persoon"), f.get("passkey"), door)
            elif doe == "sessie_weg":
                toegang.sessie_weg(f.get("sessie"), door, None if beheer else sessie.sub)
            elif doe == "token_rechten":
                toegang.token_rechten(f.get("token"), rechten_van(f), door)
            elif doe == "token_weg":
                toegang.token_weg(f.get("token"), door)
            else:
                raise Melding("geweigerd")
        except Melding as m:
            sessie.melding = ("danger", [(m.sleutel, m.waarden)])
        else:
            sessie.melding = ("success", [("bewaard", {})])
        return ga("/toegang")

    def app(request, p, _sessie, _formulier):
        nummer = request.query_params.get("aanvraag", "")
        a = provider.aanvragen.lees(nummer)
        if not a:
            raise Melding("app_weg")
        deel, naam = urllib.parse.urlsplit(str(a["params"].redirect_uri)), a["client"].client_name
        verborgen = f'<input type="hidden" name="aanvraag" value="{e(nummer)}">'
        return p.heel(p.t("app_titel", app=naam), (
            f'<p>{p.h("app_uitleg", app=naam, host=deel.netloc)}</p><p>{p.h("app_door")}</p>'
            f'<form method="post" action="/toegang/app">{verborgen}{keuze(p, "rechten", "rechten", RECHTKEUZE)}<div class="acties">'
            f'<button class="ds-btn ds-btn--primary" name="doe" value="geef">{p.h("geef")}</button>'
            f'<button class="ds-btn" name="doe" value="weiger">{p.h("weiger")}</button></div></form>'),
            form_action=f"{deel.scheme}://{deel.netloc}")

    def app_besluit(_request, _pagina, sessie, f):
        naar = provider.besluit(f.get("aanvraag"), rechten_van(f) if f.get("doe") == "geef" else (), sessie)
        if not naar:
            raise Melding("app_weg")
        return RedirectResponse(naar, 303, KOPPEN)

    if not inlog.eigen:
        return [Route("/toegang", scherm(met_mvd), methods=["GET"])]
    return [
        Route("/toegang", scherm(overzicht, vers=True), methods=["GET"]),
        Route("/toegang", scherm(wijzigen, vers=True), methods=["POST"]),
        Route("/toegang/app", scherm(app, vers=True, beheer=True), methods=["GET"]),
        Route("/toegang/app", scherm(app_besluit, vers=True, beheer=True), methods=["POST"]),
    ]
