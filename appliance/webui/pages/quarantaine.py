"""Quarantaine : messages retenus, analyse, décisions, demandes des utilisateurs, durée de conservation."""
from __future__ import annotations

import base64
import binascii
import json

from flask import abort, redirect, render_template, request, url_for

import listing
import spambuntu_explain as explain
import spambuntu_mail as mailcfg
import spambuntu_quarantine as quarantine
import spambuntu_rules as rulescfg
import spambuntu_symbols as symdoc
from kit import config, form_bool

# Domaines partagés par des inconnus : proposés adresse par adresse, jamais en entier.
SHARED = ("gmail.com", "outlook.com", "outlook.fr", "hotmail.com", "hotmail.fr", "live.com", "live.fr", "yahoo.com", "yahoo.fr", "icloud.com", "orange.fr", "wanadoo.fr",
          "free.fr", "sfr.fr", "laposte.net", "proton.me", "protonmail.com", "gmx.com", "gmx.fr", "aol.com")


def register(app, kit):
    kit.nav("Courrier", "quarantine", "Quarantaine", "inbox", "quarantine_page", order=10, permission="quarantine.read")

    def tabs(count=0) -> list:
        out = [("messages", "Messages", url_for("quarantine_page"))]
        if kit.can("quarantine.act"):
            out.append(("demandes", f"Demandes ({count})" if count else "Demandes", url_for("quarantine_requests")))
        if kit.can("config.read"):
            out.append(("conservation", "Conservation", url_for("quarantine_retention")))
        return out

    def rule_folders() -> list:
        """Dossiers définis par les règles, avec leur accès."""
        return sorted(rulescfg.folders(kit.mail_config()["rules"]), key=lambda f: f["name"].lower())

    # ------------------------------------------------------------------ liste

    @app.get("/quarantaine")
    @kit.require("quarantine.read")
    def quarantine_page():
        f = listing.quarantine_filters(request.args)
        base = dict(active="quarantine", f=f, params=lambda **over: listing.url_params(f, **over), periods=listing.PERIOD_NAMES,
                    sorts=listing.QUARANTINE_SORTS, thresholds=kit.thresholds(),
                    has_filters=bool(set(listing.url_params(f, page=1)) - {"vue"}))
        result = kit.quarantine(["list", "--filter", json.dumps(f)])
        if not result.get("ok"):
            return render_template("quarantaine.html", tabs=tabs(), messages=[], error=result.get("error"), counts={"admin": 0, "user": 0},
                                   pager=listing.paginate([], 1)[1], reasons=[], folder_list=[], **base)
        if "pager" not in result:                          # réponse complète, non filtrée
            result = quarantine.select(result.get("messages", []), f)
        return render_template("quarantaine.html", tabs=tabs(result.get("requests", 0)), messages=result["messages"], error=None, counts=result["counts"], pager=result["pager"], reasons=result["reasons"],
                               folder_list=result["folders"], total_bytes=result["bytes"], **base)

    @app.get("/quarantaine/message/<queue_id>")
    @kit.require("quarantine.read")
    def quarantine_detail(queue_id):
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            abort(404)
        f = listing.quarantine_filters(request.args)
        result = kit.quarantine(["show", queue_id])
        if not result.get("ok"):
            kit.flash("error", result.get("error") or "Message introuvable")
            return redirect(url_for("quarantine_page", **listing.url_params(f)))
        m = result["message"]
        rows = []
        for sym in m.get("symbols", []):
            category, text = symdoc.describe(sym["name"])
            rows.append({**sym, "category": category, "text": text})
        th, domain = kit.thresholds(), (m.get("from_addr") or "").rsplit("@", 1)[-1]
        mail, sandbox = kit.mail_config(), kit.load("sandbox")
        analyses = kit.tool("spambuntu-sandboxctl", ["lookup", "--qid", queue_id, "--arrived", int(m["arrived"])]).get("analyses", []) if sandbox["detonation"] and sandbox["mode"] != "off" else []
        lists = {name: [e for e in (m.get("from_addr"), domain) if e and e in mail["lists"][name]] for name in ("safe", "block")}
        why = explain.for_admin(m, [*mail["rules"], *mail["rules_out"]])
        return render_template("quarantaine_detail.html", active="quarantine", why=why, told=explain.sentences({"why": explain.codes(m.get("symbols", []), m.get("rule", "")), "danger": m.get("danger")}), m=m, th=th, gauge=listing.gauge(m.get("score"), th), classes=rulescfg.CLASSES, analyses=analyses,
                               weighted=[r for r in rows if r["score"] != 0], neutral=[r for r in rows if r["score"] == 0],
                               f=f, back=listing.url_params(f), folders=rule_folders(), sender_domain=domain if domain not in SHARED else "", listed=lists,
                               own_domains=[d["name"] for d in mail["domains"]], waiting=[r for r in m.get("recipients", []) if r.lower() not in m.get("served", {})])

    # ------------------------------------------------------------------ décisions

    def back_to_list(source=None):
        return redirect(url_for("quarantine_page", **listing.url_params(listing.quarantine_filters(source or request.form))))

    def back_to_message(queue_id: str):
        return redirect(url_for("quarantine_detail", queue_id=queue_id, **listing.url_params(listing.quarantine_filters(request.form))))

    def tell(result: dict, fallback: str = "Échec") -> bool:
        ok = bool(result.get("ok"))
        kit.flash("success" if ok else "error", result.get("message") or result.get("error") or fallback)
        return ok

    @app.post("/quarantaine/lot")
    @kit.require("quarantine.act")
    def quarantine_bulk():
        action = request.form.get("action", "")
        ids = list(dict.fromkeys(request.form.getlist("queue_id")))[:100]
        back = listing.url_params(listing.quarantine_filters(request.form))
        if action not in ("release", "delete") or not ids or not all(quarantine.QUEUE_ID_RE.fullmatch(i) for i in ids):
            kit.flash("error", "Sélectionnez au moins un message")
            return redirect(url_for("quarantine_page", **back))
        done, errors = 0, []
        for queue_id in ids:
            args = [action, queue_id, "--actor", kit.actor()]
            if request.form.get("learn") == "1":
                args.append("--learn")
            result = kit.quarantine(args)
            if result.get("ok"):
                done += 1
            else:
                errors.append(result.get("error") or "Échec")
        verb = "libéré(s)" if action == "release" else "supprimé(s)"
        if errors:
            kit.flash("error", f"{done} message(s) {verb}, {len(errors)} refusé(s) : {errors[0]}")
        else:
            kit.flash("success", f"{done} message(s) {verb}")
        return redirect(url_for("quarantine_page", **back))

    @app.post("/quarantaine/<action>")
    @kit.require("quarantine.act")
    def quarantine_action(action):
        if action not in ("release", "delete"):
            abort(404)
        queue_id = request.form.get("queue_id", "")
        if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
            kit.flash("error", "Identifiant de message invalide")
            return redirect(url_for("quarantine_page"))
        args = [action, queue_id, "--actor", kit.actor()]
        if request.form.get("learn") == "1":
            args.append("--learn")
        if action == "release":
            if request.form.get("confirm") == "on":
                if not kit.can("quarantine.danger"):
                    kit.flash("error", "Vos droits ne permettent pas de libérer un message à risque")
                    return back_to_message(queue_id)
                args.append("--confirm-danger")
            if request.form.get("choix") == "certains":
                chosen = [r for r in request.form.getlist("to") if quarantine.RCPT_RE.fullmatch(r)][:200]
                if not chosen:
                    kit.flash("error", "Cochez au moins un destinataire")
                    return back_to_message(queue_id)
                for rcpt in chosen:
                    args += ["--to", rcpt]
        tell(kit.quarantine(args))                      # libérer et supprimer s'inscrivent eux-mêmes au journal d'audit
        return back_to_list()

    def message_route(rule: str, endpoint: str, permission: str):
        """Action sur un message : identifiant vérifié, retour à sa page d'analyse avec les filtres en cours."""
        def decorate(view):
            @kit.require(permission)
            def wrapper(queue_id):
                if not quarantine.QUEUE_ID_RE.fullmatch(queue_id):
                    abort(404)
                return view(queue_id)
            wrapper.permission = permission
            app.add_url_rule(f"/quarantaine/message/<queue_id>/{rule}", endpoint, wrapper, methods=["POST"])
            return view
        return decorate

    @message_route("classer", "quarantine_classify", "quarantine.act")
    def quarantine_classify(queue_id):
        folder, lift = request.form.get("dossier", ""), form_bool(request.form, "lever")
        if folder not in {f["id"] for f in rule_folders()} or lift and not kit.can("quarantine.danger"):
            kit.flash("error", "Choisissez un dossier")
            return back_to_message(queue_id)
        args = ["classify", queue_id, "--folder", folder]
        if lift:
            args += ["--access", "user", "--confirm-danger"]
        if tell(kit.quarantine([*args, "--actor", kit.actor()])):
            kit.audit("quarantine.classify", qid=queue_id, folder=folder)
        return back_to_message(queue_id)

    @message_route("note", "quarantine_note", "quarantine.act")
    def quarantine_note(queue_id):
        text = (request.form.get("note") or "").strip()
        if text:
            tell(kit.quarantine(["note", queue_id, "--text", text[:2000], "--actor", kit.actor()]))
        else:
            kit.flash("error", "La note est vide")
        return back_to_message(queue_id)

    @message_route("copie", "quarantine_forward", "quarantine.danger")
    def quarantine_forward(queue_id):
        to = (request.form.get("adresse") or "").strip()
        if not quarantine.RCPT_RE.fullmatch(to):
            kit.flash("error", "Indiquez l'adresse qui doit recevoir la copie")
            return back_to_message(queue_id)
        args = ["forward", queue_id, "--to", to] + (["--confirm-danger"] if form_bool(request.form, "confirm") else [])
        if tell(kit.quarantine([*args, "--actor", kit.actor()])):
            kit.audit("quarantine.forward", qid=queue_id, to=to)
        return back_to_message(queue_id)

    @message_route("original", "quarantine_original", "quarantine.danger")
    def quarantine_original(queue_id):
        """Téléchargement de l'original : toujours en pièce jointe, d'un type que le navigateur n'interprète pas."""
        if not form_bool(request.form, "confirm"):
            kit.flash("error", "Confirmez que vous savez manipuler un fichier dangereux")
            return back_to_message(queue_id)
        result = kit.quarantine(["export", queue_id, "--actor", kit.actor()])
        try:
            data = base64.b64decode(result["data"], validate=True) if result.get("ok") else b""
        except (KeyError, TypeError, binascii.Error):
            data = b""
        if not data:
            kit.flash("error", result.get("error") or "Lecture du message impossible")
            return back_to_message(queue_id)
        kit.audit("quarantine.export", qid=queue_id)
        response = app.make_response(data)
        response.headers["Content-Type"] = "application/octet-stream"
        response.headers["Content-Disposition"] = f'attachment; filename="quarantaine-{queue_id}.eml"'
        response.headers["Cache-Control"] = "no-store"
        return response

    @message_route("expediteur", "quarantine_sender", "config.write")
    def quarantine_sender(queue_id):
        """Ajoute l'expéditeur à la liste sûre ou de blocage de l'organisation (mail.json, comme la page Listes)."""
        name, scope = request.form.get("liste", ""), request.form.get("portee", "adresse")
        shown = kit.quarantine(["show", queue_id])
        address = (shown.get("message") or {}).get("from_addr", "") if shown.get("ok") else ""
        domain = address.rsplit("@", 1)[-1]
        if name not in ("safe", "block") or not address:
            kit.flash("error", shown.get("error") or "L'adresse de l'expéditeur est illisible : ajoutez-la depuis la page Listes")
            return back_to_message(queue_id)
        entry = domain if scope == "domaine" else address
        base = kit.working_config()
        if domain in {d["name"] for d in base["domains"]} and name == "safe" or entry in SHARED:
            kit.flash("error", f"« {entry} » ne peut pas être ajouté : c'est " + ("un domaine partagé par de nombreux expéditeurs" if entry in SHARED else "l'un de vos domaines, souvent usurpé"))
            return back_to_message(queue_id)
        lists = {k: list(v) for k, v in base["lists"].items()}
        if entry in lists[name]:
            kit.flash("info", f"{entry} est déjà dans la liste {'sûre' if name == 'safe' else 'de blocage'}")
            return back_to_message(queue_id)
        other = "block" if name == "safe" else "safe"
        lists[other] = [e for e in lists[other] if e != entry]
        lists[name].append(entry)
        try:
            new = mailcfg.validate({**base, "lists": rulescfg.validate_lists(lists)})
        except (mailcfg.MailError, rulescfg.RulesError) as exc:
            kit.flash("error", str(exc))
            return back_to_message(queue_id)
        kit.submit_mail_config(new, f"{entry} ajouté à la liste {'sûre' if name == 'safe' else 'de blocage'} de l'organisation. Ce message reste retenu.")
        return back_to_message(queue_id)

    # ------------------------------------------------------------------ demandes des utilisateurs

    @app.get("/quarantaine/demandes")
    @kit.require("quarantine.act")
    def quarantine_requests():
        closed = request.args.get("vue") == "traitees"
        result = kit.tool("spambuntu-portalctl", ["admin", "requests", *(["--closed"] if closed else [])])
        digest = kit.load("digest")
        return render_template("quarantaine_demandes.html", active="quarantine", tabs=tabs(result.get("pending", 0)), closed=closed, rows=result.get("requests", []),
                               error=None if result.get("ok") else result.get("error"), pending=result.get("pending", 0), limits=digest["limits"], actions=digest["actions"])

    @app.post("/quarantaine/demandes/<int:number>")
    @kit.require("quarantine.act")
    def quarantine_decide(number):
        verdict = request.form.get("verdict", "")
        if verdict not in ("accept", "refuse"):
            abort(404)
        args = ["admin", "decide", "--number", number, "--verdict", verdict]
        if request.form.get("commentaire"):
            args += ["--comment", request.form["commentaire"].strip()[:300]]
        if form_bool(request.form, "confirm") and kit.can("quarantine.danger"):
            args.append("--confirm-danger")
        if tell(kit.tool("spambuntu-portalctl", [*args, "--actor", kit.actor()])):
            kit.audit(f"quarantine.request.{verdict}", number=number)
        return redirect(url_for("quarantine_requests"))

    # ------------------------------------------------------------------ conservation

    def retention_page(cfg, error=None, status=200):
        usage = kit.quarantine(["status"])
        preview = kit.quarantine(["purge", "--dry-run"]) if cfg["purge"] else {}
        return render_template("quarantaine_conservation.html", active="quarantine", tabs=tabs(usage.get("requests", 0)), cfg=cfg, state=kit.state("quarantine"), error=error, folders=rule_folders(),
                               usage=usage if usage.get("ok") else {}, preview=preview if preview.get("ok") else {}), status

    @app.get("/quarantaine/conservation")
    @kit.require("config.read")
    def quarantine_retention():
        return retention_page(kit.load("quarantine"))

    @app.post("/quarantaine/conservation")
    @kit.require("config.write")
    def quarantine_retention_save():
        form = request.form
        folders = {f["id"]: form.get(f"jours_{f['id']}", "").strip() for f in rule_folders()}
        raw = {"purge": form_bool(form, "purge"), "days": form.get("days", ""), "reserved_days": form.get("reserved_days", ""),
               "folders": {k: v for k, v in folders.items() if v}, "max_mb": form.get("max_mb", "")}
        try:
            kit.submit("quarantine", raw)
        except config.ConfigError as exc:
            return retention_page({**kit.load("quarantine"), **raw}, str(exc), 422)
        return redirect(url_for("quarantine_retention"))

    @app.post("/quarantaine/nettoyer")
    @kit.require("quarantine.act")
    def quarantine_purge_now():
        ok, message = app.config["UNIT_STARTER"]("spambuntu-quarantine-purge.service")
        kit.flash("success" if ok else "error", "Nettoyage lancé : les messages expirés disparaissent dans quelques instants." if ok else f"Nettoyage impossible : {message}")
        kit.audit("quarantine.purge")
        return redirect(url_for("quarantine_retention"))
