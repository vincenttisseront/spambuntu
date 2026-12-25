"""Formulaire d'une règle : passage du formulaire à la règle et inversement, catalogue des champs pour rules.js, noms affichés.

Chaque condition est une ligne du formulaire : cond_join_N (« » : nouvelle condition, « alt » : liée à la précédente), cond_field_N,
cond_name_N (en-tête), cond_op_N, cond_value_N. La valeur a toujours une forme en texte (« lun-ven 08:00-18:00 », « exe, js ») :
le script la remplace par un champ adapté, le serveur la lit de la même façon avec ou sans script.
"""
from __future__ import annotations

import spambuntu_directory as directory
import spambuntu_lists as listcfg
import spambuntu_regexcost as regexcost
import spambuntu_rulefields as rf
import spambuntu_rules as rulescfg

MAX_ROWS = rulescfg.MAX_CONDITIONS

# Opérateurs proposés par type : (valeur du formulaire, libellé). « ! » devant l'opérateur : négation.
_TEXT_OPS = [("contains", "contient"), ("!contains", "ne contient pas"), ("equals", "est égal à"), ("!equals", "n'est pas égal à"), ("starts_with", "commence par"),
             ("!starts_with", "ne commence pas par"), ("ends_with", "se termine par"), ("!ends_with", "ne se termine pas par"), ("in_list", "est dans la liste"),
             ("!in_list", "n'est pas dans la liste"), ("regex", "correspond à l'expression"), ("!regex", "ne correspond pas à l'expression")]
OP_FORM = {
    "number": [(">=", "≥ (au moins)"), ("<=", "≤ (au plus)"), ("==", "= (exactement)")],
    "bool": [("is:true", "oui"), ("is:false", "non")],
    "symbol": [("present", "est déclenchée"), ("absent", "n'est pas déclenchée")],
    "text": _TEXT_OPS,
    "header": [("exists", "est présent"), ("!exists", "est absent"), *_TEXT_OPS],
    "ip": [("in", "est dans"), ("!in", "n'est pas dans"), ("in_list", "est dans la liste"), ("!in_list", "n'est pas dans la liste")],
    "choice": [("in", "est"), ("!in", "n'est pas")], "symbols": [("in", "est"), ("!in", "n'est pas")], "tokens": [("in", "est"), ("!in", "n'est pas")],
    "group": [("in", "appartient au groupe"), ("!in", "n'appartient pas au groupe")],
    "schedule": [("in", "pendant"), ("!in", "en dehors de")],
    "sensitive": [("found", "est présent"), ("!found", "est absent")],
}
KIND_LABELS = {"number": "Nombre", "bool": "Oui ou non", "symbol": "Règle Rspamd", "text": "Texte", "header": "En-tête", "ip": "Adresse IP", "choice": "Choix", "symbols": "Résultat",
               "tokens": "Extensions", "group": "Groupe", "schedule": "Jour et heure", "sensitive": "Contenu sensible"}
HINTS = {
    "text": "Ni la casse ni les accents ne comptent.", "ip": "Adresses ou réseaux séparés par des virgules : 203.0.113.0/24, 198.51.100.7",
    "tokens": "Extensions séparées par des virgules : exe, js, iso", "schedule": "Exemple : lun-ven 08:00-18:00",
    "sensitive": "Exemple : iban, card, nir ; min 2 ; motif REF-\\d+", "group": "Identifiant du groupe", "symbol": "Nom exact de la règle, par exemple MIME_BAD_EXTENSION",
}
FIELD_HINTS = {
    "country": "D'après l'adresse IP (service asn.rspamd.com). Pays inconnu : la condition ne s'applique pas, même avec « n'est pas ».",
    "language": "Estimée par Rspamd : peu fiable sur un texte court. Langue inconnue : la condition ne s'applique pas.",
    "first_contact": "S'appuie sur le suivi des correspondants. Après l'installation, tout expéditeur est « premier contact » pendant la période d'apprentissage.",
    "recipient": "La décision vaut pour tous les destinataires du message, même si un seul correspond.",
    "recipient_group": "La décision vaut pour tous les destinataires du message, même si un seul correspond.",
    "sensitive": "Cherché dans l'objet et le texte du message. Le contenu des fichiers joints (PDF, Office) n'est pas lu.",
    "att_ext": "D'après le nom et le contenu réel du fichier ; les fichiers contenus dans une archive comptent aussi.",
    "body": "Texte visible du message, sans les balises HTML. Les 256 premiers Ko sont examinés.",
    "hostname": "Nom confirmé par le DNS. Vide si le serveur n'en a pas.", "url_count": "Liens web du message, y compris ceux du texte HTML.",
}


def _expressions(cfg: dict) -> list:
    """Expressions régulières des règles, motifs personnalisés compris."""
    conditions = [c for key in ("rules", "rules_out") for r in cfg.get(key, []) for c in rulescfg.flat_conditions(r)]
    return [c["value"] for c in conditions if c["op"] == "regex"] + [c["value"]["pattern"] for c in conditions if c["field"] == "sensitive" and c["value"].get("pattern")]


def refuse_costly(before: dict, after: dict) -> None:
    """Refuse une expression qui n'était pas déjà en place et dont le coût est démesuré (RulesError)."""
    known = set(_expressions(before))
    slow = regexcost.too_slow(dict.fromkeys(e for e in _expressions(after) if e not in known))
    if slow:
        raise rulescfg.RulesError(f"L'expression « {slow} » est trop coûteuse : un message fabriqué pour cela bloquerait l'analyse du courrier. "
                                  "Bornez ses répétitions au plus juste (« .{0,200} » plutôt que « .* ») et évitez d'en placer plusieurs à la suite")


def mail_directory(kit) -> dict:
    """Annuaire vu par la console : groupes saisis (demande en attente comprise) et groupes LDAP."""
    return directory.load(ldap_path=kit.app.config.get("DIRECTORY_FILE"), local_groups=kit.load("groups")["groups"])


def names_of(cfg: dict, known: dict) -> dict:
    return {"lists": {x["id"]: x["name"] for x in listcfg.catalogue(cfg["lists"])}, "groups": {i: g["name"] for i, g in known["groups"].items()}}


def catalog(cfg: dict, known: dict, out: bool, symbols: list) -> dict:
    """Tout ce dont rules.js a besoin pour adapter une ligne au champ choisi."""
    fields = {}
    for key, spec in rf.FIELDS.items():
        if spec.get("dir") == ("in" if out else "out"):
            continue
        item = {"label": rf.FIELD_SHORT[key], "type": spec["type"], "hint": FIELD_HINTS.get(key, ""), "ops": [o for o, _ in form_ops(key)]}
        if spec.get("unit"):
            item["unit"] = spec["unit"]
        if spec["type"] == "number":
            item.update(min=spec["min"], max=spec["max"])
        if spec["type"] in ("choice", "symbols", "sensitive"):
            item["choices"] = [list(c) for c in rf.choices_for(key)]
        if spec.get("lists"):
            item["lists"] = list(spec["lists"])
        fields[key] = item
    lists = [{"id": x["id"], "name": x["name"], "kind": x["kind"], "count": len(x["entries"])} for x in listcfg.catalogue(cfg["lists"]) if not x["builtin"]]
    groups = [{"id": i, "name": g["name"], "count": len(g["members"]), "source": g["source"]} for i, g in sorted(known["groups"].items(), key=lambda kv: kv[1]["name"].lower())]
    return {"fields": fields, "ops": {k: [list(o) for o in v] for k, v in OP_FORM.items()}, "hints": HINTS, "lists": lists, "groups": groups, "days": [list(d) for d in rf.DAYS],
            "symbols": symbols, "max": MAX_ROWS}


def form_ops(field: str) -> list:
    """Opérateurs du formulaire acceptés par un champ."""
    allowed = rf.ops_for(field)
    return [(v, label) for v, label in OP_FORM[rf.FIELDS[field]["type"]] if v.lstrip("!").partition(":")[0] in allowed]


def field_groups(out: bool) -> list:
    """[(rubrique, [(clé, libellé, type)])] pour la liste déroulante des champs."""
    items = [(k, rf.FIELD_SHORT[k], v["type"], v["group"]) for k, v in rf.FIELDS.items() if v.get("dir") != ("in" if out else "out")]
    return [(g, [i[:3] for i in items if i[3] == g]) for g in rf.GROUPS if any(i[3] == g for i in items)]


# --------------------------------------------------------------------------- règle -> formulaire

def rows_of(rule: dict) -> list:
    """Lignes du formulaire ; les conditions d'un bloc suivent leur première, avec « alt »."""
    rows = []
    for item in rule.get("conditions", []):
        inner = item["conditions"] if rulescfg.is_group(item) else [item]
        for i, cond in enumerate(inner):
            op = str(cond.get("op", ""))
            if op == "is":
                op = f"is:{'true' if cond.get('value') is True else 'false'}"
            rows.append({"join": "alt" if i else "", "field": cond.get("field", ""), "op": ("!" if cond.get("not") else "") + op, "name": cond.get("name", ""),
                         "value": cond["text"] if "text" in cond else rf.value_text(cond), "error": cond.get("error", "")})
    return rows


# --------------------------------------------------------------------------- formulaire -> règle

def _condition(field: str, op: str, value: str, name: str) -> dict:
    """Condition brute ; les valeurs en texte sont lues par spambuntu_rulefields."""
    if op in ("is:true", "is:false"):
        return {"field": field, "op": "is", "value": op == "is:true"}
    out = {"field": field, "op": op.lstrip("!"), "value": value}
    if op.startswith("!"):
        out["not"] = True
    if rf.FIELDS.get(field, {}).get("type") == "header":
        out["name"] = name
    return out


def parse_conditions(form, match: str) -> tuple:
    """(conditions brutes avec leurs blocs, [(numéro de ligne, message d'erreur)]). Une ligne sans champ est ignorée."""
    blocks, errors = [], []
    for n in range(MAX_ROWS):
        field = (form.get(f"cond_field_{n}") or "").strip()
        if not field:
            continue
        text = (form.get(f"cond_value_{n}") or "").strip()[:4000]
        raw = _condition(field, (form.get(f"cond_op_{n}") or "").strip(), text, (form.get(f"cond_name_{n}") or "").strip())
        try:
            cond = rf.validate_condition(raw)
        except rulescfg.RulesError as exc:
            errors.append((n, str(exc)))
            cond = {**raw, "text": text, "error": str(exc)}                    # réaffichée telle que saisie
        if form.get(f"cond_join_{n}") == "alt" and blocks:
            blocks[-1].append(cond)
        else:
            blocks.append([cond])
    inner = "any" if match == "all" else "all"
    return [b[0] if len(b) == 1 else {"match": inner, "conditions": b} for b in blocks], errors


def unbroken(text: str) -> str:
    """Espaces insécables autour des guillemets et des signes doubles : une ligne ne commence jamais par « »  »."""
    return text.replace("« ", "«\u00a0").replace(" »", "\u00a0»").replace(" :", "\u00a0:")


def _split(text: str) -> list:
    return [x for x in (text or "").replace(",", " ").replace(";", " ").split() if x]


def parse_rule(form, original_id: str | None) -> tuple:
    """Formulaire -> (règle brute, erreurs par ligne). La validation d'ensemble est faite par spambuntu_rules."""
    locked = rulescfg.LOCKED_CONDITIONS.get(original_id or "")
    match = form.get("match") or "all"
    conditions, errors = ([dict(c) for c in locked], []) if locked else parse_conditions(form, match)
    headers = []
    for n in range(rulescfg.MAX_HEADERS):
        name, value = (form.get(f"hdr_name_{n}") or "").strip(), (form.get(f"hdr_value_{n}") or "").strip()
        if name or value:
            headers.append({"name": name, "value": value})
    strip = form.get("strip") or ""
    rule = {
        "id": original_id if original_id in rulescfg.PROTECTED or locked else (form.get("id") or "").strip(),
        "enabled": form.get("enabled") == "on" or original_id == rulescfg.LAST_RULE,
        "description": form.get("description") or "", "match": match, "conditions": conditions,
        "disposition": form.get("disposition") or "", "folder": form.get("folder") or "",
        "user_access": form.get("user_access") == "on", "headers": headers, "explain": form.get("explain") == "on",
        "observe": form.get("observe") == "on", "external": form.get("external") == "on", "message": form.get("message") or "",
        "redirect": _split(form.get("redirect")), "bcc": _split(form.get("bcc")), "notify": _split(form.get("notify")),
        "subject_prefix": form.get("subject_prefix") or "", "banner": form.get("banner") or "", "remove_headers": _split(form.get("remove_headers")),
        "strip": _split(form.get("strip_ext")) if strip == "ext" else strip,
    }
    return rule, errors


def position(form, count: int) -> int | None:
    text = (form.get("position") or "").strip()
    return max(1, min(int(text), count)) if text.isdigit() else None


def tabs(url_for) -> list:
    return [("in", "Courrier entrant", url_for("rules_page")), ("out", "Courrier sortant", url_for("rules_out_page")), ("lists", "Listes", url_for("rules_lists")),
            ("test", "Tester", url_for("rules_test")), ("history", "Historique", url_for("rules_history"))]
