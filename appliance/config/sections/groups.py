"""Groupes d'adresses et de domaines saisis dans la console (page « Groupes »), utilisés par les règles.

Les groupes de l'annuaire LDAP ne sont pas ici : spambuntu_directory les réunit. Rspamd ne reçoit que les groupes cités par
une règle, dans une table qu'il relit seul quand elle change (spambuntu-groups.path, à chaque synchronisation).
"""
import re
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "common"))
import spambuntu_directory as directory  # noqa: E402
import spambuntu_rules as rulescfg  # noqa: E402
from spambuntu_config import ConfigError, File, Plan, as_list, as_text, merge_defaults  # noqa: E402

NAME, TITLE = "groups", "Groupes"
ORDER = 80
DEFAULTS = {"groups": []}
MAX_GROUPS, MAX_MEMBERS = 200, 5000
LOOP_KEY = Path("/etc/rspamd/spambuntu/loop.key")
ID_RE = r"[a-z][a-z0-9_]{1,39}"


def member(value, label: str) -> str:
    """Adresse ou domaine ; « @exemple.fr » et « *@exemple.fr » valent « exemple.fr »."""
    text = re.sub(r"^\*?@", "", str(value).strip().lower()) if isinstance(value, str) else ""
    if len(text) > 254 or not directory.MEMBER_RE.fullmatch(text) or text.rsplit(".", 1)[-1].isdigit():
        raise ConfigError(f"{label} : « {str(value)[:60]} » n'est ni une adresse ni un domaine")
    return text


def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    if not isinstance(cfg["groups"], list) or len(cfg["groups"]) > MAX_GROUPS:
        raise ConfigError(f"{MAX_GROUPS} groupes au plus")
    out, seen = [], set()
    for item in cfg["groups"]:
        if not isinstance(item, dict) or set(item) - {"id", "name", "description", "members"}:
            raise ConfigError("Groupe mal formé")
        ident = as_text(item.get("id", ""), "Identifiant du groupe", max_len=40, empty=False, pattern=ID_RE)
        name = as_text(item.get("name", ""), "Nom du groupe", max_len=60, empty=False)
        if ident in seen:
            raise ConfigError(f"Deux groupes portent l'identifiant « {ident} »")
        seen.add(ident)
        out.append({"id": ident, "name": name, "description": as_text(item.get("description", ""), f"Description du groupe « {name} »", max_len=200),
                    "members": as_list(item.get("members", []), f"Groupe « {name} »", member, max_items=MAX_MEMBERS)})
    if sum(len(g["members"]) for g in out) > 50000:
        raise ConfigError("50 000 membres au plus pour l'ensemble des groupes")
    cfg["groups"] = out
    return cfg


def loop_key() -> str:
    """Clé des marques de redirection : créée une fois, gardée ensuite."""
    try:
        current = LOOP_KEY.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        current = ""
    return current if re.fullmatch(r"[0-9a-f]{32,64}", current) else secrets.token_hex(24)


def render(cfg, ctx):
    used = rulescfg.references([*ctx.mail["rules"], *ctx.mail["rules_out"]], "group")
    known = directory.load(local_groups=cfg["groups"])
    return Plan(files={
        str(directory.RSPAMD_PATH): File(directory.for_rspamd(known, used)),
        str(LOOP_KEY): File(loop_key() + "\n", 0o640, "root:_rspamd"),
    })
