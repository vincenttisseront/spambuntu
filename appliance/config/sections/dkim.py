"""Signature DKIM du courrier sortant. Les clés elles-mêmes sont gérées par le programme root spambuntu-dkim."""
from __future__ import annotations

import spambuntu_dkim as dkimkeys
import spambuntu_nodes as nodes
from spambuntu_config import ConfigError, File, Plan, as_bool, as_int, merge_defaults, ucl_string

NAME, TITLE = "dkim", "Signature DKIM"
ORDER = 41
DEFAULTS = {
    "enabled": True,                # sans clé active, rien n'est signé
    "sign_subdomains": True,        # lettre@news.exemple.fr est signée par la clé de exemple.fr
    "auto_activate": True,          # une clé en attente signe dès que son enregistrement est publié
    "keep_days": 7,                 # l'ancienne clé reste disponible après une rotation
    "rotate_months": 12,            # rappel dans la console (0 : aucun)
}
MANAGED = ("/etc/rspamd/override.d/dkim_signing.conf",)


def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_bool(cfg["enabled"], "Signature du courrier sortant")
    as_bool(cfg["sign_subdomains"], "Signature des sous-domaines")
    as_bool(cfg["auto_activate"], "Activation automatique")
    cfg["keep_days"] = as_int(cfg["keep_days"], "Durée de recouvrement", 2, 60)
    cfg["rotate_months"] = as_int(cfg["rotate_months"], "Rappel de rotation", 0, 60)
    return cfg


# Rspamd attend une fonction Lua en texte : domaine déclaré le plus proche de l'adresse affichée. Les noms viennent de
# domaines validés (lettres, chiffres, points, tirets).
CHOOSER = """return function(task)
  local signed = { %s }
  local from = task:get_from('mime')
%s  local domain = ((from and from[1] and from[1].domain) or ''):lower()
  while domain and domain ~= '' do
    if signed[domain] then return %s end
    domain = %s
  end
  return nil
end"""


# Nœud Boîtes appairé : la passerelle ne signe pour lui que les domaines qui lui sont accordés.
LIMITS = """  local limits = { %s }
  local ip = task:get_from_ip()
  local limit = ip and ip:is_valid() and limits[ip:to_string()]
"""


def limits_of(ctx) -> str:
    try:
        found = nodes.signing_limits(ctx.mail, nodes.load_state())
    except nodes.NodesError as exc:
        raise ConfigError(str(exc)) from None
    return LIMITS % ", ".join("['%s'] = { %s }" % (ip, ", ".join(f"['{d}'] = true" for d in domains)) for ip, domains in found.items()) if found else ""


def render(cfg, ctx):
    keys = dkimkeys.active_keys(ctx.domains) if cfg["enabled"] else {}
    if not keys:
        return Plan()
    limits = limits_of(ctx)
    chooser = CHOOSER % (", ".join(f"['{d}'] = true" for d in keys), limits, "(not limit or limit[domain]) and domain or nil" if limits else "domain",
                         "domain:match('^[^.]+%.(.+)$')" if cfg["sign_subdomains"] else "nil")
    networks = ["127.0.0.0/8", "::1", *ctx.mail["trusted_networks"]]
    lines = ["# Géré par Spambuntu : ne pas modifier", "enabled = true;",
             "# Seulement le courrier des réseaux de confiance et des comptes authentifiés.",
             f"sign_networks = [{', '.join(ucl_string(n) for n in networks)}];", "sign_local = false;", "sign_authenticated = true;",
             "allow_username_mismatch = true;", "allow_hdrfrom_mismatch = true;", "allow_envfrom_empty = true;", "use_esld = false;", "try_fallback = false;",
             "use_domain_custom = <<EOD", chooser, "EOD", ";", "domain {"]
    for domain, found in keys.items():
        selectors = ", ".join(f'{{ selector = {ucl_string(k["selector"])}; path = {ucl_string(dkimkeys.key_path(domain, k["selector"]))}; }}' for k in found)
        lines.append(f"  {ucl_string(domain)} {{ selectors [ {selectors} ] }}")
    return Plan(files={MANAGED[0]: File("\n".join([*lines, "}"]) + "\n")})
