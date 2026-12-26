"""Section « sandbox » : analyse des pièces jointes et détonation. Produit /etc/spambuntu-sandbox/sandbox.json, relu à chaud
par les services du sandbox (aucun redémarrage)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sandbox"))
import spambuntu_sandbox as sb  # noqa: E402
from spambuntu_config import ConfigError, File, Plan  # noqa: E402

NAME, TITLE = "sandbox", "Sandbox"
DEFAULTS = {k: list(v) if isinstance(v, list) else v for k, v in sb.DEFAULTS.items()}
MANAGED = (sb.CONFIG_PATH,)
RECENT = ("workers_follow",)                        # ajouté par la 0.5.0


def validate(raw):
    if raw is not None and not isinstance(raw, dict):
        raise ConfigError(f"{TITLE} : objet JSON attendu")
    try:
        return sb.validate_config(raw)
    except sb.SandboxError as exc:
        raise ConfigError(f"{TITLE} : {exc}") from None


def render(cfg, ctx):
    active = dict(cfg)
    if not ctx.mail["quarantine_enabled"]:
        active["hold"] = "deliver"                  # sans quarantaine, un message ne peut pas être retenu
    return Plan(files={sb.CONFIG_PATH: File(json.dumps(active, indent=2, ensure_ascii=False) + "\n")})


def after_apply(cfg):
    if cfg["mode"] == "off":
        return "Sandbox désactivé"
    if not cfg["detonation"]:
        return "Configuration appliquée"
    return "Configuration appliquée ; la passerelle attend les workers sur le port 8444"
