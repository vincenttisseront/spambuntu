"""Antivirus : ClamAV (clamd, signatures, module « antivirus » de Rspamd) et règles YARA."""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

from spambuntu_config import ConfigError, File, Plan, as_bool, as_choice, as_host, as_int, as_list, as_text, merge_defaults, ucl_string

sys.path.append(str(Path(__file__).resolve().parents[2] / "files"))
import spambuntu_clamav as clam  # noqa: E402
import spambuntu_yara as yr  # noqa: E402

NAME, TITLE = "antivirus", "Antivirus et YARA"
ORDER = 60                                  # après « attachments » : reprend ses empreintes autorisées
DEFAULTS = {
    "clamav": "auto",                       # auto : si la machine a assez de mémoire ; on ; off
    "clamav_action": "quarantine", "clamav_doubtful": "observe",
    "clamav_max_mb": 25,
    "clamav_macros": False, "clamav_encrypted": False, "clamav_heuristics": True, "clamav_pua": False,
    "clamav_reload": "economy",             # economy : signatures relues sans doubler la mémoire ; seamless : sans interruption
    "updates": True, "updates_per_day": 12, "mirror": "", "custom_urls": [],
    "proxy_host": "", "proxy_port": 3128, "proxy_user": "", "proxy_password": "",
    "yara_enabled": True, "yara_malicious": "quarantine", "yara_suspicious": "signal",
    "yara_disabled": [],                    # noms de règles fournies, désactivées
    "yara_custom": [],                      # [{"name", "enabled", "severity", "source"}]
}
SECRETS = ("proxy_password",)
SECRET_TARGETS = {"proxy_password": ("proxy_host", "proxy_port")}
ENGINES, CLAMAV = "/etc/spambuntu-files/engines.json", "/etc/spambuntu-files/clamav.json"
RSPAMD, POLICY = "/etc/rspamd/local.d/antivirus.conf", "/etc/rspamd/local.d/spambuntu-antivirus.json"
CLAMD, FRESHCLAM = str(clam.CLAMD_CONF), str(clam.FRESHCLAM_CONF)
MANAGED = (ENGINES, CLAMAV, RSPAMD, POLICY, CLAMD, FRESHCLAM, *(str(p) for p in clam.DROPINS))
UNIT = "spambuntu-clamav.service"
MAX_CUSTOM = 40
MAX_CUSTOM_BYTES = 700 * 1024               # la demande de la console est limitée à 1 Mo


def _custom(value, label):
    if not isinstance(value, dict) or set(value) - {"name", "enabled", "severity", "source", "checked"}:
        raise ConfigError(f"{label} : jeu de règles mal formé")
    name = as_text(value.get("name", ""), "Nom du jeu de règles", max_len=60, empty=False, pattern=r"[\w][\w .'()-]{0,59}")
    as_bool(value.get("enabled", True), f"Jeu « {name} »")
    as_choice(value.get("severity", "suspicious"), f"Gravité du jeu « {name} »", yr.SEVERITIES)
    source = value.get("source")
    if not isinstance(source, str):
        raise ConfigError(f"Jeu « {name} » : texte attendu")
    source = source.replace("\r\n", "\n").replace("\r", "\n").strip() + "\n"
    # Un jeu est compilé une fois, quand il change ; l'empreinte évite de tout recompiler à chaque lecture. Elle n'a pas à être
    # sûre : le service recompile lui-même les règles dans un processus isolé et écarte celles qui échouent.
    digest = hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()
    try:
        yr.precheck(source)
        if value.get("checked") != digest:
            yr.check_source(source, name)
    except yr.YaraError as exc:
        raise ConfigError(f"Jeu « {name} » : {exc}") from None
    return {"name": name, "enabled": value.get("enabled", True), "severity": value.get("severity", "suspicious"), "source": source, "checked": digest}


def _url(value, label):
    text = as_text(value, label, max_len=300, empty=False)
    found = re.fullmatch(r"https?://([A-Za-z0-9.-]{1,253})(:\d{1,5})?(/[\w.~%+/=&?-]*)?", text)
    if not found:
        raise ConfigError(f"{label} : adresse invalide « {text[:60]} » (http:// ou https://)")
    as_host(found.group(1), label)
    return text


def _database(value, label):
    text = _url(value, label)
    leaf = text.split("?", 1)[0].rsplit("/", 1)[-1]
    if leaf.rpartition(".")[2].lower() not in clam.DB_EXTENSIONS or not re.fullmatch(r"[\w.-]{3,80}", leaf):
        raise ConfigError(f"{label} : « {leaf[:40]} » n'est pas un fichier de signatures ClamAV (.ndb, .hdb, .ldb, .cvd, .yar…)")
    return text


def validate(raw) -> dict:
    cfg = merge_defaults(raw, DEFAULTS, TITLE)
    as_choice(cfg["clamav"], "ClamAV", ("auto", "on", "off"))
    as_choice(cfg["clamav_action"], "Virus trouvé", ("quarantine", "reject", "tag", "observe"))
    as_choice(cfg["clamav_doubtful"], "Détection douteuse", ("observe", "tag", "quarantine"))
    as_choice(cfg["clamav_reload"], "Relecture des signatures", ("economy", "seamless"))
    as_choice(cfg["yara_malicious"], "Règle YARA de gravité « malveillant »", ("quarantine", "reject", "tag", "observe"))
    as_choice(cfg["yara_suspicious"], "Règle YARA de gravité « suspect »", ("observe", "signal", "tag", "quarantine"))
    for key, label in (("clamav_macros", "Macros"), ("clamav_encrypted", "Contenus chiffrés"), ("clamav_heuristics", "Heuristiques"), ("clamav_pua", "Programmes indésirables"),
                       ("updates", "Mise à jour des signatures"), ("yara_enabled", "YARA")):
        as_bool(cfg[key], label)
    cfg["clamav_max_mb"] = as_int(cfg["clamav_max_mb"], "Taille maximale analysée (Mo)", 1, 200)
    cfg["updates_per_day"] = as_int(cfg["updates_per_day"], "Mises à jour par jour", 1, 24)
    cfg["proxy_port"] = as_int(cfg["proxy_port"], "Port du proxy", 1, 65535)
    cfg["mirror"] = _url(cfg["mirror"], "Miroir") if cfg["mirror"] else ""
    cfg["custom_urls"] = as_list(cfg["custom_urls"], "Bases supplémentaires", _database, max_items=30)
    cfg["proxy_host"] = as_host(cfg["proxy_host"], "Proxy") if cfg["proxy_host"] else ""
    # Le fichier de freshclam sépare les valeurs par des espaces et reconnaît « # » : ces caractères sont refusés.
    for key, label in (("proxy_user", "Utilisateur du proxy"), ("proxy_password", "Mot de passe du proxy")):
        cfg[key] = as_text(cfg[key], label, max_len=120)
        if re.search(r"[\s\"'#\\]", cfg[key]):
            raise ConfigError(f"{label} : espace, guillemet, # et \\ ne sont pas acceptés")
    known = {r["name"] for r in yr.catalogue()}
    cfg["yara_disabled"] = [n for n in as_list(cfg["yara_disabled"], "Règles désactivées", lambda v, lbl: as_text(v, lbl, max_len=100, empty=False, pattern=r"\w+"), max_items=500) if n in known]
    if not isinstance(cfg["yara_custom"], list) or len(cfg["yara_custom"]) > MAX_CUSTOM:
        raise ConfigError(f"Règles personnalisées : {MAX_CUSTOM} jeux au plus")
    if sum(len(str(item.get("source", "")).encode("utf-8", "replace")) for item in cfg["yara_custom"] if isinstance(item, dict)) > MAX_CUSTOM_BYTES:
        raise ConfigError(f"Règles personnalisées : {MAX_CUSTOM_BYTES // 1024} Ko au plus pour l'ensemble des jeux")
    cfg["yara_custom"] = [_custom(item, "Règles personnalisées") for item in cfg["yara_custom"]]
    names = [item["name"].lower() for item in cfg["yara_custom"]]
    if len(set(names)) != len(names):
        raise ConfigError("Deux jeux de règles portent le même nom")
    return cfg


def _yes(value: bool) -> str:
    return "yes" if value else "no"


def _clamd(cfg: dict) -> str:
    size = cfg["clamav_max_mb"]
    options = [
        ("LocalSocket", clam.SOCKET), ("FixStaleSocket", "yes"), ("LocalSocketGroup", "clamav"), ("LocalSocketMode", "660"), ("User", "clamav"),
        ("DatabaseDirectory", str(clam.DB_DIR)), ("LogFile", "/var/log/clamav/clamav.log"), ("LogTime", "yes"), ("LogRotate", "yes"), ("LogFileMaxSize", "20M"),
        ("MaxThreads", "4"), ("MaxQueue", "64"), ("MaxConnectionQueueLength", "64"), ("ReadTimeout", "60"), ("CommandReadTimeout", "10"), ("ExitOnOOM", "yes"),
        # Sans rechargement concurrent, clamd attend la fin de ses fils inactifs avant de relire les signatures : 30 s par défaut, sans rien analyser.
        ("IdleTimeout", "3"),
        ("SelfCheck", "1800"), ("ConcurrentDatabaseReload", _yes(cfg["clamav_reload"] == "seamless")),
        ("StreamMaxLength", f"{size}M"), ("MaxFileSize", f"{size}M"), ("MaxScanSize", f"{size * 4}M"), ("MaxRecursion", "12"), ("MaxFiles", "2000"), ("MaxScanTime", "20000"),
        ("HeuristicAlerts", _yes(cfg["clamav_heuristics"])), ("AlertBrokenExecutables", _yes(cfg["clamav_heuristics"])), ("AlertOLE2Macros", _yes(cfg["clamav_macros"])),
        ("AlertEncrypted", _yes(cfg["clamav_encrypted"])), ("DetectPUA", _yes(cfg["clamav_pua"])), ("AllowAllMatchScan", "no"), ("Bytecode", "yes"),
    ]
    return "# Géré par Spambuntu : ne pas modifier (page « Antivirus et YARA »)\n" + "".join(f"{key} {value}\n" for key, value in options)


def _freshclam(cfg: dict) -> str:
    options = [("DatabaseOwner", "clamav"), ("DatabaseDirectory", str(clam.DB_DIR)), ("UpdateLogFile", str(clam.FRESHCLAM_LOG)), ("LogTime", "yes"), ("LogRotate", "yes"), ("LogFileMaxSize", "5M"),
               ("Checks", str(cfg["updates_per_day"])), ("MaxAttempts", "3"), ("ConnectTimeout", "30"), ("ReceiveTimeout", "600"), ("Bytecode", "yes"),
               # Le contrôle d'une base avant sa mise en service la charge en mémoire une seconde fois.
               ("TestDatabases", _yes(cfg["clamav_reload"] == "seamless")), ("NotifyClamd", CLAMD)]
    options += [("PrivateMirror", cfg["mirror"])] if cfg["mirror"] else [("DNSDatabaseInfo", "current.cvd.clamav.net"), ("DatabaseMirror", "database.clamav.net")]
    if cfg["proxy_host"]:
        options += [("HTTPProxyServer", cfg["proxy_host"]), ("HTTPProxyPort", str(cfg["proxy_port"]))]
        if cfg["proxy_user"]:
            options += [("HTTPProxyUsername", cfg["proxy_user"]), ("HTTPProxyPassword", cfg["proxy_password"])]
    options += [("DatabaseCustomURL", url) for url in cfg["custom_urls"]]
    return "# Géré par Spambuntu : ne pas modifier (page « Antivirus et YARA »)\n" + "".join(f"{key} {value}\n" for key, value in options)


def _rspamd(cfg: dict) -> str:
    symbol = "SPAMBUNTU_CLAMAV_MALWARE" if cfg["clamav_action"] in ("quarantine", "reject") else "SPAMBUNTU_CLAMAV_OBSERVED"
    return f"""# Géré par Spambuntu : ne pas modifier (page « Antivirus et YARA »)
clamav {{
  type = "clamav";
  servers = {ucl_string(clam.SOCKET)};
  symbol = "{symbol}";
  symbol_fail = "SPAMBUNTU_CLAMAV_ERROR";
  symbol_encrypted = "SPAMBUNTU_CLAMAV_ENCRYPTED";
  symbol_macro = "SPAMBUNTU_CLAMAV_MACRO";
  patterns {{
    SPAMBUNTU_CLAMAV_DOUBTFUL = "^(PUA|Heuristics)\\\\.";
  }}
  scan_mime_parts = true;
  scan_text_mime = false;
  scan_image_mime = false;
  max_size = {cfg['clamav_max_mb'] * 1024 * 1024};
  timeout = 10.0;
  retransmits = 1;
  cache_expire = 1800;
  log_clean = false;
}}
"""


_DROPIN_SERVICE = """# Géré par Spambuntu : ne pas modifier
[Unit]
# Le démarrage est décidé par spambuntu-clamav (présence de signatures, mémoire) : toute base convient, y compris celle d'un miroir privé.
ConditionPathExistsGlob=

[Service]
# En cas de manque de mémoire, l'antivirus est sacrifié avant la messagerie.
OOMScoreAdjust=600
Restart=on-failure
RestartSec=30
"""
_DROPIN_SOCKET = """# Géré par Spambuntu : ne pas modifier
[Unit]
ConditionPathExistsGlob=

[Socket]
SocketMode=0660
"""


def render(cfg: dict, ctx) -> Plan:
    enabled = clam.effective(cfg["clamav"])
    engines = {"yara": {"enabled": cfg["yara_enabled"], "malicious": cfg["yara_malicious"], "suspicious": cfg["yara_suspicious"], "disabled": cfg["yara_disabled"],
                        "custom": cfg["yara_custom"]},
               "clamav": {"enabled": enabled, "action": cfg["clamav_action"]}}
    allowed = [h["sha256"] for h in ctx.sections.get("attachments", {}).get("allowed_hashes", [])]
    dump = lambda data: json.dumps(data, indent=1, ensure_ascii=False) + "\n"      # noqa: E731
    plan = Plan(files={ENGINES: File(dump(engines), 0o640, "root:spambuntu-filed"),
                       CLAMAV: File(dump({"enabled": enabled, "mode": cfg["clamav"], "updates": cfg["updates"], "allowed": allowed})),
                       CLAMD: File(_clamd(cfg)), FRESHCLAM: File(_freshclam(cfg), 0o640, "root:clamav"),
                       str(clam.DROPINS[0]): File(_DROPIN_SERVICE), str(clam.DROPINS[1]): File(_DROPIN_SOCKET),
                       POLICY: File(dump({"enabled": enabled, "action": cfg["clamav_action"], "doubtful": cfg["clamav_doubtful"]}))},
                restart={UNIT: [CLAMAV, CLAMD, FRESHCLAM, *(str(p) for p in clam.DROPINS)]})
    if enabled:
        plan.files[RSPAMD] = File(_rspamd(cfg))
    return plan
