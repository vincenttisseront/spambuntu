"""Connexion à la console avec un compte d'annuaire (LDAP, Active Directory) et correspondance groupe → rôle.

Le serveur et le compte de lecture sont ceux de la section « directory » (page Annuaire). Qui peut entrer, et avec quel rôle, se décide
à part, dans le fichier des comptes : modifier les réglages (« config.write ») ne doit pas permettre de devenir administrateur.
D'où l'empreinte : si le serveur, le chiffrement ou la base de recherche changent, la connexion par annuaire est suspendue jusqu'à ce qu'un
administrateur la confirme. Elle exige aussi un annuaire chiffré et authentifié, puisque des mots de passe y passent.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import ssl
import sys
from pathlib import Path

HERE = Path(os.path.abspath(__file__)).parent
sys.path[:0] = [str(HERE), str(HERE.parent / "mail"), str(HERE.parent / "config")]
import spambuntu_accounts as accounts  # noqa: E402

SYSTEM_CA = "/etc/ssl/certs/ca-certificates.crt"
BOUND = ("kind", "servers", "port", "security", "verify", "private_ca", "base_dn", "bind_dn", "group_filter")      # ce qui décide à qui l'on fait confiance
NESTED = "1.2.840.113556.1.4.1941"                      # Active Directory : groupes imbriqués
MAX_GROUPS, MAX_MAPPING = 500, 30
DEFAULTS = {"enabled": False, "attribute": "sAMAccountName", "mapping": [], "mark": ""}


class Directory:
    def __init__(self, etc: Path = accounts.ETC):
        self.etc = Path(etc)

    # ------------------------------------------------------------------ réglages

    def settings(self) -> dict:
        """Section « directory » appliquée, mot de passe de lecture compris. AccountError si elle est absente ou inactive."""
        import spambuntu_config as config
        if "directory" not in config.sections():
            raise accounts.AccountError("Cette version n'a pas de page Annuaire : la connexion par annuaire n'est pas possible")
        try:
            cfg = config.load("directory", self.etc / "conf.d", self.etc / "secrets")
        except config.ConfigError as exc:
            raise accounts.AccountError(f"Annuaire : {exc}") from None
        if not cfg.get("enabled") or not cfg.get("servers"):
            raise accounts.AccountError("Configurez et activez d'abord l'annuaire, dans la page Annuaire")
        if cfg["security"] == "none" or not cfg["verify"]:
            raise accounts.AccountError("L'annuaire doit être joint en LDAPS ou StartTLS, avec vérification du certificat : les mots de passe des administrateurs y passent")
        return cfg

    @staticmethod
    def mark(cfg: dict) -> str:
        return hashlib.sha256(json.dumps({k: cfg.get(k) for k in BOUND}, sort_keys=True).encode()).hexdigest()

    def validate(self, raw: dict, roles: dict) -> dict:
        """Correspondance groupe → rôle, dans l'ordre : le premier groupe trouvé décide."""
        attribute = str(raw.get("attribute") or DEFAULTS["attribute"]).strip()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,63}", attribute):
            raise accounts.AccountError("Attribut de l'identifiant : nom d'attribut LDAP attendu")
        mapping = []
        entries = raw.get("mapping") if isinstance(raw.get("mapping"), list) else []
        if len(entries) > MAX_MAPPING:
            raise accounts.AccountError(f"{MAX_MAPPING} groupes au plus")
        for item in entries:
            group = accounts._text(item.get("group") if isinstance(item, dict) else None, "Groupe", 300, empty=False)
            if item.get("role") not in roles:
                raise accounts.AccountError(f"Rôle inconnu pour le groupe « {group} »")
            mapping.append({"group": group, "role": item["role"]})
        enabled = raw.get("enabled") is True
        if enabled and not mapping:
            raise accounts.AccountError("Associez au moins un groupe de l'annuaire à un rôle")
        return {"enabled": enabled, "attribute": attribute, "mapping": mapping, "mark": self.mark(self.settings()) if enabled else ""}

    def stale(self, access: dict) -> str:
        """Motif de suspension de la connexion par annuaire, ou « »."""
        if not access.get("enabled"):
            return ""
        try:
            return "" if self.mark(self.settings()) == access.get("mark") else "Les réglages de l'annuaire ont changé : vérifiez-les, puis enregistrez de nouveau cette page."
        except accounts.AccountError as exc:
            return str(exc)

    # ------------------------------------------------------------------ interrogation

    @staticmethod
    def _connect(cfg: dict, host: str, user: str, password: str):
        import ldap3
        extra = {"ca_certs_data": Path(SYSTEM_CA).read_text(encoding="ascii", errors="ignore") + cfg["private_ca"]} if cfg["private_ca"] else {"ca_certs_file": SYSTEM_CA}
        ldaps = cfg["security"] == "ldaps"
        server = ldap3.Server(host, port=cfg["port"] or (636 if ldaps else 389), use_ssl=ldaps, tls=ldap3.Tls(validate=ssl.CERT_REQUIRED, **extra), connect_timeout=6, get_info=ldap3.NONE)
        conn = ldap3.Connection(server, user=user or None, password=password or None, read_only=True, auto_referrals=False, receive_timeout=10, raise_exceptions=False)
        conn.open()
        if not ldaps and not conn.start_tls():
            raise ConnectionError("StartTLS refusé")
        return conn, conn.bind()

    def _open(self, cfg: dict):
        """Première connexion qui aboutit avec le compte de lecture."""
        from ldap3.core.exceptions import LDAPException
        last = "aucun serveur"
        for host in cfg["servers"]:
            try:
                conn, bound = self._connect(cfg, host, cfg["bind_dn"], cfg["bind_password"])
                if bound:
                    return conn, host
                last = "compte de lecture refusé"
            except (LDAPException, OSError) as exc:
                last = "certificat du serveur refusé" if "certificate" in str(exc).lower() else "connexion impossible"
        raise accounts.AccountError(f"Annuaire : {last}", "directory")

    def find(self, cfg: dict, conn, user: str, attribute: str) -> dict | None:
        """{"dn", "name", "email", "groups"} de l'unique compte qui porte cet identifiant, sinon None."""
        import ldap3
        from ldap3.utils.conv import escape_filter_chars
        wanted = [attribute, "displayName", "cn", "mail", "memberOf"]
        conn.search(cfg["base_dn"], f"({attribute}={escape_filter_chars(user)})", ldap3.SUBTREE, attributes=wanted if cfg["kind"] == "ad" else [*wanted[:-1], "memberOf"], size_limit=2, time_limit=8)
        found = [e for e in conn.response or [] if e.get("type") == "searchResEntry"]
        if len(found) != 1:
            return None
        dn = found[0]["dn"]

        def first(name):
            value = next((v for k, v in found[0]["attributes"].items() if k.lower() == name.lower()), "")
            return str(value[0] if isinstance(value, list) and value else value or "")
        groups = next((v for k, v in found[0]["attributes"].items() if k.lower() == "memberof"), []) or []
        names = {g.lower() for g in ([groups] if isinstance(groups, str) else groups)}
        safe = escape_filter_chars(dn)
        member = f"(member:{NESTED}:={safe})" if cfg["kind"] == "ad" else f"(|(member={safe})(uniqueMember={safe}))"
        conn.search(cfg["base_dn"], f"(&{cfg.get('group_filter') or '(objectClass=*)'}{member})", ldap3.SUBTREE, attributes=["cn"], size_limit=MAX_GROUPS, time_limit=8)
        for e in conn.response or []:
            if e.get("type") == "searchResEntry":
                names.add(e["dn"].lower())
                names.update(str(v).lower() for v in (e["attributes"].get("cn") or []))
        # Un groupe se désigne par son nom complet (DN) ou par son nom court (CN).
        names |= {m.group(1).lower() for n in list(names) if (m := re.match(r"cn=((?:\\.|[^,\\])+),", n, re.I))}
        return {"dn": dn, "name": first("displayName") or first("cn"), "email": first("mail"), "groups": names}

    @staticmethod
    def role_of(access: dict, groups: set) -> str:
        return next((m["role"] for m in access["mapping"] if m["group"].lower() in groups), "")

    def login(self, access: dict, user: str, password: str) -> dict | None:
        """Vérifie le mot de passe par une vraie connexion à l'annuaire. {"role", "name", "email"}, ou None s'il est refusé."""
        if not access.get("enabled") or not password:           # un mot de passe vide réussirait en « connexion anonyme »
            return None
        reason = self.stale(access)
        if reason:
            print(f"Connexion par annuaire suspendue : {reason}", file=sys.stderr)
            return None
        from ldap3.core.exceptions import LDAPException
        cfg = self.settings()
        try:
            conn, host = self._open(cfg)
            try:
                found = self.find(cfg, conn, user, access["attribute"])
            finally:
                conn.unbind()
            if found is None:
                return None
            own, accepted = self._connect(cfg, host, found["dn"], password)
            own.unbind()
        except (LDAPException, OSError) as exc:
            raise accounts.AccountError(f"L'annuaire ne répond pas ({type(exc).__name__}). Un compte local fonctionne toujours.", "directory") from None
        return {"role": self.role_of(access, found["groups"]), "name": found["name"], "email": found["email"]} if accepted else None

    def lookup(self, access: dict, user: str) -> dict:
        """Essai sans mot de passe : quel rôle aurait ce compte ?"""
        from ldap3.core.exceptions import LDAPException
        cfg = self.settings()
        try:
            conn, _ = self._open(cfg)
            try:
                found = self.find(cfg, conn, user, access["attribute"])
            finally:
                conn.unbind()
        except (LDAPException, OSError) as exc:
            raise accounts.AccountError(f"L'annuaire ne répond pas ({type(exc).__name__})", "directory") from None
        if found is None:
            return {"found": False}
        return {"found": True, "dn": found["dn"], "name": found["name"], "role": self.role_of(access, found["groups"]), "groups": sorted(g for g in found["groups"] if "=" not in g)[:30]}
