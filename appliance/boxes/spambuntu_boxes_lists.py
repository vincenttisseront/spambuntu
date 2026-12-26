#!/usr/bin/env python3
"""Distribution d'un message à une liste de diffusion (nœud Boîtes). Lancé par Postfix (service « spambuntu-list » de master.cf), compte
« spambuntu-partage », message sur l'entrée standard :

  spambuntu-list --recipient=liste@exemple.fr --login=compte-authentifié --sender=expéditeur

Le droit d'écrire, déjà contrôlé pendant la session SMTP, l'est de nouveau ici, sur l'adresse finale : un alias ou une adresse écrite autrement n'y
échappe pas. Le message repart sans expéditeur d'enveloppe : une boîte pleine ne renvoie donc aucun avis, ni à un inconnu dont l'adresse a été usurpée,
ni avec la liste des membres. Les membres sont tous sur ce nœud : une liste ne relaie rien vers l'extérieur.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))        # « python3 -I » n'ajoute pas le dossier du script
import spambuntu_boxes_policy as policy  # noqa: E402

EX_NOUSER, EX_TEMPFAIL, EX_NOPERM = 67, 75, 77
MAX_HEADERS = 1024 * 1024
MARK = "X-Spambuntu-List"
# Refaits ici : ceux d'une autre liste tromperaient les filtres des membres.
REMOVED = ("list-id", "list-post", "precedence", "return-path")


def split_headers(data: bytes) -> tuple:
    """([lignes d'en-tête, repli compris], reste du message avec sa ligne vide)."""
    end = re.search(rb"\r?\n(?=\r?\n)", data[:MAX_HEADERS])
    head, rest = (data[:end.end()], data[end.end():]) if end else (data, b"")
    if head[:1] in (b"\r", b"\n"):
        head, rest = b"", data
    return re.findall(rb"[^\n]*\n(?:[ \t][^\n]*\n)*", head if head.endswith(b"\n") or not head else head + b"\n"), rest


def prepare(data: bytes, address: str) -> tuple:
    """(message à distribuer ou None, raison)."""
    headers, rest = split_headers(data)
    named = [(line.partition(b":")[0].strip().lower().decode("ascii", "replace"), line) for line in headers]
    values = {name: line.partition(b":")[2].strip().lower() for name, line in reversed(named)}
    if any(name == MARK.lower() for name, _ in named):
        return None, "déjà distribué par une liste (boucle)"
    if values.get("auto-submitted", b"").startswith(b"auto-replied"):
        return None, "réponse automatique"
    local, _, domain = address.partition("@")
    added = (f"{MARK}: {address}\nList-Id: <{local}.{domain}>\nList-Post: <mailto:{address}>\nPrecedence: list\n").encode("ascii")
    if headers and headers[0].endswith(b"\r\n"):
        added = added.replace(b"\n", b"\r\n")
    return b"".join([*(line for name, line in named if name not in REMOVED and not line.startswith(b"From ")), added, rest]), ""


def distribute(address: str, login: str, sender: str, data: bytes, rules: policy.Policy, run=subprocess.run) -> tuple:
    """(code de sortie pour Postfix, texte)."""
    address = policy.plain(address)
    if not rules.is_list(address):
        return EX_NOUSER, "liste inconnue"
    if not rules.may_post(address, login, sender):
        # Sans authentification, l'expéditeur n'est pas prouvé : lui répondre serait écrire à un inconnu.
        return (EX_NOPERM, "Vous n'avez pas le droit d'écrire à cette liste") if login else (0, "écarté : expéditeur extérieur non autorisé")
    message, reason = prepare(data, address)
    if message is None:
        return 0, f"écarté : {reason}"
    members = rules.data["lists"][address]["members"]
    if not members:
        return 0, "liste sans membre"
    if not all(policy.ADDRESS_RE.fullmatch(m) for m in members):
        return EX_TEMPFAIL, "membres illisibles"
    done = run(["/usr/sbin/sendmail", "-G", "-i", "-f", "", "--", *members], input=message, capture_output=True, timeout=300, check=False)
    if done.returncode != 0:
        return EX_TEMPFAIL, f"remise différée (code {done.returncode})"
    return 0, f"distribué à {len(members)} membre(s)"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="spambuntu-list")
    for name in ("recipient", "login", "sender"):
        ap.add_argument(f"--{name}", default="")
    args = ap.parse_args(argv)
    try:
        rules = policy.Policy(policy.Store().read())
        code, text = distribute(args.recipient, args.login, args.sender, sys.stdin.buffer.read(), rules)
    except (policy.PolicyError, OSError, subprocess.SubprocessError, KeyError) as exc:
        code, text = EX_TEMPFAIL, f"liste indisponible ({type(exc).__name__})"
    print(text)                                 # repris par Postfix dans son journal, et dans l'avis envoyé à un expéditeur authentifié
    return code


if __name__ == "__main__":
    sys.exit(main())
