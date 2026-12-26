#!/usr/bin/env python3
"""Envoi des messages que les filtres Sieve produisent (réponse d'absence, redirection, refus). Lancé par Dovecot (sendmail_path) :

  spambuntu-sieve-send --account=jean@exemple.fr -i -f EXPÉDITEUR -- DESTINATAIRE      message sur l'entrée standard

Un filtre choisit librement l'expéditeur de sa réponse (« vacation :from »), et le webmail laisse écrire ce réglage dans le script : sans contrôle,
chacun répondrait au nom d'un autre et la passerelle signerait. Une réponse dont l'en-tête From n'est pas une adresse du compte est écartée et inscrite
au journal. Une redirection garde l'en-tête From du message reçu, mais part au nom du compte qui l'a demandée (enveloppe : sieve_redirect_envelope_from,
dans dovecot.conf). Bibliothèque standard uniquement.
"""
from __future__ import annotations

import os
import pwd
import re
import shutil
import subprocess
import sys
import syslog
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))        # « python3 -I » n'ajoute pas le dossier du script
import spambuntu_boxes_policy as policy  # noqa: E402

ALIASES = Path("/etc/postfix/spambuntu/virtual")
SENDMAIL = "/usr/sbin/sendmail"
MAX_HEAD = 256 * 1024
EX_USAGE, EX_TEMPFAIL = 64, 75


def read_head(stream) -> bytes:
    """En-têtes, ligne vide comprise ; MAX_HEAD octets au plus."""
    out, size = [], 0
    while size < MAX_HEAD:
        line = stream.readline(MAX_HEAD - size)
        out.append(line)
        size += len(line)
        if line in (b"", b"\n", b"\r\n"):
            break
    return b"".join(out)


def fields(head: bytes) -> list:
    """[(nom en minuscules, valeur)] dans l'ordre."""
    lines = re.sub(r"\n[ \t]", " ", head.decode("utf-8", "replace").replace("\r\n", "\n")).split("\n")
    return [(name.strip().lower(), value.strip()) for name, sep, value in (line.partition(":") for line in lines) if sep]


def addresses_of(account: str, path: Path = ALIASES) -> set:
    """Le compte et les alias qui mènent à lui."""
    found = {account}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            alias, _, targets = line.partition(" ")
            if account in [t.strip() for t in targets.split(",")]:
                found.add(alias)
    except (OSError, ValueError):
        pass                                        # table illisible : l'adresse du compte seulement
    return found


def refusal(head: bytes, account: str, own: set) -> str:
    """Motif de refus, « » si le message peut partir."""
    found = fields(head)
    # Dovecot écrit cet en-tête en deuxième ; plus loin, il peut venir du texte d'une réponse (« :mime »).
    if [name for name, _ in found[:2]] == ["x-sieve", "x-sieve-redirected-from"]:
        return ""
    senders = [value for name, value in found if name == "from"]
    if len(senders) != 1 or len(senders[0]) > policy.MAX_FROM:
        return "en-tête From absent ou répété"
    if any(name == "sender" for name, _ in found):
        return "en-tête Sender"
    if next((value for name, value in found if name == "auto-submitted"), "") == "auto-replied (rejected)":
        own = own | {f"postmaster@{account.rpartition('@')[2]}"}                # refus (« reject »), écrit par Dovecot
    shown = policy.visible_addresses(senders[0])
    return "" if shown and shown <= own else f"expéditeur {', '.join(sorted(shown - own))[:200]!r}"


def drop_root() -> None:
    """Dovecot lance ce programme avec l'identité réelle de root : le message d'un inconnu ne se lit pas ainsi."""
    if 0 in (os.getuid(), os.geteuid()):
        os.seteuid(0)
        user = pwd.getpwnam("vmail")
        os.setgroups([])
        os.setresgid(user.pw_gid, user.pw_gid, user.pw_gid)
        os.setresuid(user.pw_uid, user.pw_uid, user.pw_uid)


def main(argv=None, stdin=None, popen=subprocess.Popen, log=lambda text: syslog.syslog(syslog.LOG_WARNING, text)) -> int:
    argv = sys.argv[1:] if argv is None else argv
    account = argv[0].partition("=")[2].lower() if argv and argv[0].startswith("--account=") else ""
    if not policy.ADDRESS_RE.fullmatch(account):
        return EX_USAGE
    stdin = stdin or sys.stdin.buffer
    head = read_head(stdin)
    if reason := refusal(head, account, addresses_of(account)):
        log(f"Réponse automatique de {account} écartée : {reason}")
        return 0                                    # un échec ferait réessayer, ou perdre le message reçu
    process = popen([SENDMAIL, *argv[1:]], stdin=subprocess.PIPE)
    try:
        process.stdin.write(head)
        shutil.copyfileobj(stdin, process.stdin)
        process.stdin.close()
    except BrokenPipeError:
        pass                                        # le code de sortie le dira
    return process.wait() or 0


if __name__ == "__main__":
    try:
        drop_root()
        syslog.openlog("spambuntu-sieve", 0, syslog.LOG_MAIL)
        sys.exit(main())
    except (OSError, KeyError) as exc:
        print(f"envoi impossible ({type(exc).__name__})", file=sys.stderr)
        sys.exit(EX_TEMPFAIL)
