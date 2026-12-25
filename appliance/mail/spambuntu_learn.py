"""Apprentissage à partir de messages déposés dans la console : filtre bayésien et, si elles sont actives, empreintes locales.

Les messages vont au contrôleur local de Rspamd (127.0.0.1:11334, réservé aux processus de l'appliance). Rien n'est écrit sur disque."""
from __future__ import annotations

import http.client
import json
import re

HOST, PORT, TIMEOUT = "127.0.0.1", 11334, 30
MAX_MESSAGES, MAX_MESSAGE, MAX_TOTAL = 200, 10 * 1024 * 1024, 50 * 1024 * 1024
FLAGS = {"spam": "11", "ham": "13"}                      # empreintes locales : section « reputation »


class LearnError(Exception):
    """Dépôt refusé (message destiné à l'administrateur)."""


def split(data: bytes) -> list:
    """Messages d'un fichier .eml ou .mbox."""
    data = data.replace(b"\r\n", b"\n")
    if data.startswith(b"\xd0\xcf\x11\xe0"):
        raise LearnError("Le format .msg d'Outlook n'est pas lu : enregistrez le message au format .eml")
    if data.startswith(b"From "):
        parts = re.split(rb"(?:^|\n\n)From [^\n]*\n", data)
        found = [re.sub(rb"(?m)^>(>*From )", rb"\1", p) for p in parts if p.strip()]
    else:
        found = [data]
    for message in found:
        head = message.split(b"\n\n", 1)[0]
        if len(message) > MAX_MESSAGE or not re.search(rb"(?mi)^(from|received|subject|message-id|date|to):", head):
            raise LearnError("Ce fichier n'est pas un message (.eml) ni une boîte (.mbox), ou il dépasse 10 Mo")
    return found


def _post(path: str, message: bytes, headers: dict) -> tuple:
    conn = http.client.HTTPConnection(HOST, PORT, timeout=TIMEOUT)
    try:
        conn.request("POST", path, body=message, headers=headers)
        response = conn.getresponse()
        body = response.read(65536)
    except (OSError, http.client.HTTPException):
        raise LearnError("Rspamd ne répond pas") from None
    finally:
        conn.close()
    try:
        data = json.loads(body)
    except ValueError:
        data = {}
    return bool(data.get("success")), str(data.get("error", ""))


def learn(messages: list, kind: str, fuzzy: bool = False, post=_post) -> dict:
    """{"learned", "known", "failed", "reason"} : appris, déjà connus, refusés par Rspamd (trop courts…)."""
    if kind not in FLAGS:
        raise LearnError("Indiquez s'il s'agit de spam ou de courrier légitime")
    if not messages:
        raise LearnError("Choisissez au moins un fichier")
    if len(messages) > MAX_MESSAGES or sum(map(len, messages)) > MAX_TOTAL:
        raise LearnError(f"{MAX_MESSAGES} messages et 50 Mo au plus par dépôt")
    out = {"learned": 0, "known": 0, "failed": 0, "reason": ""}
    for message in messages:
        ok, error = post(f"/learn{kind}", message, {"Learn-Type": "bulk"})
        if ok:
            out["learned"] += 1
        elif "already learned" in error:
            out["known"] += 1
        else:
            out["failed"] += 1
            out["reason"] = re.sub(r"<[^>]*>\s*", "", error)[:200]
        if fuzzy:
            post("/fuzzyadd", message, {"Flag": FLAGS[kind], "Weight": "20"})
    return out
