"""Export des indicateurs d'une campagne : CSV, JSON et STIX 2.1 (bundle : identité, campagne, indicateurs, relations)."""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import time
import uuid

NAMESPACE = uuid.UUID("5d3f0c1e-6a0b-4d6e-9a37-3f0f5b6c1a40")          # identifiants stables d'un export à l'autre
KINDS = {"sender": "Adresse d'expédition", "domain": "Domaine expéditeur", "ip": "Adresse IP", "link": "Domaine de lien", "file": "Pièce jointe (SHA-256)", "url": "Lien"}
STIX_TYPES = {"malware": "malicious-activity", "phish": "malicious-activity", "impostor": "malicious-activity"}


def _when(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(ts))


def _quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def pattern(kind: str, value: str) -> str:
    """Motif STIX d'un indicateur ; "" s'il ne s'exprime pas proprement (valeur hostile ou mal formée)."""
    if re.search(r"[\x00-\x1f\x7f]", value) or not value:
        return ""
    if kind == "sender" and "@" in value:
        return f"[email-message:from_ref.value = {_quote(value)}]"
    if kind in ("domain", "link"):
        return f"[domain-name:value = {_quote(value)}]" if re.fullmatch(r"[\w.-]{3,253}", value) and not re.fullmatch(r"[\d.]+", value) else ""
    if kind == "ip":
        try:
            version = ipaddress.ip_address(value).version
        except ValueError:
            return ""
        return f"[ipv{version}-addr:value = {_quote(value)}]"
    if kind == "file" and re.fullmatch(r"[0-9a-f]{64}", value):
        return f"[file:hashes.'SHA-256' = {_quote(value)}]"
    if kind == "url":
        return f"[url:value = {_quote(re.sub(r'^hxxp', 'http', value, flags=re.I))}]"
    return ""


def bundle(campaign: dict, now: float | None = None) -> dict:
    stamp = _when(now or time.time())
    ident = lambda kind, name: f"{kind}--{uuid.uuid5(NAMESPACE, name)}"                # noqa: E731
    base = f"{campaign['id']}:{campaign['first']}"
    author = {"type": "identity", "spec_version": "2.1", "id": ident("identity", "spambuntu"), "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
              "name": "Spambuntu", "identity_class": "system"}
    common = {"spec_version": "2.1", "created_by_ref": author["id"], "created": _when(campaign["first"]), "modified": stamp}
    main = {
        "type": "campaign",
        "id": ident("campaign", base),
        **common,
        "name": campaign["subject"] or f"Campagne {campaign['id']}",
        "description": f"{campaign['threat_name']} : {campaign['n']} messages, {campaign['recipients']} destinataires.",
        "first_seen": _when(campaign["first"]),
        "last_seen": _when(max(campaign["last"], campaign["first"])),
    }
    objects = [author, main]
    for item in campaign["indicators"]:
        text = pattern(item["kind"], item["value"])
        if not text:
            continue
        key = f"{base}:{item['kind']}:{item['value']}"
        objects.append({"type": "indicator", "id": ident("indicator", key), **common, "name": f"{KINDS[item['kind']]} : {item['value'][:120]}",
                        "indicator_types": [STIX_TYPES.get(campaign["threat"], "anomalous-activity")], "pattern": text, "pattern_type": "stix", "valid_from": _when(campaign["first"])})
        objects.append({"type": "relationship", "id": ident("relationship", key), **common, "relationship_type": "indicates", "source_ref": objects[-1]["id"], "target_ref": main["id"]})
    return {"type": "bundle", "id": f"bundle--{uuid.uuid5(NAMESPACE, base + stamp)}", "objects": objects}


def safe_cell(value) -> str:
    """Un tableur n'exécutera pas une valeur venue d'un message comme une formule."""
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(header: list, lines) -> str:
    out = io.StringIO()
    writer = csv.writer(out, delimiter=";")
    writer.writerow(header)
    writer.writerows([safe_cell(c) for c in line] for line in lines)
    return "\ufeff" + out.getvalue()


def export(campaign: dict, kind: str) -> dict:
    name = f"campagne-{campaign['id']}"
    if kind == "csv":
        return {
            "filename": name + ".csv",
            "mime": "text/csv; charset=utf-8",
            "content": to_csv(["type", "valeur", "messages"], ([KINDS[i["kind"]], i["value"], i["count"]] for i in campaign["indicators"])),
        }
    if kind == "stix":
        return {"filename": name + ".stix.json", "mime": "application/stix+json;version=2.1", "content": json.dumps(bundle(campaign), indent=2, ensure_ascii=False)}
    keep = ("id", "subject", "threat", "threat_name", "first", "last", "n", "recipients", "senders", "fates", "indicators")
    return {"filename": name + ".json", "mime": "application/json", "content": json.dumps({k: campaign[k] for k in keep}, indent=2, ensure_ascii=False)}
