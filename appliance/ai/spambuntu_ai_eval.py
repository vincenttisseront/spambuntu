"""Évaluation locale des modèles : des messages fictifs étiquetés (français et anglais) sont soumis au serveur, exactement
comme un vrai message (anonymisation, consignes, validation stricte), et les réponses comparées aux étiquettes.

Le calcul est fait en arrière-plan (spambuntu-ai-evaluate.service). Résultat : /var/lib/spambuntu/ai/evaluation.json, avec
les dix dernières évaluations. Ces appels ne passent pas par le budget horaire : ils sont demandés par l'administrateur.
"""
from __future__ import annotations

import email.message
import json
import os
import statistics
import time
from pathlib import Path

import spambuntu_ai as ai

DATASET = Path(__file__).resolve().parent / "evaluation" / "messages.json"
RESULT = "evaluation.json"
KEEP = 10
MAX_ERRORS = 5                              # échecs de suite avant d'abandonner un modèle


def dataset(path: Path = DATASET) -> list:
    items = json.loads(path.read_text(encoding="utf-8"))["messages"]
    for item in items:
        if item["expected"] not in ai.CATEGORIES:
            raise ai.AIError(f"Étiquette inconnue : {item['id']}")
    return items


def to_message(item: dict) -> bytes:
    msg = email.message.EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = item["from"], "Destinataire <destinataire@organisation.example>", item["subject"]
    msg["Message-ID"] = f"<{item['id']}@evaluation.example>"
    msg.set_content(item["text"])
    if item.get("attachment"):
        msg.add_attachment(b"contenu fictif", maintype="application", subtype="octet-stream", filename=item["attachment"])
    return bytes(msg)


def judge(cfg: dict, token: str, model: str, items: list, chat=None, progress=None, corrections=()) -> dict:
    """Soumet chaque message à UN modèle. Renvoie les mesures et le détail par message."""
    rows, latencies, streak = [], [], 0
    alone = {**cfg, "mode": "shadow", "model_fast": model, "model_deep": "", "exclude_domains": [], "exclude_addresses": [], "exclude_groups": [], "exclude_words": []}
    for i, item in enumerate(items):
        raw, started = to_message(item), time.time()
        parts = ai.extract(raw, cfg["max_chars"])
        redactor = ai.redactor_for(parts, cfg["internal_domains"])
        safe = {k: redactor.redact(parts[k]) for k in ("text", "from", "reply_to", "subject", "hidden")}
        safe["attachments"] = [redactor.redact(a) for a in parts["attachments"]]
        messages, _ = ai.build_messages(safe, [], None, facts=item.get("facts", []), examples=corrections)
        row = {"id": item["id"], "lang": item["lang"], "expected": item["expected"], "subject": item["subject"]}
        try:
            verdict = ai.parse_verdict((chat or ai.ollama_chat)(alone, token, model, messages))
            latencies.append(time.time() - started)
            row.update(got=verdict["category"], confidence=verdict["confidence"], summary=verdict["summary"])
            streak = 0
        except ai.AIError as exc:
            row.update(got="", error=str(exc)[:120])
            streak += 1
        rows.append(row)
        if progress:
            progress(i + 1)
        if streak >= MAX_ERRORS:
            break
    return {"model": model, **score(rows), "latency_ms": int(statistics.median(latencies) * 1000) if latencies else 0,
            "latency_max_ms": int(max(latencies) * 1000) if latencies else 0, "aborted": len(rows) < len(items), "rows": rows}


def score(rows: list) -> dict:
    """Mesures : dangers reconnus, fausses alertes, famille et catégorie exactes, réponses inexploitables."""
    risky = lambda c: ai.CATEGORY_WEIGHT.get(c, 0) >= 0.6                      # noqa: E731
    answered = [r for r in rows if r["got"]]
    dangers, safe = [r for r in rows if risky(r["expected"])], [r for r in answered if not risky(r["expected"])]
    by_category: dict = {}
    for r in rows:
        entry = by_category.setdefault(r["expected"], {"total": 0, "exact": 0, "family": 0, "detected": 0})
        entry["total"] += 1
        entry["exact"] += r["got"] == r["expected"]
        entry["family"] += bool(r["got"]) and ai.FAMILY[r["got"]] == ai.FAMILY[r["expected"]]
        entry["detected"] += risky(r["got"])
    return {"total": len(rows), "invalid": len(rows) - len(answered), "dangers": len(dangers), "detected": sum(risky(r["got"]) for r in dangers),
            "safe": len(safe), "false_alarms": sum(risky(r["got"]) for r in safe),
            "family": sum(ai.FAMILY[r["got"]] == ai.FAMILY[r["expected"]] for r in answered), "exact": sum(r["got"] == r["expected"] for r in answered),
            "by_category": by_category}


def stored(directory: Path | None = None) -> dict:
    data = ai._read_json(Path(directory or ai.STATE_DIR) / RESULT, {})
    return {"running": data.get("running"), "runs": data.get("runs", []), "count": len(dataset())}


def run_request(request: dict, cfg: dict, token: str, directory: Path | None = None, chat=None) -> dict:
    """Demande de la console : {"models": ["a", "b"]} (un ou deux modèles)."""
    models = request.get("models")
    if not isinstance(models, list) or not 1 <= len(models) <= 2 or not all(isinstance(m, str) and ai.MODEL_RE.fullmatch(m) for m in models):
        raise ai.AIError("Choisissez un ou deux modèles")
    models, items = list(dict.fromkeys(models)), dataset()
    path = Path(directory or ai.STATE_DIR) / RESULT
    runs = stored(directory)["runs"]
    started = int(time.time())

    def save(running=None, new=None):
        text = json.dumps({"running": running, "runs": ([new] if new else []) + runs[:KEEP - bool(new)]}, ensure_ascii=False)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, path)
    results = []
    for index, model in enumerate(models):
        step = lambda done, base=index * len(items): save(
            {"at": started, "model": model, "done": base + done, "total": len(models) * len(items), "beat": int(time.time())}
        )  # noqa: B023,E731
        step(0)
        results.append(judge(cfg, token, model, items, chat, step))
    run = {"at": started, "seconds": int(time.time()) - started, "results": results}
    save(None, run)
    return run
