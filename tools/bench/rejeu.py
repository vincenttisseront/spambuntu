#!/usr/bin/python3
"""Le rejeu d'une règle (threats/spambuntu_replay.py) décide-t-il comme Rspamd ? À lancer dans un banc qui a reçu du courrier.

  tools/bench/bench.sh exec NOM python3 /bench/rejeu.py

Rejoue toute la liste de règles sur les messages conservés et compare à la règle que Rspamd a réellement appliquée. Une règle qui porte
sur des données non conservées est mise de côté. À lancer sans avoir changé les règles depuis la réception. Code de sortie : écarts."""
import collections, sys

ROOT = "/opt/spambuntu/current/"
sys.path[:0] = [ROOT + d for d in ("threats", "mail", "common", "config")]
import spambuntu_lists as lists
import spambuntu_mail as mail
import spambuntu_replay as replay
from spambuntu_threats_store import Store

store = Store()
store.sync(wait=5)
cfg = mail.load_config()
blind = {r["id"] for r in cfg["rules"] if replay.limits(r)["unknown"]}
rules = [replay.Compiled(r) for r in cfg["rules"] if r["enabled"] and not r.get("observe") and r["disposition"] != "continue" and r["id"] not in blind]
shared = {"named": lists.render(cfg["lists"])["named"], "groups": {}, "lists": cfg["lists"], "thresholds": cfg["thresholds"]}
seen = collections.Counter()
for row in store.all("SELECT * FROM messages WHERE rule<>''"):
    if row["rule"] not in blind and row["rule"] in {r["id"] for r in cfg["rules"]}:
        found = replay._next(rules, replay.Facts(row, {store._names[int(i.split(":")[0])]: True for i in row["symbols"].split()}, shared))
        seen[row["rule"], found["id"] if found else "?"] += 1
for (real, again), n in sorted(seen.items()):
    print(f"{'OK    ' if real == again else 'ÉCHEC '} {n:5} message(s)   Rspamd : {real:24} rejeu : {again}")
bad = sum(n for (real, again), n in seen.items() if real != again)
print(f"\n{sum(seen.values())} message(s), {bad} écart(s)" + (f" ; règles mises de côté : {', '.join(sorted(blind))}" if blind else ""))
sys.exit(min(bad, 100))
