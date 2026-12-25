"""File « hold » factice : répertoire de messages et commandes Postfix (postcat, postsuper, postqueue) assez fidèles pour les tests."""
import json
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import spambuntu_config as config
import spambuntu_quarantine as quarantine
import spambuntu_users as users

NOW = 1_800_000_000


def eml(sender="Pub <pub@shop.test>", subject="Promo", score=9.0, symbols=("BULK_HEADER(2.00)[]", "R_SPF_ALLOW(-0.20)[+ip4]"), folder="spam", access="user", rule="inbound_spam", body="Bonjour", extra=""):
    result = f"default: False [{score:.2f} / 15.00]" if score is not None else ""
    if folder:
        symbols = (*symbols, f"SPAMBUNTU_RULE(0.00)[{rule}, {folder}, {access}, spam:60]")
    head = f"X-Spamd-Result: {result};\n\t" + ";\n\t".join(symbols) + "\n" if result else ""
    return (f"{head}{extra}From: {sender}\nTo: marie@exemple.fr\nSubject: {subject}\nMessage-ID: <m1@shop.test>\n"
            f"Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{body}\n").encode()


class Spool:
    def __init__(self, root: Path):
        self.hold, self.meta = root / "hold", {}
        self.hold.mkdir(parents=True)
        self.calls, self.released, self.copies, self.queued = [], [], [], set()

    def add(self, qid, raw=None, rcpts=("marie@exemple.fr",), sender="pub@shop.test", arrived=NOW - 3600, size=None, **kw):
        raw = raw if raw is not None else eml(**kw)
        (self.hold / qid).write_bytes(raw)
        self.meta[qid] = {"sender": sender, "rcpts": list(rcpts), "arrived": arrived, "size": size or len(raw)}
        return qid

    def ids(self):
        return sorted(p.name for p in self.hold.iterdir())

    def _envelope(self, qid):
        m = self.meta[qid]
        lines = [f"*** ENVELOPE RECORDS hold/{qid} ***", f"message_size: {m['size']:16} 300 {len(m['rcpts'])} 0 {m['size']} 0",
                 "message_arrival_time: " + time.strftime("%a %b %d %H:%M:%S %Y", time.localtime(m["arrived"])), "create_time: x", "named_attribute: log_helo_name=recipient: faux@exemple.fr",
                 f"sender: {m['sender']}", *(f"recipient: {r}" for r in m["rcpts"]), "*** MESSAGE CONTENTS hold/" + qid + " ***"]
        return "\n".join(lines).encode() + b"\n"

    def __call__(self, cmd, data=None):
        self.calls.append(cmd)
        done = lambda code=0, out=b"": subprocess.CompletedProcess(cmd, code, out, b"")  # noqa: E731
        if cmd[0] == "postcat":
            out = b""
            for qid in cmd[2:]:
                path = self.hold / qid
                if not path.exists():
                    return done(1, out)
                head, _, body = path.read_bytes().partition(b"\n\n")
                out += {"-qeh": self._envelope(qid) + head + b"\n*** HEADER EXTRACTED hold/" + qid.encode() + b" ***\n", "-qh": head + b"\n", "-qb": b"\n" + body,
                        "-qhb": head + b"\n\n" + body}[cmd[1]]
            return done(0, out)
        if cmd[0] == "postsuper":
            ids = data.decode().split() if cmd[2] == "-" else [cmd[2]]
            for qid in ids:
                if cmd[1] == "-h" and qid in self.queued:
                    self.queued.discard(qid)
                    self.add(qid, folder="")
                elif cmd[1] != "-h":
                    (self.hold / qid).unlink(missing_ok=True)
                    if cmd[1] == "-H":
                        self.released.append(qid)
            return done()
        return done()

    def inject(self, sender, rcpts, data, *_, **__):
        self.copies.append((sender, list(rcpts), data))

    def index(self, path):
        return quarantine.open_index(path, self.hold, run=self)


def settings(domains=("exemple.fr",), digest=None, portal=None, retention=None, mail=None):
    """Réglages complets, tels que `users.load_settings` les rend."""
    cfg = users.mailcfg.validate({"domains": [{"name": d, "relay": "10.0.0.1:25"} for d in domains], "hostname": "gw.exemple.fr", **(mail or {})})
    section = config.get("digest")
    return SimpleNamespace(mail=cfg, domains=set(domains), digest=section.validate({"enabled": True, **(digest or {})}),
                           portal=config.get("portal").validate({"public_url": "https://q.exemple.fr:8445", **(portal or {})}),
                           quarantine=config.get("quarantine").validate(retention or {}))


def people(users_=None, groups=None):
    return users.People({"users": users_ or {}, "groups": groups or {}})


def dump(value):
    return json.dumps(value, ensure_ascii=False)
