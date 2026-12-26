"""Annonce des connexions au service de surveillance du nœud Boîtes (boxes/spambuntu_boxes_guard.py).

Utilisé par le service de connexion et par les comptes de la console. Le service de surveillance ne décide jamais à lui seul d'ouvrir un
accès : absent ou muet, la connexion suit son cours sans lui (`allow` répond vrai), et rien n'attend plus d'une seconde.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import threading
import time
from pathlib import Path

PORT = 11351
CONFIG = Path("/etc/spambuntu-guard/config.json")
TIMEOUT, PAUSE = 1.0, 15            # après un échec, le service n'est pas rappelé pendant ce délai


class Sentinel:
    def __init__(self, enabled: bool, nonce: str = "", port: int = PORT):
        self.enabled, self.nonce, self.port = enabled, nonce, port
        self.down_until = 0.0
        self.lock = threading.Lock()

    def mark(self, login: str, password: str) -> str:
        """Même empreinte de 12 bits que la politique d'authentification de Dovecot (auth_policy_hash_*)."""
        digest = hashlib.sha256(f"{self.nonce}{login}\0{password}".encode("utf-8", "surrogatepass")).digest()
        return f"{int.from_bytes(digest[:2], 'big') >> 4:04x}"

    @property
    def healthy(self) -> bool:
        return self.enabled and time.monotonic() >= self.down_until

    def _call(self, method: str, path: str, body: dict | None = None):
        if not self.healthy:
            return None
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=TIMEOUT)
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None, {"Content-Type": "application/json"})
            answer = conn.getresponse()
            data = json.loads(answer.read(1024 * 1024))
            return data if answer.status == 200 and isinstance(data, dict) else None
        except (OSError, http.client.HTTPException, ValueError):
            with self.lock:
                self.down_until = time.monotonic() + PAUSE
            return None
        finally:
            conn.close()

    def allow(self, service: str, ip: str, login: str, password: str) -> bool:
        answer = self._call("POST", "/politique?command=allow", {"protocol": service, "remote": ip, "login": login, "pwhash": self.mark(login, password)})
        return answer is None or answer.get("status") != -1

    def tell(self, service: str, ip: str, login: str, ok: bool, password: str | None = None, method: str = "", rejected: bool = False, final: bool = True) -> None:
        """`final` faux : le mot de passe est bon, mais rien n'est encore ouvert."""
        self._call("POST", "/evenement", {"service": service, "remote": ip, "login": login, "success": ok, "method": method, "policy_reject": rejected, "final": final,
                                          "pwhash": self.mark(login, password) if password is not None else ""})

    def changed(self, kind: str, ip: str, login: str) -> None:
        """Second facteur modifié : la personne en est avertie par courriel."""
        self._call("POST", "/avis", {"kind": kind, "remote": ip, "login": login})

    def recent(self, login: str) -> list:
        answer = self._call("GET", "/journal?user=" + login)
        rows = answer.get("rows") if answer else None
        return rows if isinstance(rows, list) else []


def of_this_node() -> Sentinel:
    """Pour les programmes root : n'annonce rien sur une machine sans surveillance (passerelle, nœud non réglé)."""
    return Sentinel(CONFIG.is_file())
