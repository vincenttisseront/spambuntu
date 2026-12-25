#!/usr/bin/env python3
"""Publie une version signée sur GitHub sans GitHub Actions : construit l'archive, la signe avec la clé locale, crée la release.
Les appliances la détectent ensuite dans leur console, page « Mises à jour ». Sous Windows, passez par tools/publier.ps1.

  GITHUB_TOKEN=... tools/publier.py --key ~/.spambuntu-signing/update-signing-key.pem
  tools/publier.py --key ... --essai          construit et signe, sans rien envoyer

La version est celle du fichier VERSION ; ses notes, la section du même numéro dans CHANGELOG.md. La release est créée en brouillon,
remplie, puis publiée d'un coup : une appliance ne voit jamais une version incomplète."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "appliance" / "updater"))
import spambuntu_update as upd  # noqa: E402

PUBKEY = ROOT / "appliance" / "etc" / "update-pubkey.pem"


def stop(message):
    sys.exit(f"Erreur : {message}")


def notes_of(version: str) -> str:
    """Section du CHANGELOG de cette version ; pour une préversion sans section, celle de la version qu'elle prépare."""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    for wanted in (version, version.split("-")[0]):
        found = re.search(rf"(?ms)^## \[{re.escape(wanted)}\][^\n]*\n(.*?)(?=^## \[|\Z)", text)
        if found and found.group(1).strip():
            return found.group(1).strip()
    stop(f"ajoutez une section « ## [{version}] » dans CHANGELOG.md : la console l'affiche avant l'installation")


def openssl(*args) -> str:
    r = subprocess.run(["openssl", *map(str, args)], capture_output=True, text=True)
    if r.returncode:
        stop(f"openssl {args[0]} : {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout


def build(key: Path, out: Path) -> list:
    """Archive, signature et sommes, vérifiées avec la clé publique que les appliances ont déjà."""
    version = (ROOT / "VERSION").read_text().strip()
    r = subprocess.run(["bash", str(ROOT / "tools" / "build-bundle.sh"), str(out)], capture_output=True, text=True, cwd=ROOT)
    if r.returncode:
        stop(r.stderr.strip() or "construction impossible")
    bundle = out / f"spambuntu-{version}.tar.gz"
    sig = out / f"{bundle.name}.sig"
    openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", bundle, "-out", sig)
    try:
        upd.verify_signature(upd.Config(pubkey=PUBKEY), bundle, sig)
    except upd.UpdateError:
        stop(f"cette clé ne correspond pas à {PUBKEY.relative_to(ROOT)} : aucune appliance n'accepterait la version")
    sums = out / "SHA256SUMS"
    sums.write_text(f"{hashlib.sha256(bundle.read_bytes()).hexdigest()}  {bundle.name}\n")
    return [bundle, sig, sums]


class GitHub:
    def __init__(self, repo: str, token: str, api: str):
        self.base, self.token = f"{api.rstrip('/')}/repos/{repo}", token
        self.trusted = {urllib.parse.urlsplit(api)[:2], ("https", "uploads.github.com")}      # seules destinations du jeton

    def call(self, method: str, url: str, body=None, kind="application/json", missing_ok=False):
        url = self.base + url if url.startswith("/") else url
        if urllib.parse.urlsplit(url)[:2] not in self.trusted:
            stop("GitHub a donné une adresse d'envoi inattendue : rien n'a été publié")
        data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json", "User-Agent": "spambuntu-publier", **({"Content-Type": kind} if data else {})})
        try:
            with upd._opener_for(url).open(req, timeout=300) as r:                # retire le jeton si une redirection change d'hôte
                return json.loads(r.read() or b"null")
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and missing_ok:
                return None
            detail = exc.read().decode("utf-8", "replace")[:300]
            hint = " (le jeton doit pouvoir écrire dans le dépôt)" if exc.code in (401, 403, 404) else ""
            stop(f"GitHub répond {exc.code} à {method} {urllib.parse.urlsplit(url).path}{hint} : {detail}")
        except (urllib.error.URLError, OSError) as exc:
            stop(f"GitHub injoignable : {getattr(exc, 'reason', exc)}")


def publish(gh: GitHub, version: str, commit: str, notes: str, files: list) -> str:
    tag = f"v{version}"
    if gh.call("GET", f"/commits/{commit}", missing_ok=True) is None:
        stop(f"le commit {commit[:7]} n'est pas sur GitHub : poussez d'abord votre branche")
    for old in gh.call("GET", "/releases?per_page=100"):
        if old["tag_name"] == tag:
            if not old["draft"]:
                stop(f"la version {version} est déjà publiée : changez le fichier VERSION")
            gh.call("DELETE", f"/releases/{old['id']}")             # brouillon d'un envoi interrompu
    if gh.call("GET", f"/git/ref/tags/{tag}", missing_ok=True) is not None:
        stop(f"le tag {tag} existe déjà : changez le fichier VERSION")
    draft = gh.call("POST", "/releases", {"tag_name": tag, "target_commitish": commit, "name": f"Spambuntu {version}", "body": notes, "draft": True, "prerelease": "-" in version})
    upload = draft["upload_url"].split("{")[0]
    for path in files:
        print(f"Envoi de {path.name} ({path.stat().st_size // 1024 + 1} Ko)")
        sent = gh.call("POST", f"{upload}?name={urllib.parse.quote(path.name)}", path.read_bytes(), "application/octet-stream")
        if sent["size"] != path.stat().st_size:
            stop(f"{path.name} est arrivé incomplet : relancez la publication")
    return gh.call("PATCH", f"/releases/{draft['id']}", {"draft": False})["html_url"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key", type=Path, required=True, help="clé privée de signature (tools/gen-signing-key.sh)")
    ap.add_argument("--repo", default=upd.Config.repo)
    ap.add_argument("--api", default="https://api.github.com", help=argparse.SUPPRESS)
    ap.add_argument("--out", type=Path, help="garder l'archive et sa signature dans ce répertoire")
    ap.add_argument("--essai", action="store_true", help="construire et signer sans rien envoyer")
    a = ap.parse_args(argv)
    if not a.key.is_file():
        stop(f"clé de signature introuvable : {a.key}")
    version = (ROOT / "VERSION").read_text().strip()
    commit = os.environ.get("SPAMBUNTU_COMMIT") or subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=ROOT).stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        stop("commit inconnu : lancez ce script depuis le dépôt git")
    notes, token = notes_of(version), os.environ.get("GITHUB_TOKEN", "")
    if not a.essai and not token:
        stop("GITHUB_TOKEN absent")
    with tempfile.TemporaryDirectory(prefix="spambuntu-publier-") as tmp:
        out = a.out or Path(tmp)
        out.mkdir(parents=True, exist_ok=True)
        files = build(a.key, out)
        print(f"Version {version} construite et signée (commit {commit[:7]})")
        if a.essai:
            return 0
        print("Publiée : " + publish(GitHub(a.repo, token, a.api), version, commit, notes, files))
    print("Dans la console de l'appliance : Mises à jour, puis « Rechercher des mises à jour ».")
    return 0


if __name__ == "__main__":
    sys.exit(main())
