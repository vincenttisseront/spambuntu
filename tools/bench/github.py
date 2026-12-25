#!/usr/bin/env python3
"""Donne au banc NOM un GitHub simulé, rempli depuis un vrai dépôt git (sur l'hôte, en root).

  tools/bench/github.py NOM --branche feat/x [--branche …]   branches proposées par « Suivre le dépôt »
  tools/bench/github.py NOM --release ARCHIVE.tar.gz         release signée (ARCHIVE.tar.gz.sig à côté)
  tools/bench/github.py - --racine DIR --branche …           dans un système arrêté (disque d'une machine virtuelle)
Chaque appel complète ce qui est déjà servi."""
import argparse, json, os, shutil, subprocess
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("nom")
ap.add_argument("--racine", type=Path)
ap.add_argument("--depot", type=Path, default=Path(__file__).resolve().parents[2])
ap.add_argument("--branche", action="append", default=[])
ap.add_argument("--release", action="append", default=[], type=Path)
a = ap.parse_args()
root = a.racine or Path(f"/proc/{(Path(os.environ.get('BENCH_BASE', '/srv/bench')) / 'run' / a.nom / 'pid').read_text().strip()}/root")
out = root / "bench/github"
out.mkdir(exist_ok=True)
index = json.loads((out / "depot.json").read_text()) if (out / "depot.json").exists() else {"branches": {}, "releases": []}


def git(*args, raw=False):
    r = subprocess.run(["git", "-C", str(a.depot), *args], check=True, capture_output=True).stdout
    return r if raw else r.decode().strip()


for branch in a.branche:
    commits = []
    for line in git("log", "--first-parent", "-50", "--format=%H%x1f%cI%x1f%an%x1f%s", branch).splitlines():
        sha, date, author, title = line.split("\x1f")
        commits.append({"sha": sha, "commit": {"message": title, "committer": {"date": date}, "author": {"name": author}}})
    sha = commits[0]["sha"]
    (out / f"{sha}.version").write_bytes(git("show", f"{sha}:VERSION", raw=True))
    (out / f"{sha}.tar.gz").write_bytes(git("archive", "--format=tar.gz", f"--prefix=depot-{sha[:7]}/", sha, raw=True))
    index["branches"][branch] = commits
for archive in a.release:
    version, assets = archive.name[len("spambuntu-"):-len(".tar.gz")], []
    for f in (archive, Path(f"{archive}.sig")):
        shutil.copy(f, out / f.name)
        assets.append({"name": f.name, "state": "uploaded", "size": f.stat().st_size, "url": f"http://127.0.0.1:8099/{f.name}"})
    index["releases"].insert(0, {"tag_name": f"v{version}", "name": version, "body": "Version d'essai", "draft": False, "prerelease": "-" in version,
                                 "published_at": "2026-12-25T00:00:00Z", "html_url": "http://127.0.0.1/", "assets": assets})
(out / "depot.json").write_text(json.dumps(index))
conf = root / "etc/spambuntu/update.conf"
if "127.0.0.1:8099" not in conf.read_text():
    conf.write_text(conf.read_text().rstrip("\n") + "\napi_base = http://127.0.0.1:8099\n")
    shutil.copy(Path(__file__).with_name("fakegithub.py"), root / "bench/")
    a.racine or subprocess.run([str(Path(__file__).with_name("bench.sh")), "exec", a.nom, "sh", "-c", "setsid python3 /bench/fakegithub.py > /bench/fakegithub.out 2>&1 < /dev/null &"], check=True)
