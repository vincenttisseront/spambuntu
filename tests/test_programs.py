"""Chaque programme installé trouve ses modules, lancé comme sur l'appliance : `python3 -I`, sans répertoire courant."""
import re
import subprocess
import sys

import pytest

from conftest import ROOT

APPLIANCE = ROOT / "appliance"
WRAPPED = {m.group(1) for f in (APPLIANCE / "manifest.d").glob("*.conf") for m in re.finditer(r"^wrapper \S+ (\S+\.py)", f.read_text(encoding="utf-8"), re.M)}
SERVICES = {m.group(1) for f in (APPLIANCE / "systemd").glob("*.service") for m in re.finditer(r"python3 -I /opt/spambuntu/current/(\S+\.py)", f.read_text(encoding="utf-8"))}


@pytest.mark.parametrize("program", sorted(WRAPPED | SERVICES))
def test_program_finds_its_modules(program):
    code = "import runpy, sys; sys.argv = ['essai']; runpy.run_path(sys.argv.pop() and %r, run_name='essai')" % str(APPLIANCE / program)
    res = subprocess.run([sys.executable, "-I", "-c", code], cwd="/", capture_output=True, text=True, timeout=60, check=False)
    assert "No module named 'spambuntu" not in res.stderr, res.stderr[-400:]
