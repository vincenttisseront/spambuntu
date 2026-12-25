"""Modules Lua dans un Rspamd simulé (tests/lua/modules_test.lua) : bornes des demandes, budget de temps."""
import shutil
import subprocess

import pytest

from conftest import ROOT

LUA = shutil.which("lua5.1") or shutil.which("luajit")


@pytest.mark.skipif(not LUA, reason="lua5.1 absent")
def test_modules():
    res = subprocess.run([LUA, str(ROOT / "tests/lua/modules_test.lua"), str(ROOT / "appliance")], capture_output=True, text=True, timeout=60, check=False)
    assert res.returncode == 0, res.stdout + res.stderr
